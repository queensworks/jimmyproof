pub mod auth;
pub mod crypto;
pub mod ffi;
pub mod verified_core;

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use bytes::Bytes;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{Endpoint, TransportConfig};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::auth::{client_authenticate, SessionParams, MAX_PEER_NAME_LEN};
use crate::crypto::{build_client_tls, build_server_tls, Mldsa87Seed, SERVER_SNI};
use crate::verified_core::{
    is_forbidden_egress, render_verified_cloud_init, DEFAULT_CLIENT_VPN_IP, MAX_TUNNEL_MTU,
    SERVER_VPN_IP, VPN_PORT,
};

pub const MIN_IPV4_LEN: usize = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Meta {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
}

pub fn parse_ipv4(pkt: &[u8]) -> Option<Ipv4Meta> {
    if pkt.len() < MIN_IPV4_LEN || pkt.len() > MAX_TUNNEL_MTU || (pkt[0] >> 4) != 4 {
        return None;
    }
    let ihl = ((pkt[0] & 0x0f) as usize) * 4;
    let tot_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    if ihl < MIN_IPV4_LEN || ihl > pkt.len() || tot_len != pkt.len() {
        return None;
    }
    Some(Ipv4Meta {
        src: Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]),
        dst: Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]),
    })
}

pub fn validate_client_egress(pkt: &[u8], pinned_ip: Ipv4Addr) -> Option<Ipv4Meta> {
    let meta = parse_ipv4(pkt)?;
    if meta.src != pinned_ip || is_forbidden_egress(meta.dst) { return None; }
    Some(meta)
}

pub fn validate_server_downstream(pkt: &[u8], assigned_ip: Ipv4Addr) -> Option<Ipv4Meta> {
    let meta = parse_ipv4(pkt)?;
    if meta.dst != assigned_ip || is_forbidden_egress(meta.src) { return None; }
    Some(meta)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerConfig {
    pub name: String,
    pub vpn_ip: Ipv4Addr,
    pub mldsa87_pub_hex: String,
    pub p384_cert_sha512_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ServerConfig {
    #[zeroize(skip)] pub listen_addr: String,
    #[zeroize(skip)] pub tun_name: String,
    #[zeroize(skip)] pub server_vpn_ip: Ipv4Addr,
    #[zeroize(skip)] pub mtu: u16,
    pub enrollment_secret_hex: String,
    #[zeroize(skip)] pub peers: Vec<PeerConfig>,
}

/// Boot-generated in-RAM server identity (P-384 outer TLS + ML-DSA-87): never written to cloud-init or disk (JP-03 / P0 #3).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ServerRuntimeKeys {
    #[zeroize(skip)] pub cert_pem: String,
    pub key_pem: String,
    #[zeroize(skip)] pub cert_sha512: [u8; 64],
    pub mldsa: Mldsa87Seed,
}

impl ServerRuntimeKeys {
    pub fn generate_ephemeral() -> Result<Self> {
        use rand::RngCore;
        let (cert_pem, key_pem, cert_sha512) = gen_p384(SERVER_SNI)?;
        let mut seed = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut seed);
        Ok(Self { cert_pem, key_pem, cert_sha512, mldsa: Mldsa87Seed { seed } })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ClientConfig {
    #[zeroize(skip)] pub peer_name: String,
    #[zeroize(skip)] pub server_addr: String,
    #[zeroize(skip)] pub server_name: String,
    pub enrollment_secret_hex: String,
    #[zeroize(skip)] #[serde(default)] pub pinned_server_cert_sha512_hex: Option<String>,
    #[zeroize(skip)] #[serde(default)] pub pinned_server_mldsa87_pub_hex: Option<String>,
    #[zeroize(skip)] pub client_cert_pem: String,
    pub client_key_pem: String,
    pub client_mldsa87_seed_hex: String,
}

pub fn vpn_transport_config(is_client: bool) -> Arc<TransportConfig> {
    let mut cfg = TransportConfig::default();
    if is_client { cfg.keep_alive_interval(Some(Duration::from_secs(15))); }
    cfg.max_idle_timeout(Some(Duration::from_secs(60).try_into().unwrap()));
    cfg.max_concurrent_bidi_streams(1u32.into());
    cfg.max_concurrent_uni_streams(0u32.into());
    cfg.datagram_receive_buffer_size(Some(4 * 1024 * 1024));
    cfg.datagram_send_buffer_size(4 * 1024 * 1024);
    Arc::new(cfg)
}

pub fn build_quic_server_config(cfg: &ServerConfig, keys: &ServerRuntimeKeys) -> Result<quinn::ServerConfig> {
    let allowed: Vec<String> = cfg.peers.iter().map(|p| p.p384_cert_sha512_hex.clone()).collect();
    let tls = build_server_tls(&keys.cert_pem, &keys.key_pem, &allowed)?;
    let mut srv = quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
    srv.transport_config(vpn_transport_config(false));
    Ok(srv)
}

pub async fn connect_client(cfg: &ClientConfig) -> Result<(Endpoint, quinn::Connection, SessionParams)> {
    let (tls, aes256_ok) = build_client_tls(&cfg.client_cert_pem, &cfg.client_key_pem)?;
    let mut cli = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
    cli.transport_config(vpn_transport_config(true));

    let mut ep = Endpoint::client("0.0.0.0:0".parse::<SocketAddr>()?)?;
    ep.set_default_client_config(cli);
    let conn = tokio::time::timeout(Duration::from_secs(10), ep.connect(cfg.server_addr.parse()?, &cfg.server_name)?).await??;
    if !aes256_ok.load(Ordering::SeqCst) {
        conn.close(1u32.into(), b"cipher downgrade");
        anyhow::bail!("TLS 1.3 did not negotiate TLS13_AES_256_GCM_SHA384");
    }
    let mldsa = Mldsa87Seed::from_hex(&cfg.client_mldsa87_seed_hex)?;
    let session = tokio::time::timeout(Duration::from_secs(10), client_authenticate(&conn, cfg, &mldsa)).await??;
    Ok((ep, conn, session))
}

pub fn send_ip_packet(conn: &quinn::Connection, pkt: Bytes) -> Result<()> {
    if let Some(max) = conn.max_datagram_size() {
        if pkt.len() > max { anyhow::bail!("packet exceeds max_datagram_size ({} > {max})", pkt.len()); }
    }
    conn.send_datagram(pkt)?;
    Ok(())
}

pub(crate) fn gen_p384(cn: &str) -> Result<(String, String, [u8; 64])> {
    use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P384_SHA384};
    let kp = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)?;
    let cert = CertificateParams::new(vec![cn.into()])?.self_signed(&kp)?;
    Ok((cert.pem(), kp.serialize_pem(), crate::crypto::sha512_bytes(cert.der().as_ref())))
}

pub(crate) fn gen_mldsa() -> Result<(Mldsa87Seed, String)> {
    use rand::RngCore;
    let mut seed = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut seed);
    let s = Mldsa87Seed { seed };
    let pk_hex = s.public_key_hex()?;
    Ok((s, pk_hex))
}

/// Mint a fresh CNSA 2.0 client identity + 256-bit enrollment secret in RAM (zero server private keys in cloud-init!)
/// and render the Lean-verified `cloud-init.yaml` directly from `verified_core::render_verified_cloud_init`.
pub fn mint_identity(peer_name: &str, release_url: &str, release_sha512: &str) -> Result<(zeroize::Zeroizing<String>, zeroize::Zeroizing<String>)> {
    use rand::RngCore;
    use zeroize::Zeroizing;

    if peer_name.is_empty() || peer_name.len() > MAX_PEER_NAME_LEN {
        anyhow::bail!("invalid peer_name length");
    }

    let (cli_cert, cli_key, cli_sha512) = gen_p384(peer_name)?;
    let (cli_seed, cli_pk_hex) = gen_mldsa()?;
    let mut enroll_bytes = Zeroizing::new([0u8; crate::crypto::ENROLL_SECRET_LEN]);
    rand::thread_rng().fill_bytes(&mut *enroll_bytes);
    let enroll_hex = Zeroizing::new(hex::encode(&*enroll_bytes));

    let srv_cfg = ServerConfig {
        listen_addr: format!("0.0.0.0:{VPN_PORT}"),
        tun_name: "tun0".into(),
        server_vpn_ip: SERVER_VPN_IP,
        mtu: MAX_TUNNEL_MTU as u16,
        enrollment_secret_hex: enroll_hex.to_string(),
        peers: vec![PeerConfig {
            name: peer_name.into(),
            vpn_ip: DEFAULT_CLIENT_VPN_IP,
            mldsa87_pub_hex: cli_pk_hex,
            p384_cert_sha512_hex: hex::encode(cli_sha512),
        }],
    };
    let cli_cfg = ClientConfig {
        peer_name: peer_name.into(),
        server_addr: format!("REPLACE_WITH_DROPLET_IP:{VPN_PORT}"),
        server_name: SERVER_SNI.into(),
        enrollment_secret_hex: enroll_hex.to_string(),
        pinned_server_cert_sha512_hex: None,
        pinned_server_mldsa87_pub_hex: None,
        client_cert_pem: cli_cert,
        client_key_pem: cli_key,
        client_mldsa87_seed_hex: hex::encode(cli_seed.seed),
    };

    let server_json = Zeroizing::new(serde_json::to_string_pretty(&srv_cfg)?);
    let cloud_init = Zeroizing::new(
        render_verified_cloud_init(release_url, release_sha512, &server_json)
            .ok_or_else(|| anyhow::anyhow!("Rejected by Lean verified_core (unsafe URL, invalid 128-hex SHA-512, or cloud-init >= 64 KiB)"))?,
    );
    let client_json = Zeroizing::new(serde_json::to_string_pretty(&cli_cfg)?);
    Ok((client_json, cloud_init))
}

/// Kani translation-validation harnesses independently verifying Lean-generated `verified_core.rs` + packet guards on Rust MIR!
#[cfg(kani)]
mod kani_translation_validation {
    use crate::verified_core::*;
    use crate::{parse_ipv4, validate_client_egress, validate_server_downstream, MIN_IPV4_LEN};
    use std::net::Ipv4Addr;

    #[kani::proof]
    fn kani_verified_core_egress_2_to_32() {
        let [a, b, c, d]: [u8; 4] = kani::any();
        let blocked = is_forbidden_egress(Ipv4Addr::new(a, b, c, d));
        let expected = (a == 169 && b == 254) || a == 127 || a == 0 || a == 10
            || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168)
            || (a == 100 && (64..=127).contains(&b)) || a >= 224;
        assert_eq!(blocked, expected);
    }

    #[kani::proof]
    fn kani_verified_core_peer_ip_disjoint_from_server() {
        let ip = Ipv4Addr::from(kani::any::<[u8; 4]>());
        if is_valid_peer_ip(ip) {
            assert_ne!(ip, SERVER_VPN_IP);
            assert_eq!(ip.octets()[0..3], [10, 66, 0]);
        }
        assert!(is_valid_peer_ip(DEFAULT_CLIENT_VPN_IP));
        assert_ne!(DEFAULT_CLIENT_VPN_IP, SERVER_VPN_IP);
    }

    #[kani::proof]
    fn kani_verified_core_egress_and_downstream_panic_free() {
        let hdr: [u8; 20] = kani::any();
        let mut buf = [0u8; MAX_TUNNEL_MTU + 8];
        buf[..20].copy_from_slice(&hdr);
        let len: usize = kani::any();
        kani::assume(len <= buf.len());
        let peer = Ipv4Addr::from(kani::any::<[u8; 4]>());
        if len > MAX_TUNNEL_MTU || len < MIN_IPV4_LEN {
            assert!(parse_ipv4(&buf[..len]).is_none());
        }
        if let Some(m) = validate_client_egress(&buf[..len], peer) {
            assert_eq!(m.src, peer);
            assert!(!is_forbidden_egress(m.dst));
        }
        if let Some(m) = validate_server_downstream(&buf[..len], peer) {
            assert_eq!(m.dst, peer);
            assert!(!is_forbidden_egress(m.src));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::server_authenticate;
    use crate::crypto::build_client_tls_with_provider;
    use crate::ffi::{jp_free_string, jp_mint_identity};
    use crate::verified_core::{MAX_TUNNEL_MTU, SERVER_VPN_IP};
    use rustls::crypto::aws_lc_rs;
    use std::ffi::{CStr, CString};

    #[test]
    fn mint_identity_produces_verified_cloud_init_and_isolated_client_profile() {
        let url = "https://github.com/OWNER/__JP_SHA512__/releases/download/v0.2.0/jimmyproof-server-linux-x86_64";
        let sha = "a".repeat(128);
        let (client_json, cloud_init) = mint_identity("__JP_URL__", url, &sha).unwrap();
        assert!(cloud_init.starts_with("#cloud-config"));
        assert!(cloud_init.len() < 65536);
        assert!(cloud_init.contains("DynamicUser=yes"));
        assert!(cloud_init.contains("chmod 0555 \"$tmp\""));
        assert!(cloud_init.contains("ip daddr 169.254.0.0/16 drop"));
        assert!(cloud_init.contains("ExecStartPre=+/usr/bin/sha512sum -c /etc/jimmyproof/server.sha512"));
        assert!(!cloud_init.contains("BEGIN PRIVATE KEY")); // Zero server private keys in cloud-init (P0 #3)!
        assert!(!cloud_init.contains("server_key_pem"));
        assert!(!cloud_init.contains("server_mldsa87_seed_hex"));
        assert!(cloud_init.contains(url)); // sentinel in URL was NOT rewritten!
        assert!(cloud_init.contains("\"name\": \"__JP_URL__\"")); // sentinel in peer_name was NOT rewritten!
        let cli: ClientConfig = serde_json::from_str(&client_json).unwrap();
        assert_eq!(cli.server_addr, format!("REPLACE_WITH_DROPLET_IP:{VPN_PORT}"));
        assert_eq!(cli.enrollment_secret_hex.len(), 64);
        assert!(mint_identity("macbook", "https://evil.test/';rm -rf /", &sha).is_err());

        // Exercise C-ABI jp_mint_identity + zeroizing jp_free_string
        let c_peer = CString::new("macbook").unwrap();
        let c_url = CString::new(url).unwrap();
        let c_sha = CString::new(sha).unwrap();
        let (mut out_cli, mut out_ci) = (std::ptr::null_mut(), std::ptr::null_mut());
        unsafe {
            assert_eq!(jp_mint_identity(c_peer.as_ptr(), c_url.as_ptr(), c_sha.as_ptr(), &mut out_cli, &mut out_ci), 0);
            assert!(CStr::from_ptr(out_ci).to_str().unwrap().starts_with("#cloud-config"));
            jp_free_string(out_cli);
            jp_free_string(out_ci);
        }
    }

    #[test]
    fn lean_generated_core_enforces_anti_spoofing_and_egress() {
        let mut pkt = vec![0u8; 64];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&64u16.to_be_bytes());
        pkt[12..16].copy_from_slice(&[10, 66, 0, 2]);
        pkt[16..20].copy_from_slice(&[9, 9, 9, 9]);
        assert!(validate_client_egress(&pkt, Ipv4Addr::new(10, 66, 0, 2)).is_some());
        pkt[16..20].copy_from_slice(&[169, 254, 169, 254]);
        assert!(validate_client_egress(&pkt, Ipv4Addr::new(10, 66, 0, 2)).is_none());
    }

    #[tokio::test]
    async fn end_to_end_mlkem1024_mldsa87_anti_split_and_aes128_rejection() {
        let srv_keys = ServerRuntimeKeys::generate_ephemeral().unwrap();
        let (a_c, a_k, a_h) = gen_p384("macbook").unwrap();
        let (_, _, b_h) = gen_p384("iphone").unwrap();
        let (a_m, a_mp) = gen_mldsa().unwrap();
        let (b_m, b_mp) = gen_mldsa().unwrap();
        let enroll_hex = "11".repeat(32);

        let srv_cfg = ServerConfig {
            listen_addr: "127.0.0.1:0".into(),
            tun_name: "tun0".into(),
            server_vpn_ip: SERVER_VPN_IP,
            mtu: MAX_TUNNEL_MTU as u16,
            enrollment_secret_hex: enroll_hex.clone(),
            peers: vec![
                PeerConfig { name: "macbook".into(), vpn_ip: Ipv4Addr::new(10, 66, 0, 2), mldsa87_pub_hex: a_mp, p384_cert_sha512_hex: hex::encode(a_h) },
                PeerConfig { name: "iphone".into(), vpn_ip: Ipv4Addr::new(10, 66, 0, 3), mldsa87_pub_hex: b_mp, p384_cert_sha512_hex: hex::encode(b_h) },
            ],
        };

        let srv_ep = Endpoint::server(build_quic_server_config(&srv_cfg, &srv_keys).unwrap(), "127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = srv_ep.local_addr().unwrap();
        let peers = srv_cfg.peers.clone();
        let srv_keys_t = srv_keys.clone();
        let enroll_t = enroll_hex.clone();

        let srv_task = tokio::spawn(async move {
            let c1 = srv_ep.accept().await.unwrap().await.unwrap();
            let p1 = server_authenticate(&c1, &peers, &srv_keys_t.mldsa, &srv_keys_t.cert_sha512, &enroll_t, MAX_TUNNEL_MTU as u16).await.unwrap();
            assert_eq!(p1.name, "macbook");
            assert_eq!(&c1.read_datagram().await.unwrap()[..], b"jp-ok");
            c1.send_datagram(Bytes::from_static(b"ack")).unwrap();
            let _ = c1.closed().await;

            let c2 = srv_ep.accept().await.unwrap().await.unwrap();
            assert!(server_authenticate(&c2, &peers, &srv_keys_t.mldsa, &srv_keys_t.cert_sha512, &enroll_t, MAX_TUNNEL_MTU as u16).await.is_err());

            let c3 = srv_ep.accept().await.unwrap();
            assert!(c3.await.is_err());
        });

        let ok_cfg = ClientConfig {
            peer_name: "macbook".into(),
            server_addr: addr.to_string(),
            server_name: SERVER_SNI.into(),
            enrollment_secret_hex: enroll_hex,
            pinned_server_cert_sha512_hex: None,
            pinned_server_mldsa87_pub_hex: None,
            client_cert_pem: a_c.clone(),
            client_key_pem: a_k.clone(),
            client_mldsa87_seed_hex: hex::encode(a_m.seed),
        };
        let (_ep, conn, sess) = connect_client(&ok_cfg).await.unwrap();
        assert_eq!(sess.assigned_vpn_ip, Ipv4Addr::new(10, 66, 0, 2));
        send_ip_packet(&conn, Bytes::from_static(b"jp-ok")).unwrap();
        assert_eq!(&conn.read_datagram().await.unwrap()[..], b"ack");
        conn.close(0u32.into(), b"done");

        let mut split = ok_cfg.clone();
        split.peer_name = "iphone".into();
        split.client_mldsa87_seed_hex = hex::encode(b_m.seed);
        assert!(connect_client(&split).await.is_err());

        // Weak AES-128 client rejected by hardened server
        let mut weak = aws_lc_rs::default_provider();
        weak.kx_groups = vec![aws_lc_rs::kx_group::MLKEM1024];
        weak.cipher_suites = vec![aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256];
        let (weak_tls, _) = build_client_tls_with_provider(Arc::new(weak), &a_c, &a_k).unwrap();
        let mut ep3 = Endpoint::client("0.0.0.0:0".parse().unwrap()).unwrap();
        ep3.set_default_client_config(quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(weak_tls).unwrap())));
        assert!(ep3.connect(addr, SERVER_SNI).unwrap().await.is_err());

        srv_task.await.unwrap();

        // Weak AES-128-only server rejected by hardened client (StrictSha384KeyLog)
        let mut weak_srv_prov = aws_lc_rs::default_provider();
        weak_srv_prov.kx_groups = vec![aws_lc_rs::kx_group::MLKEM1024];
        weak_srv_prov.cipher_suites = vec![aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256];
        use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
        let certs: Vec<_> = CertificateDer::pem_slice_iter(srv_keys.cert_pem.as_bytes()).collect::<Result<_, _>>().unwrap();
        let key = PrivateKeyDer::from_pem_slice(srv_keys.key_pem.as_bytes()).unwrap();
        let mut weak_srv_tls = rustls::ServerConfig::builder_with_provider(Arc::new(weak_srv_prov))
            .with_protocol_versions(&[&rustls::version::TLS13]).unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key).unwrap();
        weak_srv_tls.alpn_protocols = vec![crate::crypto::ALPN_JIMMYPROOF.to_vec()];
        let weak_ep = Endpoint::server(
            quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(weak_srv_tls).unwrap())),
            "127.0.0.1:0".parse().unwrap(),
        ).unwrap();
        let weak_addr = weak_ep.local_addr().unwrap();
        let weak_srv_task = tokio::spawn(async move {
            if let Some(inc) = weak_ep.accept().await {
                if let Ok(c) = inc.await { let _ = c.closed().await; }
            }
        });
        let mut downgrade_cfg = ok_cfg;
        downgrade_cfg.server_addr = weak_addr.to_string();
        let err = connect_client(&downgrade_cfg).await.unwrap_err().to_string();
        assert!(err.contains("TLS13_AES_256_GCM_SHA384"), "unexpected error: {err}");
        weak_srv_task.await.unwrap();
    }

    /// JP-01 & JP-17 Acceptance Test: Positive control (matching identity succeeds + exchanges datagram),
    /// followed by independent negative controls proving a retired server cannot impersonate a replacement
    /// at the outer TLS client pin, the boot-key enrollment MAC, or the client ML-DSA-87 signature.
    #[tokio::test]
    async fn retired_deployment_identity_cannot_impersonate_replacement() {
        let url = "https://github.com/OWNER/jimmyproof/releases/download/v0.2.0/jimmyproof-server";
        let sha = "b".repeat(128);
        let (old_cli_json, old_cloud_init) = mint_identity("macbook", url, &sha).unwrap();
        let (new_cli_json, _new_cloud_init) = mint_identity("macbook", url, &sha).unwrap();

        let marker = "    content: |2\n";
        let after = old_cloud_init.split_once(marker).unwrap().1;
        let srv_json: String = after
            .lines()
            .take_while(|l| l.starts_with("      "))
            .map(|l| &l[6..])
            .collect::<Vec<_>>()
            .join("\n");
        let old_srv: ServerConfig = serde_json::from_str(&srv_json).unwrap();
        let old_keys = ServerRuntimeKeys::generate_ephemeral().unwrap();
        let old_peers = old_srv.peers.clone();
        let old_secret = old_srv.enrollment_secret_hex.clone();

        let old_ep = Endpoint::server(build_quic_server_config(&old_srv, &old_keys).unwrap(), "127.0.0.1:0".parse().unwrap()).unwrap();
        let old_addr = old_ep.local_addr().unwrap();
        let old_srv_task = tokio::spawn(async move {
            // 1. Positive control: matching original client succeeds and exchanges a datagram
            let c1 = old_ep.accept().await.unwrap().await.unwrap();
            let p1 = server_authenticate(&c1, &old_peers, &old_keys.mldsa, &old_keys.cert_sha512, &old_secret, MAX_TUNNEL_MTU as u16).await.unwrap();
            assert_eq!(p1.name, "macbook");
            assert_eq!(&c1.read_datagram().await.unwrap()[..], b"ping");
            c1.send_datagram(Bytes::from_static(b"pong")).unwrap();
            let _ = c1.closed().await;

            // 2. Replacement client fails at outer P-384 TLS client cert pin
            let c2 = old_ep.accept().await.unwrap();
            assert!(c2.await.is_err());

            // 3. Isolated enrollment_secret mismatch (all other client credentials valid)
            let c3 = old_ep.accept().await.unwrap().await.unwrap();
            assert!(server_authenticate(&c3, &old_peers, &old_keys.mldsa, &old_keys.cert_sha512, &old_secret, MAX_TUNNEL_MTU as u16).await.is_err());

            // 4. Isolated client ML-DSA-87 signature mismatch (outer P-384 cert, peer_name, enrollment secret all valid)
            let c4 = old_ep.accept().await.unwrap().await.unwrap();
            let srv_err = server_authenticate(&c4, &old_peers, &old_keys.mldsa, &old_keys.cert_sha512, &old_secret, MAX_TUNNEL_MTU as u16).await.unwrap_err().to_string();
            assert!(srv_err.contains("ML-DSA-87 verification failed"), "unexpected server err: {srv_err}");
        });

        let mut old_cli: ClientConfig = serde_json::from_str(&old_cli_json).unwrap();
        old_cli.server_addr = old_addr.to_string();
        let (_ep1, conn1, sess1) = connect_client(&old_cli).await.unwrap();
        send_ip_packet(&conn1, Bytes::from_static(b"ping")).unwrap();
        assert_eq!(&conn1.read_datagram().await.unwrap()[..], b"pong");
        conn1.close(0u32.into(), b"done");

        // JP-26 closure test: once client pins the enrolled server keys, a second server with
        // the SAME enrollment_secret_hex + fresh boot keys MUST be rejected!
        let rogue_keys = ServerRuntimeKeys::generate_ephemeral().unwrap();
        let rogue_ep = Endpoint::server(build_quic_server_config(&old_srv, &rogue_keys).unwrap(), "127.0.0.1:0".parse().unwrap()).unwrap();
        let rogue_addr = rogue_ep.local_addr().unwrap();
        let rogue_peers = old_srv.peers.clone();
        let rogue_secret = old_srv.enrollment_secret_hex.clone();
        let rogue_task = tokio::spawn(async move {
            let c = rogue_ep.accept().await.unwrap().await.unwrap();
            assert!(server_authenticate(&c, &rogue_peers, &rogue_keys.mldsa, &rogue_keys.cert_sha512, &rogue_secret, MAX_TUNNEL_MTU as u16).await.is_err());
        });
        let mut pinned_cli = old_cli.clone();
        pinned_cli.server_addr = rogue_addr.to_string();
        pinned_cli.pinned_server_cert_sha512_hex = Some(sess1.server_cert_sha512_hex);
        pinned_cli.pinned_server_mldsa87_pub_hex = Some(sess1.server_mldsa87_pub_hex);
        let pin_err = connect_client(&pinned_cli).await.unwrap_err().to_string();
        assert!(pin_err.contains("server key continuity violation"), "unexpected error: {pin_err}");
        rogue_task.await.unwrap();

        let mut new_cli: ClientConfig = serde_json::from_str(&new_cli_json).unwrap();
        new_cli.server_addr = old_addr.to_string();
        let tls_err = connect_client(&new_cli).await.unwrap_err().to_string();
        assert!(!tls_err.contains("deadline"), "must fail on TLS pin, not timeout: {tls_err}");

        // 3. Vary ONLY enrollment_secret_hex
        let mut bad_enroll = old_cli.clone();
        bad_enroll.enrollment_secret_hex = new_cli.enrollment_secret_hex.clone();
        let enroll_err = connect_client(&bad_enroll).await.unwrap_err().to_string();
        assert!(enroll_err.contains("enrollment proof invalid"), "unexpected error: {enroll_err}");

        // 4. Vary ONLY client_mldsa87_seed_hex
        let mut bad_cli_sig = old_cli;
        bad_cli_sig.client_mldsa87_seed_hex = new_cli.client_mldsa87_seed_hex.clone();
        assert!(connect_client(&bad_cli_sig).await.is_err());

        old_srv_task.await.unwrap();
    }
}
