//! Thin async binary ML-DSA-87 handshake I/O driven by Lean-generated `verified_core` invariants.

use std::net::Ipv4Addr;

use anyhow::{bail, Result};
use quinn::{Connection, RecvStream};
use rand::RngCore;
use rustls::pki_types::CertificateDer;

use crate::crypto::{
    compute_enrollment_mac, sha512_bytes, verify_enrollment_mac,
    verify_mldsa87_bound, verify_mldsa87_bound_bytes, Mldsa87Seed,
    ENROLL_MAC_LEN, ML_DSA_87_PK_LEN, ML_DSA_87_SIG_LEN,
};
use crate::verified_core::{is_valid_mtu, is_valid_peer_ip};
use crate::{ClientConfig, PeerConfig};

pub const PROTO_VERSION: u8 = 2;
pub const MAX_PEER_NAME_LEN: usize = 64;
pub const CHANNEL_BINDING_LEN: usize = 64;
const CHANNEL_BINDING_LABEL: &[u8] = b"EXPORTER-jimmyproof-mldsa87-v2";

#[derive(Debug, Clone)]
pub struct SessionParams {
    pub assigned_vpn_ip: Ipv4Addr,
    pub mtu: u16,
    pub server_cert_sha512_hex: String,
    pub server_mldsa87_pub_hex: String,
}

async fn read_arr<const N: usize>(recv: &mut RecvStream) -> Result<[u8; N]> {
    let mut buf = [0u8; N];
    recv.read_exact(&mut buf).await?;
    Ok(buf)
}

fn export_cb(conn: &Connection) -> Result<[u8; CHANNEL_BINDING_LEN]> {
    let mut out = [0u8; CHANNEL_BINDING_LEN];
    conn.export_keying_material(&mut out, CHANNEL_BINDING_LABEL, b"")
        .map_err(|e| anyhow::anyhow!("export_keying_material: {e:?}"))?;
    Ok(out)
}

fn peer_cert_sha512_bytes(conn: &Connection) -> Result<[u8; 64]> {
    let id = conn.peer_identity().ok_or_else(|| anyhow::anyhow!("missing TLS peer identity"))?;
    let certs = id.downcast_ref::<Vec<CertificateDer<'static>>>().ok_or_else(|| anyhow::anyhow!("bad peer identity"))?;
    Ok(sha512_bytes(certs.first().ok_or_else(|| anyhow::anyhow!("empty cert chain"))?.as_ref()))
}

pub async fn client_authenticate(conn: &Connection, cfg: &ClientConfig, mldsa: &Mldsa87Seed) -> Result<SessionParams> {
    let srv_cert_sha512 = peer_cert_sha512_bytes(conn)?;
    let cb = export_cb(conn)?;
    let (mut send, mut recv) = conn.open_bi().await?;
    let name = cfg.peer_name.as_bytes();
    if name.is_empty() || name.len() > MAX_PEER_NAME_LEN { bail!("invalid peer_name len"); }
    let mut c_nonce = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut c_nonce);

    send.write_all(&[PROTO_VERSION, name.len() as u8]).await?;
    send.write_all(name).await?;
    send.write_all(&c_nonce).await?;

    let hdr = read_arr::<39>(&mut recv).await?;
    if hdr[0] != PROTO_VERSION { bail!("protocol version mismatch (client v{PROTO_VERSION}, server v{})", hdr[0]); }
    let s_nonce: [u8; 32] = hdr[1..33].try_into()?;
    let vpn_ip = Ipv4Addr::new(hdr[33], hdr[34], hdr[35], hdr[36]);
    let mtu = u16::from_be_bytes([hdr[37], hdr[38]]);
    // Enforce Lean-generated bounds on BOTH assigned VPN IP (10.66.0.2..=254) AND MTU (576..=1152)!
    if !is_valid_peer_ip(vpn_ip) { bail!("server proposed invalid VPN IP {vpn_ip}"); }
    if !is_valid_mtu(mtu) { bail!("server proposed invalid MTU {mtu}"); }
    let srv_mldsa_pk = read_arr::<ML_DSA_87_PK_LEN>(&mut recv).await?;
    let enroll_mac = read_arr::<ENROLL_MAC_LEN>(&mut recv).await?;
    let s_sig = read_arr::<ML_DSA_87_SIG_LEN>(&mut recv).await?;

    let srv_cert_hex = hex::encode(srv_cert_sha512);
    let srv_mldsa_hex = hex::encode(srv_mldsa_pk);
    // JP-26: If already enrolled, strictly require continuity with the pinned boot-generated server keys!
    if let (Some(pin_cert), Some(pin_pk)) = (&cfg.pinned_server_cert_sha512_hex, &cfg.pinned_server_mldsa87_pub_hex) {
        if !srv_cert_hex.eq_ignore_ascii_case(pin_cert) || !srv_mldsa_hex.eq_ignore_ascii_case(pin_pk) {
            bail!("server key continuity violation: presented boot keys do not match pinned deployment server");
        }
    } else if cfg.pinned_server_cert_sha512_hex.is_some() || cfg.pinned_server_mldsa87_pub_hex.is_some() {
        bail!("incomplete server key pin state");
    }

    verify_enrollment_mac(&cfg.enrollment_secret_hex, &cb, &srv_cert_sha512, &srv_mldsa_pk, &c_nonce, &s_nonce, &enroll_mac)?;
    verify_mldsa87_bound_bytes(true, &srv_mldsa_pk, &cb, &c_nonce, &s_nonce, &cfg.peer_name, vpn_ip, mtu, &s_sig)?;

    let c_sig = mldsa.sign_bound(false, &cb, &c_nonce, &s_nonce, &cfg.peer_name, vpn_ip, mtu)?;
    send.write_all(&[PROTO_VERSION]).await?;
    send.write_all(&c_sig).await?;

    if read_arr::<2>(&mut recv).await? != [PROTO_VERSION, 1] { bail!("server rejected ML-DSA-87 auth"); }
    let _ = send.finish();
    Ok(SessionParams {
        assigned_vpn_ip: vpn_ip,
        mtu,
        server_cert_sha512_hex: srv_cert_hex,
        server_mldsa87_pub_hex: srv_mldsa_hex,
    })
}

pub async fn server_authenticate(
    conn: &Connection, peers: &[PeerConfig], mldsa: &Mldsa87Seed,
    srv_cert_sha512: &[u8; 64], enrollment_secret_hex: &str, mtu: u16,
) -> Result<PeerConfig> {
    let outer_sha512 = hex::encode(peer_cert_sha512_bytes(conn)?);
    let cb = export_cb(conn)?;
    let (mut send, mut recv) = conn.accept_bi().await?;

    let hdr = read_arr::<2>(&mut recv).await?;
    if hdr[0] != PROTO_VERSION || hdr[1] == 0 || (hdr[1] as usize) > MAX_PEER_NAME_LEN {
        bail!("malformed client hello or version mismatch");
    }
    let mut name_buf = vec![0u8; hdr[1] as usize];
    recv.read_exact(&mut name_buf).await?;
    let peer_name = std::str::from_utf8(&name_buf)?;
    let c_nonce = read_arr::<32>(&mut recv).await?;

    let peer = peers
        .iter()
        .find(|p| p.name == peer_name && p.p384_cert_sha512_hex.eq_ignore_ascii_case(&outer_sha512))
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("peer identity mismatch or unauthorized"))?;

    let mut s_nonce = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut s_nonce);
    let srv_mldsa_pk = mldsa.public_key_bytes()?;
    let enroll_mac = compute_enrollment_mac(enrollment_secret_hex, &cb, srv_cert_sha512, &srv_mldsa_pk, &c_nonce, &s_nonce)?;
    let s_sig = mldsa.sign_bound(true, &cb, &c_nonce, &s_nonce, &peer.name, peer.vpn_ip, mtu)?;

    send.write_all(&[PROTO_VERSION]).await?;
    send.write_all(&s_nonce).await?;
    send.write_all(&peer.vpn_ip.octets()).await?;
    send.write_all(&mtu.to_be_bytes()).await?;
    send.write_all(&srv_mldsa_pk).await?;
    send.write_all(&enroll_mac).await?;
    send.write_all(&s_sig).await?;

    if read_arr::<1>(&mut recv).await?[0] != PROTO_VERSION { bail!("bad client auth version"); }
    let c_sig = read_arr::<ML_DSA_87_SIG_LEN>(&mut recv).await?;
    verify_mldsa87_bound(false, &peer.mldsa87_pub_hex, &cb, &c_nonce, &s_nonce, &peer.name, peer.vpn_ip, mtu, &c_sig)?;

    send.write_all(&[PROTO_VERSION, 1]).await?;
    let _ = send.finish();
    Ok(peer)
}
