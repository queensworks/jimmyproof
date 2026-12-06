//! Thin Linux `tun0` <-> QUIC server shell driven entirely by Lean-generated `verified_core`.

use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use jimmyproof::auth::{server_authenticate, MAX_PEER_NAME_LEN};
use jimmyproof::crypto::{validate_mldsa87_pubkey_hex, Mldsa87Seed};
use jimmyproof::verified_core::{
    is_valid_peer_ip, MAX_TUNNEL_MTU, SERVER_VPN_IP, VPN_PORT,
};
use jimmyproof::{build_quic_server_config, validate_client_egress, ServerConfig};
use quinn::{Connection, Endpoint};
use tokio::sync::{mpsc, RwLock, Semaphore};
use tracing::{info, warn};

type PeerTable = Arc<RwLock<HashMap<Ipv4Addr, Connection>>>;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();

    let path = std::env::args().nth(1).unwrap_or_else(|| "/etc/jimmyproof/server.json".into());
    let cfg: ServerConfig = serde_json::from_str(&std::fs::read_to_string(&path).with_context(|| format!("read {path}"))?)?;

    let listen: SocketAddr = cfg.listen_addr.parse()?;
    if cfg.tun_name != "tun0" || listen.port() != VPN_PORT || cfg.server_vpn_ip != SERVER_VPN_IP || cfg.mtu != MAX_TUNNEL_MTU as u16 {
        bail!("server config violates Lean verified_core contract (tun0, port {VPN_PORT}, {SERVER_VPN_IP}, MTU {MAX_TUNNEL_MTU})");
    }
    let (mut names, mut ips, mut certs, mut pks) = (HashSet::new(), HashSet::new(), HashSet::new(), HashSet::new());
    for p in &cfg.peers {
        let cert_ok = hex::decode(&p.p384_cert_sha512_hex).map(|b| b.len() == 64).unwrap_or(false);
        let pk_ok = validate_mldsa87_pubkey_hex(&p.mldsa87_pub_hex).is_ok();
        if p.name.is_empty() || p.name.len() > MAX_PEER_NAME_LEN
            || !is_valid_peer_ip(p.vpn_ip)
            || !names.insert(&p.name)
            || !ips.insert(p.vpn_ip)
            || !cert_ok || !certs.insert(p.p384_cert_sha512_hex.to_ascii_lowercase())
            || !pk_ok || !pks.insert(p.mldsa87_pub_hex.to_ascii_lowercase())
        {
            bail!("invalid or duplicate peer config: {} / {}", p.name, p.vpn_ip);
        }
    }

    let mldsa = Mldsa87Seed::from_hex(&cfg.server_mldsa87_seed_hex)?;
    let ep = Endpoint::server(build_quic_server_config(&cfg)?, listen)?;
    info!(%listen, peers = cfg.peers.len(), mtu = cfg.mtu, "JimmyProof sealed server listening");

    let table: PeerTable = Arc::new(RwLock::new(HashMap::new()));
    let (tun_tx, tun_rx) = mpsc::channel::<Vec<u8>>(1024);
    let hs_lim = Arc::new(Semaphore::new(256));
    let auth_lim = Arc::new(Semaphore::new(64));
    spawn_tun(&cfg, table.clone(), tun_rx)?;

    while let Some(inc) = ep.accept().await {
        if !inc.remote_address_validated() { let _ = inc.retry(); continue; }
        let Ok(hs_p) = hs_lim.clone().try_acquire_owned() else { continue; };
        let (peers, mldsa, table, tx, mtu, al) = (cfg.peers.clone(), mldsa.clone(), table.clone(), tun_tx.clone(), cfg.mtu, auth_lim.clone());
        tokio::spawn(async move {
            let conn = match tokio::time::timeout(Duration::from_secs(5), inc).await {
                Ok(Ok(c)) => c, _ => return,
            };
            drop(hs_p);
            let Ok(_ap) = al.try_acquire_owned() else { conn.close(1u32.into(), b"busy"); return; };
            let peer = match tokio::time::timeout(Duration::from_secs(10), server_authenticate(&conn, &peers, &mldsa, mtu)).await {
                Ok(Ok(p)) => p,
                _ => { warn!("auth rejected"); conn.close(1u32.into(), b"unauthorized"); return; }
            };
            drop(_ap);

            let cid = conn.stable_id();
            if let Some(old) = table.write().await.insert(peer.vpn_ip, conn.clone()) { old.close(0u32.into(), b"replaced"); }
            while let Ok(dgram) = conn.read_datagram().await {
                if validate_client_egress(&dgram, peer.vpn_ip).is_some() && tx.send(dgram.to_vec()).await.is_err() { break; }
            }
            let mut g = table.write().await;
            if g.get(&peer.vpn_ip).map(Connection::stable_id) == Some(cid) { g.remove(&peer.vpn_ip); }
        });
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn spawn_tun(cfg: &ServerConfig, table: PeerTable, mut rx: mpsc::Receiver<Vec<u8>>) -> Result<()> {
    use bytes::Bytes;
    use jimmyproof::parse_ipv4;
    use jimmyproof::verified_core::is_forbidden_egress;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tracing::error;

    let mut tcfg = tun::Configuration::default();
    tcfg.tun_name(&cfg.tun_name).address(cfg.server_vpn_ip).netmask((255, 255, 255, 0)).mtu(cfg.mtu).up();
    let (mut r, mut w) = tokio::io::split(tun::create_as_async(&tcfg)?);

    tokio::spawn(async move {
        while let Some(pkt) = rx.recv().await {
            if let Err(e) = w.write(&pkt).await { error!("tun write dropped: {e}"); }
        }
    });
    tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        loop {
            match r.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    if let Some(meta) = parse_ipv4(&buf[..n]) {
                        if !is_forbidden_egress(meta.src) {
                            if let Some(conn) = table.read().await.get(&meta.dst).cloned() {
                                if conn.max_datagram_size().map_or(true, |m| n <= m) {
                                    let _ = conn.send_datagram(Bytes::copy_from_slice(&buf[..n]));
                                }
                            }
                        }
                    }
                }
                Err(e) => {
                    error!("tun read error (backing off): {e}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    });
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn spawn_tun(_: &ServerConfig, _: PeerTable, mut rx: mpsc::Receiver<Vec<u8>>) -> Result<()> {
    tokio::spawn(async move { while rx.recv().await.is_some() {} });
    Ok(())
}
