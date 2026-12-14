#!/usr/bin/env bash
# Reproducible local Ubuntu 24.04 Docker E2E harness for JimmyProof.
# Scope: exercises Lean-emitted cloud-init snippets (bootcmd/write_files/runcmd with systemctl
# stubbed), real Linux nftables + jp-check-nft, a reachable 169.254.169.254 control responder
# (reachable before nftables, blocked after), GitHub Release SHA-512 verification, jimmyproof-server
# (tun0 + UDP/443), host-to-container wire v2 enrollment, real ICMP 1.1.1.1 round-trip through
# tun0 + MASQUERADE, and pinned-key reconnect.
# Note: Client private keys stay strictly on the host (never mounted into the server container).
# Full systemd (DynamicUser/LoadCredential/ExecStartPost) and second-boot testing require a
# systemd-booted container or disposable VM.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RELEASE_URL="${1:-https://github.com/queensworks/jimmyproof/releases/download/v0.3.3/jimmyproof-server-linux-x86_64}"
RELEASE_SHA512="${2:-c38a91fc46ff25141a2c3e6d35bd9a698624f7f4e4ee29551d4f57d573b0d58b6b330672a895b784f3776a873c9c4b70c754786009d5c521d51a715e26fefd39}"
UDP_HOST_PORT="${UDP_HOST_PORT:-4444}"
CONTAINER="jimmyproof-e2e-$$"
WORKDIR="$(mktemp -d /tmp/jimmyproof-e2e.XXXXXX)"
mkdir -p "$WORKDIR/client" "$WORKDIR/server" "$WORKDIR/cli/src"

cleanup() {
  docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
  rm -rf "$WORKDIR"
}
trap cleanup EXIT

echo "=== 1. Mint ephemeral identity (host-only client.json) + server cloud-init.yaml ==="
cat > "$WORKDIR/cli/Cargo.toml" <<EOF
[package]
name = "jp_e2e_probe"
version = "0.1.0"
edition = "2021"
[dependencies]
anyhow = "1.0"
bytes = "1.10"
jimmyproof = { path = "$REPO_ROOT/rust" }
rand = "0.8"
serde_json = "1.0"
tokio = { version = "1.44", features = ["rt-multi-thread", "macros", "time"] }
EOF
cp "$REPO_ROOT/rust/Cargo.lock" "$WORKDIR/cli/Cargo.lock"
cat > "$WORKDIR/cli/src/main.rs" <<'EOF'
use anyhow::Result;
use bytes::Bytes;
use jimmyproof::{connect_client, mint_identity, send_ip_packet, validate_server_downstream, ClientConfig};
use rand::RngCore;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

fn icmp_echo(src: [u8; 4], dst: [u8; 4], id: u16, seq: u16, payload: &[u8; 8]) -> Vec<u8> {
    let mut p = vec![0u8; 28 + payload.len()];
    let total_len = p.len() as u16;
    p[0] = 0x45; p[2..4].copy_from_slice(&total_len.to_be_bytes());
    p[4..6].copy_from_slice(&id.to_be_bytes()); p[8] = 64; p[9] = 1;
    p[12..16].copy_from_slice(&src); p[16..20].copy_from_slice(&dst);
    let mut s: u32 = p[..20].chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]]) as u32).sum();
    while (s >> 16) != 0 { s = (s & 0xffff) + (s >> 16); }
    p[10..12].copy_from_slice(&(!(s as u16)).to_be_bytes());
    p[20] = 8; p[21] = 0;
    p[24..26].copy_from_slice(&id.to_be_bytes()); p[26..28].copy_from_slice(&seq.to_be_bytes());
    p[28..36].copy_from_slice(payload);
    let mut i: u32 = p[20..].chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]]) as u32).sum();
    while (i >> 16) != 0 { i = (i & 0xffff) + (i >> 16); }
    p[22..24].copy_from_slice(&(!(i as u16)).to_be_bytes());
    p
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("mint") => {
            let (cli, ci) = mint_identity("docker-e2e", &args[2], &args[3])?;
            std::fs::write(format!("{}/client/client.json", args[4]), cli.as_str())?;
            std::fs::write(format!("{}/server/cloud-init.yaml", args[4]), ci.as_str())?;
        }
        Some("connect") => {
            let mut cfg: ClientConfig = serde_json::from_str(&std::fs::read_to_string(&args[2])?)?;
            cfg.server_addr = args[3].clone();
            let (_e1, c1, s1) = connect_client(&cfg).await?;
            println!("PASS 1 ENROLL OK: ip={} mtu={}", s1.assigned_vpn_ip, s1.mtu);
            let mut nonce = [0u8; 8];
            let mut rng = rand::thread_rng();
            rng.fill_bytes(&mut nonce);
            let id = u16::from_be_bytes([nonce[0], nonce[1]]);
            let seq = 1u16;
            send_ip_packet(&c1, Bytes::from(icmp_echo(s1.assigned_vpn_ip.octets(), [1, 1, 1, 1], id, seq, &nonce)))?;
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut matched = false;
            while Instant::now() < deadline {
                let rem = deadline.saturating_duration_since(Instant::now());
                let reply = tokio::time::timeout(rem, c1.read_datagram()).await??;
                if let Some(meta) = validate_server_downstream(&reply, s1.assigned_vpn_ip) {
                    let ihl = ((reply[0] & 0x0f) as usize) * 4;
                    if meta.src == Ipv4Addr::new(1, 1, 1, 1)
                        && meta.dst == s1.assigned_vpn_ip
                        && reply.get(9) == Some(&1)
                        && reply.len() >= ihl + 16
                        && reply[ihl] == 0
                        && reply[ihl + 1] == 0
                        && reply[ihl + 4..ihl + 6] == id.to_be_bytes()
                        && reply[ihl + 6..ihl + 8] == seq.to_be_bytes()
                        && reply[ihl + 8..ihl + 16] == nonce
                    {
                        println!("LIVE CORRELATED ICMP 1.1.1.1 REPLY OK: {} bytes id={id:#x} seq={seq}", reply.len());
                        matched = true;
                        break;
                    }
                }
            }
            anyhow::ensure!(matched, "did not receive correlated ICMP Echo Reply from 1.1.1.1");
            c1.close(0u32.into(), b"done");
            drop(_e1);
            cfg.pinned_server_cert_sha512_hex = Some(s1.server_cert_sha512_hex);
            cfg.pinned_server_mldsa87_pub_hex = Some(s1.server_mldsa87_pub_hex);
            let (_e2, c2, s2) = connect_client(&cfg).await?;
            println!("PASS 2 PINNED RECONNECT OK: ip={} mtu={}", s2.assigned_vpn_ip, s2.mtu);
            c2.close(0u32.into(), b"done");
        }
        _ => anyhow::bail!("usage: mint|connect"),
    }
    Ok(())
}
EOF
CARGO_TARGET_DIR="$REPO_ROOT/rust/target" cargo run --offline --manifest-path "$WORKDIR/cli/Cargo.toml" -- \
  mint "$RELEASE_URL" "$RELEASE_SHA512" "$WORKDIR"

echo "=== 2. Boot Ubuntu 24.04 container (mounting ONLY server/cloud-init.yaml) ==="
docker run -d --name "$CONTAINER" --privileged -p "127.0.0.1:${UDP_HOST_PORT}:443/udp" \
  -v "$WORKDIR/server:/work:ro" ubuntu:24.04 sleep infinity >/dev/null
docker exec "$CONTAINER" bash -c '
set -eu
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq && apt-get install -y -qq --no-install-recommends nftables python3 python3-yaml curl ca-certificates iproute2 >/dev/null

echo "--- Start reachable IMDS control responder at 169.254.169.254:80 ---"
ip link add dummy0 type dummy
ip addr add 169.254.169.254/32 dev dummy0
ip link set dummy0 up
python3 -m http.server 80 --bind 169.254.169.254 >/dev/null 2>&1 &
sleep 1
curl -fsS --connect-timeout 2 http://169.254.169.254/ >/dev/null
echo "CONTROL CHECK OK: 169.254.169.254:80 reachable BEFORE nftables"

python3 - << "PY"
import os, subprocess, yaml
doc = yaml.safe_load(open("/work/cloud-init.yaml"))
for i, cmd in enumerate(doc["bootcmd"]):
    script = cmd[3].replace("systemctl enable --now nftables", "true")
    subprocess.run(["/bin/sh", "-eu", "-c", script], check=True)
    print(f"[bootcmd #{i}] OK", flush=True)
for wf in doc["write_files"]:
    os.makedirs(os.path.dirname(wf["path"]), exist_ok=True)
    open(wf["path"], "w").write(wf["content"])
    os.chmod(wf["path"], int(str(wf["permissions"]), 8))
script = doc["runcmd"][0][3].replace("systemctl daemon-reload", "true").replace("systemctl enable --now jimmyproof-server.service", "true")
subprocess.run(["/bin/sh", "-eu", "-c", script], check=True)
print("[runcmd] OK", flush=True)
PY
/usr/local/sbin/jp-check-nft && echo "JP-CHECK-NFT OK"
sha512sum -c /etc/jimmyproof/server.sha512
curl -fsS --connect-timeout 2 http://169.254.169.254/ >/dev/null && { echo "FAIL: IMDS still reachable!"; exit 1; } || echo "IMDS BLOCKED OK (control responder unreachable after nftables)"
'

echo "=== 3. Start jimmyproof-server and run host-to-container E2E ==="
docker exec -d "$CONTAINER" bash -c '/usr/local/bin/jimmyproof-server /etc/jimmyproof/server.json > /tmp/jp-server.log 2>&1'
sleep 2
docker exec "$CONTAINER" cat /tmp/jp-server.log
CARGO_TARGET_DIR="$REPO_ROOT/rust/target" cargo run --offline --manifest-path "$WORKDIR/cli/Cargo.toml" -- \
  connect "$WORKDIR/client/client.json" "127.0.0.1:${UDP_HOST_PORT}"

echo "=== DOCKER E2E PASSED 100% ==="
