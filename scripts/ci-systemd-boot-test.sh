#!/usr/bin/env bash
# CI systemd + cloud-init + second-boot + on-disk secret-absence E2E test (P0 #3 & P0 #5).
# Designed for native linux/amd64 Ubuntu 24.04 hosts (e.g. GitHub Actions ubuntu-latest)
# with Docker and a freshly built jimmyproof-server-linux-x86_64 binary.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SERVER_BIN="${1:?usage: ci-systemd-boot-test.sh <path-to-jimmyproof-server-linux-x86_64>}"
UDP_HOST_PORT="${UDP_HOST_PORT:-4445}"
HTTPS_PORT="${HTTPS_PORT:-18443}"
CONTAINER="jimmyproof-sysd-$$"
IMAGE="jimmyproof-sysd-ubuntu2404:ci"
WORKDIR="$(mktemp -d /tmp/jimmyproof-sysd.XXXXXX)"
HTTPS_PID=""

cleanup() {
  [ -n "$HTTPS_PID" ] && kill "$HTTPS_PID" 2>/dev/null || true
  docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
  rm -rf "$WORKDIR"
}
trap cleanup EXIT

mkdir -p "$WORKDIR/client" "$WORKDIR/server" "$WORKDIR/serve" "$WORKDIR/cli/src" "$WORKDIR/docker"
cp "$SERVER_BIN" "$WORKDIR/serve/jimmyproof-server-linux-x86_64"
SERVER_SHA512="$(sha512sum "$WORKDIR/serve/jimmyproof-server-linux-x86_64" | awk '{print $1}')"

echo "=== 1. Generate ephemeral TLS 1.3 test CA & serve freshly built server binary on Docker bridge ==="
DOCKER_GW="$(docker network inspect bridge --format '{{(index .IPAM.Config 0).Gateway}}')"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -days 1 -nodes \
  -subj "/CN=${DOCKER_GW}" -addext "subjectAltName=IP:${DOCKER_GW}" \
  -keyout "$WORKDIR/tls.key" -out "$WORKDIR/docker/jp-ci-test.crt" >/dev/null 2>&1

python3 - "$WORKDIR/serve" "$DOCKER_GW" "$HTTPS_PORT" "$WORKDIR/docker/jp-ci-test.crt" "$WORKDIR/tls.key" <<'PY' &
import http.server, os, ssl, sys
os.chdir(sys.argv[1])
srv = http.server.ThreadingHTTPServer((sys.argv[2], int(sys.argv[3])), http.server.SimpleHTTPRequestHandler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.minimum_version = ssl.TLSVersion.TLSv1_3
ctx.load_cert_chain(sys.argv[4], sys.argv[5])
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()
PY
HTTPS_PID=$!
sleep 1

echo "=== 2. Mint ephemeral identity + Lean-verified cloud-init.yaml ==="
cat > "$WORKDIR/cli/Cargo.toml" <<EOF
[package]
name = "jp_sysd_probe"
version = "0.1.0"
edition = "2021"
[dependencies]
anyhow = "1.0"
jimmyproof = { path = "$REPO_ROOT/rust" }
serde_json = "1.0"
tokio = { version = "1.44", features = ["rt-multi-thread", "macros", "time"] }
EOF
cp "$REPO_ROOT/rust/Cargo.lock" "$WORKDIR/cli/Cargo.lock"
cat > "$WORKDIR/cli/src/main.rs" <<'EOF'
use anyhow::Result;
use jimmyproof::{connect_client, mint_identity, ClientConfig};

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("mint") => {
            let (cli, ci) = mint_identity("ci-sysd", &args[2], &args[3])?;
            std::fs::write(format!("{}/client/client.json", args[4]), cli.as_str())?;
            std::fs::write(format!("{}/server/cloud-init.yaml", args[4]), ci.as_str())?;
        }
        Some("connect") => {
            let mut cfg: ClientConfig = serde_json::from_str(&std::fs::read_to_string(&args[2])?)?;
            cfg.server_addr = args[3].clone();
            let (_e1, c1, s1) = connect_client(&cfg).await?;
            println!("PASS 1 ENROLL OK: ip={} mtu={}", s1.assigned_vpn_ip, s1.mtu);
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
RELEASE_URL="https://${DOCKER_GW}:${HTTPS_PORT}/jimmyproof-server-linux-x86_64"
CARGO_TARGET_DIR="$REPO_ROOT/rust/target" cargo run --locked --manifest-path "$WORKDIR/cli/Cargo.toml" -- \
  mint "$RELEASE_URL" "$SERVER_SHA512" "$WORKDIR"
ENROLL_SECRET="$(python3 -c "import json; print(json.load(open('$WORKDIR/client/client.json'))['enrollment_secret_hex'])")"
test "${#ENROLL_SECRET}" -eq 64

echo "=== 3. Build systemd + cloud-init Ubuntu 24.04 image & boot PID 1 /sbin/init ==="
cat > "$WORKDIR/docker/Dockerfile" <<'EOF'
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update -qq && \
    apt-get install -y -qq --no-install-recommends \
      systemd systemd-sysv dbus cloud-init nftables python3 curl ca-certificates iproute2 && \
    rm -rf /var/lib/apt/lists/*
COPY jp-ci-test.crt /usr/local/share/ca-certificates/jp-ci-test.crt
RUN update-ca-certificates
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
EOF
docker build -q -t "$IMAGE" "$WORKDIR/docker" >/dev/null
docker run -d --name "$CONTAINER" --privileged --cgroupns=host \
  -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
  -p "127.0.0.1:${UDP_HOST_PORT}:443/udp" \
  -v "$WORKDIR/server:/seed-ro:ro" \
  "$IMAGE" >/dev/null

for _ in $(seq 1 30); do
  if docker exec "$CONTAINER" systemctl is-system-running >/dev/null 2>&1 || \
     docker exec "$CONTAINER" systemctl status >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

echo "=== 4. Boot 1: IMDS control responder -> real cloud-init -> real systemd ==="
docker exec "$CONTAINER" bash -c '
set -eu
# Reachable IMDS control responder BEFORE nftables
ip link add dummy0 type dummy
ip addr add 169.254.169.254/32 dev dummy0
ip link set dummy0 up
python3 -m http.server 80 --bind 169.254.169.254 >/dev/null 2>&1 &
sleep 1
curl -fsS --connect-timeout 2 http://169.254.169.254/ >/dev/null
echo "CONTROL CHECK OK: 169.254.169.254:80 reachable BEFORE cloud-init"

# Feed exact emitted cloud-init.yaml to real cloud-init NoCloud datasource
mkdir -p /var/lib/cloud/seed/nocloud
printf "instance-id: jp-ci-1\nlocal-hostname: jp-ci\n" > /var/lib/cloud/seed/nocloud/meta-data
cp /seed-ro/cloud-init.yaml /var/lib/cloud/seed/nocloud/user-data
cloud-init clean --logs
cloud-init init --local
cloud-init init
cloud-init modules --mode=config
cloud-init modules --mode=final

# Verify real systemd units & hardening
systemctl is-active nftables.service
systemctl is-active jimmyproof-server.service
UID_VAL="$(systemctl show -p UID --value jimmyproof-server.service)"
echo "jimmyproof-server.service running with DynamicUser UID=$UID_VAL"
test -n "$UID_VAL" && test "$UID_VAL" != "0" && test "$UID_VAL" != "[not set]"
/usr/local/sbin/jp-check-nft && echo "BOOT 1 JP-CHECK-NFT OK"
sha512sum -c /etc/jimmyproof/server.sha512
ip addr show tun0 | grep -q "10.66.0.1/24"
# Verify ExecStartPost deleted /etc/jimmyproof/server.json after LoadCredential
test ! -e /etc/jimmyproof/server.json && echo "SERVER.JSON SCRUBBED FROM DISK OK"
# Verify IMDS control responder is now BLOCKED
curl -fsS --connect-timeout 2 http://169.254.169.254/ >/dev/null && { echo "FAIL: IMDS reachable!"; exit 1; } || echo "BOOT 1 IMDS BLOCKED OK"
'

echo "=== 5. P0 #3: Verify ZERO on-disk copies of enrollment_secret_hex remain ==="
docker exec -e "ENROLL_SECRET=${ENROLL_SECRET}" "$CONTAINER" bash -c '
set -eu
if grep -rn "$ENROLL_SECRET" /etc/jimmyproof /var/lib/cloud/instance /var/lib/cloud/instances /tmp /var/log 2>/dev/null; then
  echo "FAIL: enrollment_secret_hex found on disk!"
  exit 1
fi
echo "ON-DISK SECRET ABSENCE VERIFIED (0 matches)"
'

echo "=== 6. Host-to-systemd-container wire v2 enrollment + pinned reconnect ==="
CARGO_TARGET_DIR="$REPO_ROOT/rust/target" cargo run --locked --manifest-path "$WORKDIR/cli/Cargo.toml" -- \
  connect "$WORKDIR/client/client.json" "127.0.0.1:${UDP_HOST_PORT}"

echo "=== 7. Verify Restart=no (killed server stays stopped, no silent key rotation) ==="
docker exec "$CONTAINER" bash -c '
set -eu
MPID="$(systemctl show -p MainPID --value jimmyproof-server.service)"
test "$MPID" -gt 1
kill -9 "$MPID"
sleep 2
if systemctl is-active --quiet jimmyproof-server.service; then
  echo "FAIL: jimmyproof-server restarted despite Restart=no!"
  exit 1
fi
echo "RESTART=NO VERIFIED"
'

echo "=== 8. Boot 2 (real container reboot): verify nftables, jp-check-nft, IMDS denial, secret absence ==="
docker restart "$CONTAINER" >/dev/null
for _ in $(seq 1 30); do
  if docker exec "$CONTAINER" systemctl is-active --quiet nftables.service 2>/dev/null; then
    break
  fi
  sleep 1
done
docker exec -e "ENROLL_SECRET=${ENROLL_SECRET}" "$CONTAINER" bash -c '
set -eu
systemctl is-active nftables.service
/usr/local/sbin/jp-check-nft && echo "BOOT 2 JP-CHECK-NFT OK"
# Re-attach IMDS control responder on Boot 2 and verify nftables blocks it immediately
ip link add dummy0 type dummy
ip addr add 169.254.169.254/32 dev dummy0
ip link set dummy0 up
python3 -m http.server 80 --bind 169.254.169.254 >/dev/null 2>&1 &
sleep 1
curl -fsS --connect-timeout 2 http://169.254.169.254/ >/dev/null && { echo "FAIL: IMDS reachable on Boot 2!"; exit 1; } || echo "BOOT 2 IMDS BLOCKED OK"
test ! -e /etc/jimmyproof/server.json
if grep -rn "$ENROLL_SECRET" /etc/jimmyproof /var/lib/cloud/instance /var/lib/cloud/instances /tmp /var/log 2>/dev/null; then
  echo "FAIL: enrollment_secret_hex found on disk on Boot 2!"
  exit 1
fi
echo "BOOT 2 SECRET ABSENCE VERIFIED"
'
echo "=== CI SYSTEMD BOOT + REBOOT + SECRET ABSENCE E2E PASSED 100% ==="
