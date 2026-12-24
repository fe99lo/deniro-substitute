#!/usr/bin/env bash
# install.sh — deploy the Substitute leg on any Linux host (x86_64).
# Assumes the release tarball is extracted in the current directory
# (binaries + deploy/ inside), or builds from source if cargo is present.
#
#   sudo ./deploy/install.sh
#
# After install:
#   1. put your admin public keys into /etc/substitute/admin_pubkeys.txt
#   2. set a real node token:   edit /etc/default/substitute
#   3. systemctl enable --now substitute-node substitute-gateway
#   4. sub-gateway pubkey (logged at boot) goes into admin_pubkeys.txt too
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "run as root (sudo)"; exit 1
fi

BIN_DIR=/usr/local/bin
ETC_DIR=/etc/substitute
VAR_DIR=/var/lib/substitute

if [[ -x ./sub-node ]]; then
  cp ./sub-node ./sub-gateway ./sub-slice "$BIN_DIR/"
elif command -v cargo >/dev/null; then
  (cd "$(dirname "$0")/.." && cargo build --release -p sub-node -p sub-gateway -p sub-slice)
  cp target/release/sub-node target/release/sub-gateway target/release/sub-slice "$BIN_DIR/"
else
  echo "no binaries and no cargo — download a release tarball first"; exit 1
fi

useradd --system --home /var/lib/substitute --shell /usr/sbin/nologin substitute 2>/dev/null || true
mkdir -p "$ETC_DIR" "$VAR_DIR/node" "$VAR_DIR/gateway"
chown -R substitute:substitute "$VAR_DIR"
touch "$ETC_DIR/admin_pubkeys.txt"
chmod 640 "$ETC_DIR/admin_pubkeys.txt"

if [[ ! -f "$ETC_DIR/node.env" ]]; then
  NODE_TOKEN=$(head -c 24 /dev/urandom | xxd -p | head -1)
  cat > "$ETC_DIR/node.env" <<EOF
# sourced by systemd units via EnvironmentFile (edit to rotate tokens)
SUB_NODE_TOKEN=$NODE_TOKEN
SUB_MODE=origin
SUB_ORIGIN_URL=https://deniro.onrender.com
SUB_NODES=node-a=http://127.0.0.1:7331
EOF
  chmod 600 "$ETC_DIR/node.env"
  echo "wrote $ETC_DIR/node.env with a fresh node token"
fi

cp "$(dirname "$0")/systemd/substitute-node.service" /etc/systemd/system/
cp "$(dirname "$0")/systemd/substitute-gateway.service" /etc/systemd/system/
# wire the env file into the units
sed -i '/^Environment=SUB_NODE_TOKEN/d' /etc/systemd/system/substitute-*.service
sed -i '/^\[Service\]/a EnvironmentFile=/etc/substitute/node.env' /etc/systemd/system/substitute-*.service

systemctl daemon-reload
echo
echo "installed. next steps:"
echo "  1) nano $ETC_DIR/admin_pubkeys.txt   # paste your subctl public key(s)"
echo "  2) systemctl enable --now substitute-node substitute-gateway"
echo "  3) journalctl -u substitute-gateway | grep pubkey   # add gateway key to admin_pubkeys.txt"
echo "  4) subctl switch --key admin.seed --gateway http://127.0.0.1:8080 --leg substitute"
