#!/usr/bin/env bash
# Installs the nightly log transfer on the VPS. Safe to run again.
# It only reads from the Cowrie container and never restarts or changes it.
#   bash install.sh <commit or branch of delear.dev>
set -euo pipefail
ref="${1:?Give the commit to install from}"
base="https://raw.githubusercontent.com/cyb3rmik3/delear.dev/$ref/vps"

[ "$(id -u)" = 0 ] || { echo "Run this as root."; exit 1; }
for tool in docker git python3 ssh ssh-keygen curl ip; do
  command -v "$tool" >/dev/null || { echo "Missing: $tool (apt install git openssh-client curl iproute2)"; exit 1; }
done
docker inspect cowrie >/dev/null || { echo "No container named cowrie."; exit 1; }

tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
for f in delear_logs.py delear-logs.service delear-logs.timer; do
  curl -fsSL "$base/$f" -o "$tmp/$f"
done

install -d -m 700 /etc/delear /var/lib/delear
install -D -m 755 "$tmp/delear_logs.py" /usr/local/lib/delear/delear_logs.py
install -m 644 "$tmp/delear-logs.service" "$tmp/delear-logs.timer" /etc/systemd/system/

# GitHub's published host key:
# https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/githubs-ssh-key-fingerprints
echo "github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl" > /etc/delear/known_hosts
[ -f /etc/delear/deploy_key ] || ssh-keygen -q -t ed25519 -N "" -C delear-vps -f /etc/delear/deploy_key
systemctl daemon-reload

echo "Copying the finished days out of the container (nothing is sent yet)..."
umask 077
HOME=/var/lib/delear python3 -I /usr/local/lib/delear/delear_logs.py --no-push || true

echo
echo "Add this deploy key to delear-logs, with write access:"
echo
cat /etc/delear/deploy_key.pub
