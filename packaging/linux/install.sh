#!/bin/sh
# NotifyWizard installer for systemd-based Linux (x86_64 / aarch64).
#
#   sudo ./install.sh                 # install hub + connector (single machine test setup)
#   sudo ./install.sh --hub           # hub only
#   sudo ./install.sh --connector     # connector only (LAN box next to your *Arr apps)
#   sudo ./install.sh --uninstall     # remove binary + units (keeps /etc and /var/lib data)
#   sudo ./install.sh --host notify.lan   # name/IP for the hub's HTTPS URL (default: first host IP)
#
# Idempotent: existing keys, env files and configs are never overwritten.
set -eu

ROLE_HUB=1
ROLE_CONN=1
UNINSTALL=0
HOST=""
while [ $# -gt 0 ]; do
  a=$1; shift
  case "$a" in
    --host) HOST=${1:-}; shift || true ;;
    --host=*) HOST=${a#--host=} ;;
    --hub) ROLE_HUB=1; ROLE_CONN=0 ;;
    --connector) ROLE_HUB=0; ROLE_CONN=1 ;;
    --uninstall) UNINSTALL=1 ;;
    -h|--help) sed -n '2,11p' "$0"; exit 0 ;;
    *) echo "unknown option: $a" >&2; exit 2 ;;
  esac
done
case "$HOST" in *[!A-Za-z0-9.:-]*) echo "invalid --host: $HOST" >&2; exit 2 ;; esac

[ "$(id -u)" -eq 0 ] || { echo "run as root (sudo)" >&2; exit 1; }
command -v systemctl >/dev/null || { echo "systemd is required" >&2; exit 1; }

HERE=$(cd "$(dirname "$0")" && pwd)
BIN=/usr/local/bin/notifywizard
ETC=/etc/notifywizard
UNITDIR=/etc/systemd/system
DOC=/usr/share/doc/notifywizard

if [ "$UNINSTALL" -eq 1 ]; then
  for u in notifywizard-hub notifywizard-connector; do
    systemctl disable --now "$u" 2>/dev/null || true
    rm -f "$UNITDIR/$u.service"
  done
  systemctl daemon-reload
  rm -f "$BIN"; rm -rf "$DOC"
  echo "Removed binary and units. Config ($ETC) and data (/var/lib/notifywizard) were kept."
  echo "Delete them manually to wipe everything: rm -rf $ETC /var/lib/notifywizard"
  exit 0
fi

case "$(uname -m)" in
  x86_64|amd64) ARCH=x86_64 ;;
  aarch64|arm64) ARCH=aarch64 ;;
  *) echo "unsupported architecture: $(uname -m)" >&2; exit 1 ;;
esac

SRC=""
for c in "$HERE/notifywizard-linux-$ARCH" "$HERE/../notifywizard-linux-$ARCH" "$HERE/notifywizard" "$HERE/../notifywizard"; do
  [ -f "$c" ] && { SRC=$c; break; }
done
[ -n "$SRC" ] || { echo "binary notifywizard-linux-$ARCH not found next to install.sh" >&2; exit 1; }

if [ -f "$HERE/SHA256SUMS" ] || [ -f "$HERE/../SHA256SUMS" ]; then
  SUMS=$( [ -f "$HERE/SHA256SUMS" ] && echo "$HERE/SHA256SUMS" || echo "$HERE/../SHA256SUMS" )
  want=$(grep " $(basename "$SRC")\$" "$SUMS" | cut -d' ' -f1 || true)
  if [ -n "$want" ]; then
    got=$(sha256sum "$SRC" | cut -d' ' -f1)
    [ "$want" = "$got" ] || { echo "checksum mismatch for $SRC" >&2; exit 1; }
    echo "checksum OK"
  fi
fi

echo "==> installing $SRC -> $BIN"
install -m 0755 -o root -g root "$SRC" "$BIN"

if ! id notifywizard >/dev/null 2>&1; then
  echo "==> creating system user notifywizard"
  useradd --system --no-create-home --home-dir /var/lib/notifywizard --shell /usr/sbin/nologin notifywizard 2>/dev/null \
    || useradd -r -M -d /var/lib/notifywizard -s /sbin/nologin notifywizard
fi

install -d -m 0750 -o root -g notifywizard "$ETC"
install -d -m 0755 "$DOC"
for f in LINUX_INSTALL.md README.md; do
  [ -f "$HERE/$f" ] && install -m 0644 "$HERE/$f" "$DOC/$f"
done

newkey() { # $1 file, $2 kid
  if [ ! -f "$1" ]; then
    umask 077; "$BIN" genkey "$2" > "$1"; chown root:root "$1"; chmod 0600 "$1"
    echo "==> generated master key $1  (BACK THIS UP: without it the data cannot be decrypted)"
  fi
}

if [ -z "$HOST" ]; then
  HOST=$(hostname -I 2>/dev/null | awk '{print $1}')
  [ -n "$HOST" ] || HOST=127.0.0.1
fi
URLHOST=$HOST
case "$HOST" in *:*) URLHOST="[$HOST]" ;; esac

if [ "$ROLE_HUB" -eq 1 ]; then
  newkey "$ETC/hub.keys" hub1
  if [ ! -f "$ETC/hub.env" ]; then
    tok=$("$BIN" gentoken)
    sed -e "s/^NOTIFYWIZARD_SETUP_TOKEN=.*/NOTIFYWIZARD_SETUP_TOKEN=$tok/" -e "s/__HOST__/$URLHOST/g" \
      "$HERE/hub.env.example" > "$ETC/hub.env"
    chown root:notifywizard "$ETC/hub.env"; chmod 0640 "$ETC/hub.env"
    echo "==> wrote $ETC/hub.env (setup token: $tok)"
  fi
  install -m 0644 "$HERE/notifywizard-hub.service" "$UNITDIR/notifywizard-hub.service"
fi

if [ "$ROLE_CONN" -eq 1 ]; then
  newkey "$ETC/connector.keys" conn1
  if [ ! -f "$ETC/connector.toml" ]; then
    sed "s/__HOST__/$URLHOST/g" "$HERE/connector.toml.example" > "$ETC/connector.toml"
    if [ "$ROLE_HUB" -ne 1 ]; then
      # Remote hub: its CA must be pasted inline (hub_ca) from the enrollment snippet.
      sed -i 's|^hub_ca_file = |#hub_ca_file = |' "$ETC/connector.toml"
    fi
    chown root:notifywizard "$ETC/connector.toml"; chmod 0640 "$ETC/connector.toml"
    echo "==> wrote $ETC/connector.toml (paste the enrollment token from the hub before starting)"
  fi
  [ -f "$ETC/connector.env" ] || install -m 0640 -o root -g notifywizard "$HERE/connector.env.example" "$ETC/connector.env"
  install -m 0644 "$HERE/notifywizard-connector.service" "$UNITDIR/notifywizard-connector.service"
fi

systemctl daemon-reload
"$BIN" version

echo
echo "Next steps:"
if [ "$ROLE_HUB" -eq 1 ]; then
  echo "  1. Review $ETC/hub.env (NOTIFYWIZARD_PUBLIC_URL / NOTIFYWIZARD_TLS), then: systemctl enable --now notifywizard-hub"
  echo "  2. Open https://$URLHOST:8443/setup and use NOTIFYWIZARD_SETUP_TOKEN from $ETC/hub.env"
  echo "     Built-in HTTPS uses its own CA: import /var/lib/notifywizard/hub/internal-ca.pem in your browser"
  echo "     (check the SHA-256 fingerprint: journalctl -u notifywizard-hub | grep fingerprint)"
fi
if [ "$ROLE_CONN" -eq 1 ]; then
  echo "  3. Hub UI -> Connections -> Add connector; copy enrollment_token (and, for a remote hub, hub_url + hub_ca)"
  echo "     into $ETC/connector.toml"
  echo "     then: systemctl enable --now notifywizard-connector"
fi
echo "  Logs: journalctl -u notifywizard-hub -u notifywizard-connector -f"
echo "  Guide: $DOC/LINUX_INSTALL.md"
