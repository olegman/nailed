#!/bin/bash
# Import-only profile for the certificate picker. No VPN server or real CA.
set -euo pipefail
umask 077
cd "$(dirname "$0")"
out=$(mktemp -d)
profile="$out/NailedLab.ovpn"
cat > "$profile" <<'PROFILE'
client
dev tun
proto tcp-client
remote 127.0.0.1 65534
nobind
remote-cert-tls server
route-nopull
<ca>
PROFILE
openssl req -new -x509 -nodes -newkey rsa:2048 -sha256 -days 7 \
  -subj /CN=NailedLab-Disposable-CA -keyout /dev/null >> "$profile"
echo '</ca>' >> "$profile"
echo "$profile"
