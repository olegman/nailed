#!/bin/bash
# One local TLS handshake. No server-side tunnel or listening on the LAN.
set -euo pipefail
umask 077
profile=NailedLab-TLS.ovpn
case "${1:-}" in
  --relay) prepare=no; profile=NailedXPC-Relay.ovpn ;;
  --debug) prepare=no; profile=NailedDebug.ovpn ;;
  --touch-id) prepare=no; profile=NailedLab-TouchID.ovpn ;;
  --prepare-only) prepare=yes ;;
  "") prepare=no ;;
  *) exit 2 ;;
esac
if [[ $prepare == no ]]; then
  vpn=$(command -v openvpn || true)
  if [[ -z $vpn ]] && command -v brew >/dev/null; then
    vpn="$(brew --prefix openvpn)/sbin/openvpn"
  fi
  [[ -x $vpn ]] || { echo "Install OpenVPN 2.6+ with brew install openvpn"; exit 1; }
fi
read -r -p 'Client SHA-256: ' fingerprint
[[ $fingerprint =~ ^([[:xdigit:]]{2}:){31}[[:xdigit:]]{2}$ ]] || { echo "Expected 32 colon-separated bytes"; exit 1; }
lab=$(mktemp -d)
cleanup() {
  if [[ -n ${server_pid:-} ]]; then
    kill -TERM "$server_pid" 2>/dev/null || true
    wait "$server_pid" || true
  fi
  rm -rf "$lab"
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP
cd "$lab"
cat > ca.cnf <<'CONFIG'
[req]
distinguished_name=dn
[dn]
[ca]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
[server]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
CONFIG
openssl req -new -x509 -sha256 -days 1 -nodes -newkey rsa:2048 -config ca.cnf -extensions ca \
  -subj /CN=NailedLab-Server-CA -keyout ca.key -out ca.pem
openssl req -new -sha256 -nodes -newkey rsa:2048 -config ca.cnf -subj /CN=NailedLab-Server \
  -keyout server.key -out server.csr
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -set_serial 2 -days 1 \
  -sha256 -extfile ca.cnf -extensions server -out server.pem
openssl verify -purpose sslserver -CAfile ca.pem server.pem
cat > "$profile" <<'PROFILE'
client
dev tun
proto tcp-client
remote 127.0.0.1 49171
nobind
remote-cert-tls server
verify-x509-name NailedLab-Server name
route-nopull
connect-retry-max 1
<ca>
PROFILE
cat ca.pem >> "$profile"
echo '</ca>' >> "$profile"
if [[ $prepare == yes ]]; then
  openssl x509 -in "$profile" -noout -subject
  exit 0
fi
echo "Import $lab/$profile and assign the lab token. Ctrl+C to stop."
open -R "$lab/$profile"
"$vpn" --dev null --local 127.0.0.1 --port 49171 --proto tcp-server \
  --tls-server --dh none --cert server.pem --key server.key \
  --peer-fingerprint "$fingerprint" --remote-cert-tls client \
  --data-ciphers AES-256-GCM --data-ciphers-fallback AES-256-GCM --verb 4 &
server_pid=$!
wait "$server_pid"
server_pid=
