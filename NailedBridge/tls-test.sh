#!/bin/bash
# Home test Mac only. Never use a production identity.
set -euo pipefail
umask 077
stop() { echo "STOP: $*" >&2; exit 1; }
[[ $# == 0 || ( $# == 1 && $1 == --init ) ]] || stop "Usage: bash tls-test.sh [--init]"
[[ $EUID != 0 ]] || stop "Run as your test user"
app=/Applications/nailed.app
cli=$app/Contents/MacOS/nailed
/usr/bin/codesign --verify --strict -R='anchor apple generic and identifier "com.ne-bknn.nailed" and certificate leaf[subject.OU] = "6RQQWGRA2K"' "$app"
# Release builds embed the exact git tag, including its leading v.
version=$("$cli" --version) || stop "nailed --version failed"
case "$version" in
  1.4.0|v1.4.0) ;;
  *) stop "Expected nailed 1.4.0 or v1.4.0, got $(printf '%q' "$version")" ;;
esac
vpn=$(command -v openvpn || true)
if [[ -z $vpn ]] && command -v brew >/dev/null; then
  vpn="$(brew --prefix openvpn)/sbin/openvpn"
fi
[[ -x $vpn ]] || stop "Install OpenVPN 2.6+ with brew install openvpn"
# Help text is not a capability list. The TLS server always requires the pin.
vpn_info=$("$vpn" --version 2>&1 || true)
vpn_banner=${vpn_info%%$'\n'*}
echo "Server: $vpn ($vpn_banner)"
[[ $vpn_banner =~ ^OpenVPN[[:space:]]2\.([0-9]+)\. && ${BASH_REMATCH[1]} -ge 6 ]] ||
  stop "Expected OpenVPN 2.6+ from Homebrew"
empty_only() {
  local state
  state=$("$cli" status)
  [[ $state == "Identity: not found
  No Secure Enclave key pair exists. Run 'generate-identity' to create one." ]] || stop "Existing or unknown identity. No replacement allowed."
}
if [[ ${1:-} == --init ]]; then
  empty_only
  echo "Home test Mac only. This creates a persistent key in the official nailed."
  echo "nailed clears old records with its identity tag. Do not run other setup concurrently."
  read -r -p "Type HOME to continue: " answer
  [[ $answer == HOME ]] || stop "Cancelled"
fi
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
run=$(uuidgen | cut -c1-8)
profile=NailedBridge-$run.ovpn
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
[client]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=clientAuth
CONFIG
openssl req -new -x509 -sha256 -days 7 -nodes -newkey rsa:2048 -config ca.cnf -extensions ca \
  -subj /CN=NailedBridge-Test-CA -keyout ca.key -out ca.pem
openssl req -new -sha256 -nodes -newkey rsa:2048 -config ca.cnf -subj /CN=NailedBridge-Server \
  -keyout server.key -out server.csr
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -set_serial 2 -days 7 \
  -sha256 -extfile ca.cnf -extensions server -out server.pem
openssl verify -purpose sslserver -CAfile ca.pem server.pem
if [[ ${1:-} == --init ]]; then
  empty_only
  "$cli" generate-identity --type application-password </dev/null
  "$cli" generate-csr "NailedBridge-$run" -o request.pem
  openssl x509 -req -in request.pem -CA ca.pem -CAkey ca.key -set_serial 3 -days 7 \
    -sha256 -extfile ca.cnf -extensions client -out client.pem
  openssl verify -purpose sslclient -CAfile ca.pem client.pem
  openssl req -in request.pem -noout -pubkey > csr.pub
  openssl x509 -in client.pem -noout -pubkey > client.pub
  cmp csr.pub client.pub
  "$cli" import-certificate client.pem
fi
state=$("$cli" status)
[[ $state == "Identity: present"* && $state == *"Protection:  application-password"* && $state == *"Certificate: imported"* ]] || stop "Expected initialized test identity"
"$cli" export-certificate -o actual.pem
if [[ -f client.pem ]]; then
  openssl x509 -in actual.pem -outform DER -out actual.der
  openssl x509 -in client.pem -outform DER -out client.der
  cmp actual.der client.der
fi
openssl x509 -in actual.pem -checkend 0 -noout
cn=$(openssl x509 -in actual.pem -noout -nameopt RFC2253 -subject | sed 's/^subject= *CN=//')
issuer=$(openssl x509 -in actual.pem -noout -nameopt RFC2253 -issuer | sed 's/^issuer= *//')
[[ $cn =~ ^NailedBridge-[[:xdigit:]]{8}$ && $issuer == CN=NailedBridge-Test-CA ]] || stop "Unexpected certificate"
fingerprint=$(openssl x509 -in actual.pem -noout -fingerprint -sha256 | cut -d= -f2)
[[ $fingerprint =~ ^([[:xdigit:]]{2}:){31}[[:xdigit:]]{2}$ ]] || stop "Invalid SHA-256"
cat > "$profile" <<'PROFILE'
client
dev tun
proto tcp-client
remote 127.0.0.1 49171
nobind
remote-cert-tls server
verify-x509-name NailedBridge-Server name
route-nopull
connect-retry-max 1
<ca>
PROFILE
cat ca.pem >> "$profile"
echo '</ca>' >> "$profile"
"$vpn" --dev null --local 127.0.0.1 --port 49171 --proto tcp-server \
  --tls-server --dh none --cert server.pem --key server.key \
  --peer-fingerprint "$fingerprint" --remote-cert-tls client \
  --data-ciphers AES-256-GCM --data-ciphers-fallback AES-256-GCM --verb 4 >server.log 2>&1 &
server_pid=$!
for ((i=0;i<50;i++)); do
  grep -q 'Listening for incoming TCP connection' server.log && break
  kill -0 "$server_pid" 2>/dev/null || break
  sleep 0.2
done
if ! grep -q 'Listening for incoming TCP connection' server.log; then
  tail -15 server.log
  stop "Loopback server failed to start"
fi
echo "Hardware Token: $cn"
echo "SHA-256: $fingerprint"
echo "Compare in Bridge, enable Touch ID, import $lab/$profile and connect once."
open -R "$lab/$profile"
while true; do
  if grep -Fq "[$cn] Peer Connection Initiated with [AF_INET]127.0.0.1:" server.log; then
    echo "PASS: loopback TLS with $cn. Disconnect the test profile."
    exit 0
  fi
  kill -0 "$server_pid" 2>/dev/null || break
  if grep -q 'TLS handshake failed' server.log; then break; fi
  sleep 0.5
done
tail -25 server.log
stop "TLS handshake not confirmed"
