#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
bash -n run.sh
plutil -lint *.entitlements Token.plist NailedXPC.xcodeproj/project.pbxproj
flags=(-parse-as-library -warnings-as-errors -target arm64-apple-macos14)
swiftc "${flags[@]}" -application-extension Common.swift Driver.swift -Xlinker -e -Xlinker _NSExtensionMain -o "$out/token"
swiftc "${flags[@]}" -D NAILED_CTK_DEBUG Common.swift Host.swift ../CryptoTokenKit/Certificate.swift -o "$out/host"
swiftc "${flags[@]}" Common.swift Control.swift -o "$out/control"
swiftc "${flags[@]}" -D TEST -D NAILED_CTK_DEBUG Common.swift Host.swift ../CryptoTokenKit/Certificate.swift Tests.swift -o "$out/tests"
openssl x509 -in /etc/ssl/cert.pem -outform DER -out "$out/sample.der"
"$out/tests" "$out/sample.der"
swiftc "${flags[@]}" -D TEST -D NAILED_CTK_DEBUG Common.swift Host.swift ../CryptoTokenKit/Certificate.swift Local.swift -o "$out/local"
"$out/local" "$out/sample.der" | grep -Fx 'PASS anonymous XPC'
PLAN_ONLY=1 bash run.sh ABCDE12345 certificate
PLAN_ONLY=1 bash run.sh ABCDE12345 relay "$(printf 'AA:%.0s' {1..31})AA"
bash -n ../CryptoTokenKit/tls-lab.sh
