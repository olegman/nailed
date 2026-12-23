#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
swiftc -warnings-as-errors Identity.swift LabStore.swift Certificate.swift Tests/Smoke.swift -o "$tmp/check"
"$tmp/check" "$tmp/test.der"
openssl x509 -inform DER -in "$tmp/test.der" -noout -purpose | grep -F "SSL client : Yes"
