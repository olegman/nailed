#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
swiftc -warnings-as-errors Identity.swift Tests/Smoke.swift -o "$tmp/check"
openssl req -new -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -pkeyopt ec_param_enc:named_curve -nodes \
  -keyout /dev/null -subj /CN=NailedLabTest -days 1 -outform DER -out "$tmp/test.der"
"$tmp/check" "$tmp/test.der"
