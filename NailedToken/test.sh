#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
plutil -lint nailed.xcodeproj/project.pbxproj NailedToken/{Host.entitlements,Token.entitlements,Info.plist}
swiftc -warnings-as-errors -application-extension -parse-as-library NailedToken/{Driver,TokenAccess}.swift \
    -Xlinker -e -Xlinker _NSExtensionMain -o "$tmp/Token"
swiftc -warnings-as-errors -D NAILED_CTK_DEBUG NailedToken/{TokenAccess,Smoke}.swift \
    CryptoTokenKit/Certificate.swift -o "$tmp/Smoke"
"$tmp/Smoke"
