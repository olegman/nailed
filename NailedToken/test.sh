#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
plutil -lint nailed.xcodeproj/project.pbxproj NailedToken/{Host.entitlements,Token.entitlements,Info.plist}
if grep -q 'keychain-access-groups' NailedToken/Token.entitlements; then
    echo "The XPC extension must not share the host Keychain group."
    exit 1
fi
for file in NailedToken/{Host,Token}.entitlements; do
    /usr/libexec/PlistBuddy -c 'Print :com.apple.security.application-groups:0' "$file" |
        grep -Fx '$(DEVELOPMENT_TEAM).io.github.olegman.NailedDebug.XPC' >/dev/null
done
swiftc -warnings-as-errors -application-extension -parse-as-library NailedToken/{Driver,TokenAccess}.swift \
    -Xlinker -e -Xlinker _NSExtensionMain -o "$tmp/Token"
swiftc -warnings-as-errors -D NAILED_CTK_DEBUG NailedToken/{TokenAccess,Smoke}.swift \
    CryptoTokenKit/Certificate.swift -o "$tmp/Smoke"
"$tmp/Smoke"
