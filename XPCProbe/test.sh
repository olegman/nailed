#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
bash -n run.sh
plutil -lint *.entitlements Token.plist NailedXPC.xcodeproj/project.pbxproj
flags=(-parse-as-library -warnings-as-errors -target arm64-apple-macos14)
swiftc "${flags[@]}" -application-extension Common.swift Driver.swift -Xlinker -e -Xlinker _NSExtensionMain -o "$out/token"
swiftc "${flags[@]}" Common.swift Host.swift -o "$out/host"
swiftc "${flags[@]}" Common.swift Control.swift -o "$out/control"
swiftc "${flags[@]}" -D TEST Common.swift Host.swift Tests.swift -o "$out/tests"
"$out/tests"
swiftc "${flags[@]}" -D TEST Common.swift Host.swift Local.swift -o "$out/local"
"$out/local" | grep -Fx 'PASS anonymous XPC'
PLAN_ONLY=1 bash run.sh ABCDE12345
