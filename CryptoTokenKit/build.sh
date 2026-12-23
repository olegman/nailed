#!/bin/bash
# Compile only. Never install, launch, register or provision a token.
set -euo pipefail
cd "$(dirname "$0")"
out=$(mktemp -d)
host="$out/NailedLab.app/Contents"
driver="$host/PlugIns/NailedLabToken.appex/Contents"
mkdir -p "$driver/MacOS" "$host/MacOS"
flags=(-target arm64-apple-macos14 -warnings-as-errors -parse-as-library)
swiftc "${flags[@]}" Identity.swift LabStore.swift Host.swift -o "$host/MacOS/NailedLab"
swiftc "${flags[@]}" -application-extension -Xlinker -e -Xlinker _NSExtensionMain \
  Identity.swift LabStore.swift Driver.swift -o "$driver/MacOS/NailedLabToken"
manifest() {
  cat > "$1/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>$2</string>
<key>CFBundleExecutable</key><string>$3</string>
<key>CFBundleName</key><string>$3</string>
<key>CFBundlePackageType</key><string>$4</string>
<key>CFBundleVersion</key><string>1</string>
<key>CFBundleShortVersionString</key><string>0.1</string>
<key>LSMinimumSystemVersion</key><string>14.0</string>
$5
</dict></plist>
PLIST
  plutil -lint "$1/Info.plist"
}
manifest "$host" org.example.nailed.ctklab NailedLab APPL ''
manifest "$driver" org.example.nailed.ctklab.token NailedLabToken 'XPC!' '
<key>NSExtension</key><dict>
<key>NSExtensionPointIdentifier</key><string>com.apple.ctk-tokens</string>
<key>NSExtensionAttributes</key><dict>
<key>com.apple.ctk.class-id</key><string>org.example.nailed.ctklab.token</string>
<key>com.apple.ctk.driver-class</key><string>NailedLabDriver</string>
<key>com.apple.ctk.token-type</key><string>persistent</string>
</dict></dict>'
echo "Compile-only bundle: $out/NailedLab.app"
