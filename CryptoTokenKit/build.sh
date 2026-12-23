#!/bin/bash
# Compile only. Never install, launch, register or provision a token.
set -euo pipefail
cd "$(dirname "$0")"
out=$(mktemp -d)
host="$out/NailedLab.app/Contents"
driver="$host/PlugIns/NailedLabToken.appex/Contents"
mkdir -p "$driver/MacOS" "$host/MacOS"
flags=(-target arm64-apple-macos14 -warnings-as-errors -parse-as-library)
swiftc "${flags[@]}" Identity.swift LabStore.swift Certificate.swift Host.swift -o "$host/MacOS/NailedLab"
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
manifest "$host" io.github.olegman.NailedLab NailedLab APPL ''
manifest "$driver" io.github.olegman.NailedLab.Token NailedLabToken 'XPC!' ''
/usr/libexec/PlistBuddy -c "Merge Token.plist" "$driver/Info.plist"
plutil -lint "$driver/Info.plist"
echo "Compile-only bundle: $out/NailedLab.app"
