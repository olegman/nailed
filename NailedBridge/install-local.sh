#!/bin/bash
# Install a first local development build without altering Xcode settings.
set -euo pipefail
umask 077
stop() { echo "STOP: $*" >&2; exit 1; }
[[ $EUID != 0 ]] || stop "Run without sudo"
[[ $# == 1 && $1 =~ ^[A-Z0-9]{10}$ ]] || stop "Usage: bash install-local.sh TEAMID"
team=$1
cd "$(dirname "$0")"
dest="$HOME/Applications/NailedBridge.app"
check_destination() {
  [[ ! -e $dest && ! -L $dest ]] || stop "Already installed at $dest. No files replaced."
  if /usr/bin/pgrep -u "$UID" -x NailedBridge >/dev/null; then
    stop "Quit Nailed Bridge and wait for its signer to exit first."
  fi
}
check_destination
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
xcodebuild -quiet -project NailedBridge.xcodeproj -scheme NailedBridge \
  -configuration Release -destination 'platform=macOS,arch=arm64' \
  -derivedDataPath "$work/build" DEVELOPMENT_TEAM="$team" \
  CODE_SIGN_IDENTITY="Apple Development" CODE_SIGN_STYLE=Automatic build
app="$work/build/Build/Products/Release/NailedBridge.app"
id=io.github.olegman.NailedBridge
verify() {
  /usr/bin/codesign --verify --strict -R="anchor apple generic and identifier \"$2\" and certificate leaf[subject.OU] = \"$team\"" "$1"
}
verify "$app/Contents/PlugIns/NailedBridgeToken.appex" "$id.Token"
verify "$app" "$id"
check_destination
mkdir -p "$HOME/Applications"
/bin/mv -n "$app" "$dest"
[[ ! -e $app ]] || stop "Could not install Bridge"
echo "Installed $dest"
/usr/bin/open "$dest"
