#!/bin/bash
set -euo pipefail
umask 077
cd "$(dirname "$0")"
team=${1:-}
[[ $team =~ ^[A-Z0-9]{10}$ ]] || { echo "Usage: bash run.sh TEAMID"; exit 2; }
mode=${2:-extension}
[[ $mode == extension || $mode == certificate || $mode == relay ]] || exit 2
root=$(mktemp -d)
domain="gui/$(id -u)"
service="$team.io.github.olegman.NailedXPC.ping"
label="io.github.olegman.NailedXPC.$(uuidgen)"
registered=0
relay_id=
if [[ $mode == relay ]]; then
    fingerprint=${3:-}
    [[ $fingerprint =~ ^([0-9A-F]{2}:){31}[0-9A-F]{2}$ ]] || { echo "Missing test certificate SHA-256"; exit 2; }
fi
unload() {
    if [[ $registered == 1 ]]; then
        if ! launchctl bootout "$domain/$label"; then
            echo "Check cleanup with launchctl print $domain/$label"
            echo "If still present run launchctl bootout $domain/$label"
            return 1
        fi
        registered=0
    fi
}
# Poll only complete lines. Keep the files for the final summary on EXIT.
relay_seen=0
tls_seen=0
show_progress() {
    local end
    end=$(wc -l < "$root/relay.out")
    if (( end > relay_seen )); then
        awk -v lo="$relay_seen" -v hi="$end" 'NR>lo && NR<=hi && /^(PASS:|STOP:)/' "$root/relay.out"
        relay_seen=$end
    fi
    end=$(wc -l < "$root/tls.log")
    if (( end > tls_seen )); then
        awk -v lo="$tls_seen" -v hi="$end" 'NR>lo && NR<=hi && /VERIFY|[Ff]ingerprint|TLS Error|OpenSSL:|Peer Connection Initiated|[Ee]rror/ {print "[TLS]", $0}' "$root/tls.log"
        tls_seen=$end
    fi
}
relay_summary() {
    printf '\n--- XPC relay ---\n'
    cat "$root/relay.out"
    if [[ -s $root/relay.err ]]; then tail -10 "$root/relay.err"; fi
    echo "--- TLS server ---"
    awk 'NR==FNR {n=NR; next}
         FNR>n-18 || /VERIFY|[Ff]ingerprint|TLS Error|OpenSSL:|Peer Connection Initiated/' \
        "$root/tls.log" "$root/tls.log" | tail -40
    echo "--- End diagnostics ---"
}
cleanup() {
    trap '' INT TERM HUP
    if [[ -n ${source_pid:-} ]]; then wait "$source_pid" || true; fi
    if [[ -n ${tls_pid:-} ]]; then
        kill -TERM "$tls_pid" 2>/dev/null || true
        wait "$tls_pid" || true
    fi
    local failed=0
    unload || failed=1
    if [[ -n ${tls_pid:-} ]]; then relay_summary || true; fi
    if [[ -n $relay_id && ${PLAN_ONLY:-0} != 1 ]]; then
        if ! "$app/Contents/MacOS/NailedXPC" cleanup "$relay_id"; then
            echo "Retry cleanup: '$app/Contents/MacOS/NailedXPC' cleanup '$relay_id'"
            failed=1
        else
            echo "Temporary relay PIN and token cleared."
        fi
    fi
    if [[ $failed != 0 ]]; then exit 1; fi
    rm -rf "$root"
    if [[ ${PLAN_ONLY:-0} != 1 ]]; then echo "Test services unloaded."; fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP
# Only the relay host needs a private Keychain group and provisioning.
signing=(NAILED_HOST_ENTITLEMENTS=Probe.entitlements)
if [[ $mode == relay ]]; then
    signing=(-allowProvisioningUpdates NAILED_HOST_ENTITLEMENTS=Relay.entitlements)
fi
derived="$HOME/Library/Developer/Xcode/DerivedData/NailedXPC-Probe"
app="$derived/Build/Products/Debug/NailedXPC.app"
if [[ ${PLAN_ONLY:-0} != 1 ]]; then
xcodebuild -quiet -project NailedXPC.xcodeproj -scheme NailedXPC -configuration Debug \
    -destination 'platform=macOS,arch=arm64' -derivedDataPath "$derived" \
    "${signing[@]}" DEVELOPMENT_TEAM="$team" CODE_SIGN_IDENTITY="Apple Development" build
client="$app/Contents/PlugIns/NailedXPCToken.appex"
control="$app/Contents/Helpers/NailedXPCControl"
verify() {
    local binary="$1" identifier="$2"
    codesign --verify --strict -R="anchor apple generic and identifier \"$identifier\" and certificate leaf[subject.OU] = \"$team\"" "$binary"
    # The default display format starts with [Dict], which PlistBuddy cannot parse.
    codesign -d --xml --entitlements - "$binary" > "$root/rights.plist" 2>/dev/null
    if [[ ! -s $root/rights.plist ]] || ! plutil -lint -s "$root/rights.plist"; then
        echo "STOP: could not read signed entitlements as XML on $identifier"
        exit 1
    fi
    /usr/libexec/PlistBuddy -c "Print :com.apple.security.application-groups:0" "$root/rights.plist" | grep -Fx "$team.io.github.olegman.NailedXPC" >/dev/null || {
        echo "STOP: missing test app group on $identifier"; exit 1;
    }
    if [[ $identifier == io.github.olegman.NailedXPC && $mode == relay ]]; then
        /usr/libexec/PlistBuddy -c 'Print :keychain-access-groups:0' "$root/rights.plist" | grep -Fx "$team.io.github.olegman.NailedXPC.RelayPIN" >/dev/null || {
            echo "STOP: missing relay PIN group on host"; exit 1;
        }
    fi
    if [[ $identifier != io.github.olegman.NailedXPC ]]; then
        /usr/libexec/PlistBuddy -c 'Print :com.apple.security.app-sandbox' "$root/rights.plist" | grep -Fx true >/dev/null || {
            echo "STOP: missing client sandbox on $identifier"; exit 1;
        }
    fi
}
verify "$app" io.github.olegman.NailedXPC
verify "$client" io.github.olegman.NailedXPC.Token
verify "$control" io.github.olegman.NailedXPC.Control
# Let Launch Services discover this test bundle and its embedded extension.
open -n -W "$app" --args --register
if [[ $mode == certificate ]]; then
    source_build="$HOME/Library/Developer/Xcode/DerivedData/NailedDebug-CertProbe"
    xcodebuild -quiet -project ../nailed.xcodeproj -scheme NailedDebug -configuration Debug \
        -destination 'platform=macOS,arch=arm64' -derivedDataPath "$source_build" \
        DEVELOPMENT_TEAM="$team" CODE_SIGN_IDENTITY="Apple Development" build
    source_app="$source_build/Build/Products/Debug/NailedDebug.app"
    codesign --verify --strict -R="anchor apple generic and identifier \"io.github.olegman.NailedDebug\" and certificate leaf[subject.OU] = \"$team\"" "$source_app"
fi
fi
run_one() {
    local kind=$1 file="$root/$1.plist" out="$root/$1.out"
    plutil -create xml1 "$file"
    plutil -insert Label -string "$label" "$file"
    plutil -insert ProgramArguments -array "$file"
    plutil -insert ProgramArguments.0 -string "$app/Contents/MacOS/NailedXPC" "$file"
    if [[ $kind == relay ]]; then
        plutil -insert ProgramArguments.1 -string relay "$file"
        plutil -insert ProgramArguments.2 -string "$relay_id" "$file"
        plutil -insert ProgramArguments.3 -string "$fingerprint" "$file"
        plutil -insert ProgramArguments.4 -string "$issued" "$file"
    else
        plutil -insert ProgramArguments.1 -string "probe" "$file"
        plutil -insert ProgramArguments.2 -string "$kind" "$file"
    fi
    plutil -insert RunAtLoad -bool YES "$file"
    plutil -insert MachServices -dictionary "$file"
    /usr/libexec/PlistBuddy -c "Add :MachServices:$service bool true" "$file"
    plutil -insert StandardOutPath -string "$out" "$file"
    plutil -insert StandardErrorPath -string "$root/$kind.err" "$file"
    echo "Testing $kind"
    if [[ ${PLAN_ONLY:-0} == 1 ]]; then
        plutil -lint "$file"
        /usr/libexec/PlistBuddy -c "Print :MachServices:$service" "$file" | grep -Fx true
        return
    fi
    echo "Temporary job $domain/$label"
    launchctl bootstrap "$domain" "$file"
    registered=1
    for ((i=0;i<100;i++)); do
        if [[ -s $out ]]; then break; fi
        sleep 0.2
    done
    if [[ $kind == relay ]]; then
        if ! grep -q '^READY relay ' "$out"; then
            cat "$out" "$root/$kind.err" 2>/dev/null || true
            echo "STOP: relay unavailable"
            return 1
        fi
        cat "$out"
        local name="NailedXPC-${relay_id:6:8}" pinned
        pinned=$(awk '/^READY relay / {print $3; exit}' "$out")
        [[ $pinned =~ ^([0-9A-F]{2}:){31}[0-9A-F]{2}$ && $pinned != "$fingerprint" ]] || return 1
        echo "Hardware Token: $name"
        echo "Import the fresh NailedXPC-Relay.ovpn and connect once."
        : > "$root/tls.log"
        bash ../CryptoTokenKit/tls-lab.sh --relay <<< "$pinned" >"$root/tls.log" 2>&1 &
        tls_pid=$!
        for ((i=0;i<290;i++)); do
            show_progress
            if grep -Fq "[$name] Peer Connection Initiated" "$root/tls.log"; then break; fi
            if grep -q '^STOP:' "$out" || ! kill -0 "$tls_pid" 2>/dev/null; then break; fi
            sleep 1
        done
        show_progress
        if grep -q '^PASS: XPC relay verified' "$out" && grep -Fq "[$name] Peer Connection Initiated" "$root/tls.log"; then
            echo "PASS: XPC relay + loopback TLS"
        else
            echo "STOP: both XPC signature and server handshake are required"
            return 1
        fi
        return
    fi
    if [[ -s $out ]]; then cat "$out"; else echo "TIMEOUT: $kind"; fi
    if [[ -s $root/$kind.err ]]; then tail -10 "$root/$kind.err"; fi
    unload
}
run_one control
sleep 1
if [[ $mode == certificate && ${PLAN_ONLY:-0} != 1 ]]; then
    "$source_app/Contents/MacOS/NailedDebug" --public-certificate-only >"$root/source.log" 2>&1 &
    source_pid=$!
    for ((i=0;i<100;i++)); do
        if grep -q '^READY ' "$root/source.log" || ! kill -0 "$source_pid" 2>/dev/null; then break; fi
        sleep 0.1
    done
    if ! grep -q '^READY ' "$root/source.log"; then
        cat "$root/source.log"
        echo "STOP: public certificate server unavailable"
        exit 1
    fi
fi
if [[ $mode == relay ]]; then
    if [[ ${PLAN_ONLY:-0} == 1 ]]; then
        relay_id="relay-$(uuidgen)"
        issued=PLAN
    else
        grep -q '^PASS: sandbox control' "$root/control.out" || exit 1
        relay_id="relay-$(uuidgen)"
        echo "Manual cleanup if interrupted: '$app/Contents/MacOS/NailedXPC' cleanup '$relay_id'"
        "$app/Contents/MacOS/NailedXPC" prepare "$relay_id" "$fingerprint" >"$root/prepare.out" || {
            cat "$root/prepare.out"
            exit 1
        }
        issued=$(sed -n 's/^CERT //p' "$root/prepare.out")
        [[ -n $issued ]] || exit 1
    fi
fi
run_one "$mode"
if [[ -n ${source_pid:-} ]]; then
    status=0
    wait "$source_pid" || status=$?
    source_pid=
    cat "$root/source.log"
    [[ $status == 0 ]] || exit 1
    source_hash=$(sed -n 's/^Source SHA-256 //p' "$root/source.log")
    delivered=$(sed -n 's/^PASS: NailedDebug certificate received by CTK over XPC. SHA-256 //p' "$root/certificate.out")
    if [[ -z $source_hash || $source_hash != "$delivered" ]]; then
        echo "STOP: no matching certificate receipt"
        exit 1
    fi
    echo "PASS: source and extension fingerprints match"
fi
