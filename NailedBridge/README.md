# Nailed Bridge

Standalone development build for macOS 14+ on Apple silicon. Build the
NailedBridge scheme in this directory with the same team on both targets.
It uses its own PIN group and does not link NailedCore or install a socket
listener. It expects an already running, correctly signed upstream nailed
(com.ne-bknn.nailed, team 6RQQWGRA2K) serving protocol 1. NailedDebug uses
a different socket and signing identity and cannot serve as this endpoint.

Start on a separate test Mac. Run the app and select **Check nailed connection**
in the key menu. This checks the socket peer and requests VERSION only. A
working key and certificate are unnecessary for this step. Stop on any error.
Never disable code validation to make a test pass.

For later testing with an authorized test identity only, check the certificate
fingerprint before enabling Touch ID. Show Certificate requests KEY_TYPE and
CERTIFICATE, which can access the identity inside nailed. Enabling verifies a
signature before saving the PIN under the current biometric enrollment.
The PIN is sent to the verified nailed process over its existing local socket
for each login. The extension receives only the signature. Any client can
request a signature, so only approve expected prompts. Keep both apps open.
Disable and Forget PIN removes the Bridge token and its saved PIN.
Quitting stops the temporary XPC signer but preserves the registration.
No installer, production signing or notarization is included.

## One loopback handshake with upstream 1.4.0

Use only a dedicated home test Mac with an empty official nailed identity,
OpenVPN 2.6+ (Homebrew) and OpenVPN Connect. Keep nailed and Bridge running.
From the repository root run `bash NailedBridge/tls-test.sh --init` once.
Confirm with HOME only on that test machine. Upstream clears records with
its identity tag during creation. The script checks for an empty identity
twice and never confirms an overwrite. Avoid concurrent identity changes.
Use a fresh test PIN in the system prompts. If setup fails after generation,
stop and inspect the error before doing anything else.

Compare **Show Certificate** with the printed SHA-256, then **Enable with
Touch ID** using the test PIN. Import the new profile revealed in Finder,
choose the exact printed Hardware Token and connect once. Approve only the
expected Touch ID request. Look for PASS in Terminal and disconnect.
The server exits after TLS authentication without providing a tunnel.
A disconnect in Connect is expected. PASS alone cannot confirm which
biometric prompts appeared.

Ctrl+C stops the server and clears temporary files. The CA is never installed.
The key and seven-day client certificate stay in nailed. Repeat with
`bash NailedBridge/tls-test.sh` and import the fresh profile each time.
Remove test profiles from Connect and use **Disable and Forget PIN** in
Bridge when done. Neither operation removes the original nailed identity.

## Local app and login item

Quit Bridge from its menu first. Leave the token registered. With Xcode and
existing development profiles for both targets on the test Mac, run
`bash NailedBridge/install-local.sh TEAMID` from the repository root.
Use the same team as the working Debug build. The script builds Release,
verifies both signatures, installs to ~/Applications/NailedBridge.app and
opens it. It refuses to replace an existing copy. This is a development
build subject to profile expiration. It does not request provisioning updates.

Check the registered fingerprint and repeat the TLS test without --init.
Choose **Launch at Login** in the installed Bridge to opt in. Approve in
System Settings if prompted. This applies only to Bridge. Configure upstream
nailed separately or start it manually before testing. To stop automatic
launch, turn off the same switch before quitting Bridge.

## Signing mode (0.5.0)

Choose **Settings → Ask for PIN every time** to register without Touch ID.
After confirmation Bridge removes its own saved PIN for that certificate if
present. Each signature requires a fresh PIN in a secure prompt (30 seconds).
Any app may trigger a request. Cancel unexpected prompts. Bridge keeps only
the public certificate fingerprint for manual registration recovery.
Choose **Touch ID** to verify and save the PIN again. Existing Touch ID
registrations retain their mode on upgrade.

## Enter a PIN for one signature

In Touch ID mode, select **Enter PIN once** just before connecting. The next matching request within 60 seconds
opens a secure field for up to 30 seconds. Any application can request a
signature. Cancel unexpected prompts. Cancellation, timeout and an incorrect
PIN consume the attempt. The next request uses Touch ID as usual. No manual
PIN is saved or sent to the extension. The existing Keychain entry is unchanged.
Cancelling Touch ID never opens the manual prompt automatically.

If macOS drops the token registration during an upgrade, use **Restore Token
Registration** or launch the app once with `--restore-registration`. This
requires a matching public fingerprint in manual mode. Touch ID mode requires a matching saved entry for the verified nailed certificate and
checks existence without requesting the PIN. It never replaces a different
registration. It cannot validate a PIN or repair an invalid biometric binding.

## 0.4.0 menu

The outlined N chip opens a Russian-language status panel. The summary checks the
nailed protocol, certificate and registered identity, signer response and local
biometric availability. It does not test a VPN connection or verify the saved
PIN. Use «Ввести PIN один раз» to arm one manual request. The countdown comes
from the signer. «Диагностика» lets you refresh the checks and inspect the
certificate. Login, enrollment, restoration and removal are in the gear menu.

## 0.4.1 language

Open the gear menu and choose Language / Язык. System default uses the first
supported language in macOS preferences, falling back to English. Русский and
English override this for Bridge until you select System default again.
The choice applies to the menu and new Bridge prompts. macOS controls its own dialogs.
