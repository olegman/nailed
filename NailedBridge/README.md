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
