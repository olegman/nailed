# CryptoTokenKit proof of concept for macOS

The NailedDebug scheme uses nailed's menu, service and Secure Enclave code
with a dedicated tag, access group, socket and log directory. The extension
looks up a permanent test key by tag and checks its public key against the
registered certificate. The optional saved PIN is scoped to the certificate
fingerprint, protected by the current biometric set and stored on this device.
The extension uses a fresh authentication context for each signature.
PKCS#11 sessions do not read the saved PIN.

## Reproduce on a test Mac

1. In nailed.xcodeproj select the NailedDebug scheme. Choose the same development
   team for NailedDebug and NailedDebugToken. Run on My Mac.
2. Choose Prepare test identity and enter a disposable PIN. This creates a
   persistent P-256 key and a seven-day self-signed client certificate.
3. Choose Enable CryptoTokenKit and copy the certificate SHA-256 fingerprint.
   Choose Use Touch ID to verify and save the test PIN.
4. Run `bash NailedToken/tls-lab.sh` with OpenVPN CLI 2.6+ installed.
   Paste the fingerprint. Import the generated profile in OpenVPN Connect and
   assign NailedDebug under Hardware Tokens. Connect, approve Touch ID and
   check for `[NailedDebug] Peer Connection Initiated` on the loopback server.
   The server uses a null interface and provides no tunnel configuration.
5. Disconnect and stop the server with Ctrl+C. Use a fresh profile per run.
   Test cancellation and manual entry after Forget saved PIN. Disable CryptoTokenKit
   clears the saved PIN and registration. The test key and certificate persist.

## Scope

Run `bash NailedToken/test.sh` for compilation and software-key tests.
Production signing, migration, certificate renewal and authorization policy
require review before shipping. The regular nailed scheme and installer do
not include the extension. Use disposable credentials only.
