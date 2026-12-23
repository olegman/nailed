# NailedXPC

Run on the test Mac with Xcode and an existing Apple Development identity.
From the repository root use `bash XPCProbe/run.sh TEAMID` with your Personal Team ID.

In default ping mode this standalone project has its own bundle IDs and app group. No OpenVPN,
signing socket, PIN handling, Keychain queries, client certificates, key creation
or cryptographic signing requests. Xcode signs the test binaries as usual.
The script checks the signed app group and client sandboxes before testing.

The script starts a temporary launchd job in the current GUI session for each
test, then unloads it. No login item or persistent launch agent is installed.
The first run expects the sandboxed control helper. The second expects only
the CryptoTokenKit extension. Each side checks the other process's signing
identity. A fresh UUID must be echoed on the same connection.

The host creates an empty temporary CTK configuration and removes it after
the test. macOS may defer loading a driver with no keychain items. An
INCONCLUSIVE result does not establish that the sandbox blocked XPC.
No operation is performed to force a signing session.

If interrupted, check any bootout diagnostics printed by the script. Xcode
build products remain under DerivedData/NailedXPC-Probe. Run
`bash XPCProbe/test.sh` for compilation, in-process anonymous XPC, signing
requirement parsing, protocol checks and launchd plist validation only.

## Public certificate only

Run `bash XPCProbe/run.sh TEAMID certificate` after preparing a NailedDebug
test certificate. No VPN client or running nailed service is needed.
The script builds NailedDebug separately and starts its one-shot
`--public-certificate-only` entry point. It queries only kSecClassCertificate
in the debug access group with UI disabled and requires a single NailedDebug
match. The regular signing server and identity lookup are never started.

The XPC host checks the temporary Unix socket peer and requests CERTIFICATE.
The extension parses the DER bytes, computes SHA-256 and returns the result.
The script compares its receipt with the source fingerprint. This verifies
transport only, not certificate trust, validity, key possession or TLS.
