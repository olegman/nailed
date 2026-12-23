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

## One-shot relay (home test Mac only)

Only relay mode allows Xcode provisioning updates for the NailedXPC Debug build.
Sign into the selected Personal Team in Xcode before running it.

Start the existing NailedDebug server in Xcode. Stop any previous loopback server.
Use the source fingerprint from a successful certificate probe.

```sh
bash XPCProbe/run.sh TEAMID relay 'COLON-SEPARATED-SHA256'
```

Enter the existing debug PIN only in the NailedXPC secure field. NailedDebug
signs a fresh self-signed client certificate with its existing test key. The
original fingerprint checks the source. The loopback server pins the fresh
certificate and checks its per-run name. The host uses
its own local Keychain group and a fresh account per run. Touch ID unlocks
one attempt. The host deletes the item before sending LOGIN to the verified
NailedDebug socket. The extension receives only the certificate and signature.

Import the newly revealed NailedXPC-Relay.ovpn into OpenVPN Connect, select
the exact NailedXPC-XXXXXXXX shown on the Hardware Token line, and connect once. Cancel with Ctrl+C
if the token is ambiguous. Approve Touch ID only immediately after connecting.
The probe authenticates the extension, but cannot identify which app requested
the signature. Use an isolated test session. A pass requires both a verified
relay signature and the loopback server handshake within about five minutes.

Check for “Temporary relay PIN and token cleared.” and “Test services unloaded.”
Remove the imported test profile afterwards. Forced termination can leave state.
Keep the printed manual cleanup command for this run and the temporary job name.
If still registered, use launchctl bootout with that exact gui/UID/job target,
then run the printed cleanup command. Leave existing debug credentials intact.
