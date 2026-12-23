# CryptoTokenKit lab (macOS 14+, Apple silicon)

This is a separate, compile-only prototype for the OpenVPN Connect 3.9 token
picker. It does not modify the nailed targets, installer or PKCS#11 module.
It never contacts the signing socket. The lab uses a separate bundle ID,
token class, application tag and keychain group. There is no fallback to
the installed identity and no key creation, import or deletion code.

## Local checks

From the repository root, run `bash CryptoTokenKit/build.sh` to compile the
host and embedded persistent driver into a fresh temporary directory.
No installation, registration, developer signing or launch is performed.
Run `bash CryptoTokenKit/test.sh` to check CTK certificate/key metadata,
ECDSA signature verification and rejection of mismatches and malformed
requests. Only Identity.swift and the smoke test are linked. The test uses
an ephemeral software key and an unrelated disposable public certificate.
Neither command needs an existing nailed installation.

## Integration boundary

The lab host accepts `register <DER certificate path>` and `unregister`
only for its own token. Registration checks that the certificate matches
a separately provisioned P-256 Secure Enclave lab key before publishing it.
The driver handles the application-password mode only. It accepts a
32-byte digest, verifies the configured public key against the signing key
and returns a DER signature. A PIN context is discarded after one attempt.
The PIN is checked by Secure Enclave at signing time, not by the UI callback.

The generated bundles are not deployment artifacts. On a **separate test
Mac** a developer must configure both targets with matching provisioning,
expand the prefix in Lab.entitlements, and sign them with the same test
team. The host needs read access to its test DER file (e.g. its container).
Provision the lab identity independently in that group's data protection
keychain using the exact tag in Identity.swift and application-password
protection. No provisioning tool or production migration is included.

Still unverified: system discovery of this extension, access to the lab
key, PIN cancellation and retry, OpenVPN 3.9.2 enumeration and a complete
TLS connection. Test those with a disposable VPN profile. Do not substitute
a production key tag or entitlement. Upstream integration and user-presence
support require a separate review.
