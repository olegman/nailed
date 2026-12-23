import CryptoKit
import CryptoTokenKit
import LocalAuthentication

// CTK delivers a device-bound, PIN-protected Secure Enclave representation.
// No keychain queries, shared groups, passwords on disk or signing socket.
enum LabStore {
    typealias Key = SecureEnclave.P256.Signing.PrivateKey

    static func context(pin: String) throws -> LAContext {
        let context = LAContext()
        context.interactionNotAllowed = true
        guard !pin.isEmpty, context.setCredential(Data(pin.utf8), type: .applicationPassword)
        else { throw TKError(.authenticationFailed) }
        return context
    }

    static func create(context: LAContext) throws -> Key {
        guard SecureEnclave.isAvailable,
              let acl = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                                       [.privateKeyUsage, .applicationPassword], nil)
        else { throw TKError(.tokenNotFound) }
        return try Key(accessControl: acl, authenticationContext: context)
    }

    static func sign(_ request: SigningRequest, blob: Data, context: LAContext,
                     matching expected: Data) throws -> Data {
        let key = try Key(dataRepresentation: blob, authenticationContext: context)
        guard key.publicKey.x963Representation == expected else { throw TKError(.objectNotFound) }
        return try key.signature(for: LabDigest(request)).derRepresentation
    }
}

// CTK already supplied a digest. Passing Data directly would hash it again.
struct LabDigest: Digest {
    static let byteCount = 32
    private let bytes: Data
    init(_ request: SigningRequest) { bytes = request.digest }
    var description: String { "SHA-256 digest" }
    func withUnsafeBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        try bytes.withUnsafeBytes(body)
    }
}
