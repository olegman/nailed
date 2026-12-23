import CryptoKit
import CryptoTokenKit
import LocalAuthentication

// CTK delivers a device-bound, access-controlled Secure Enclave representation.
// Only the optional PIN cache below uses a shared lab keychain group.
enum LabStore {
    typealias Key = SecureEnclave.P256.Signing.PrivateKey

    static func context(mode: LabIdentity.Mode = .pin, pin: String = "") throws -> LAContext {
        try context(mode: mode, credential: Data(pin.utf8))
    }

    static func context(mode: LabIdentity.Mode, credential: Data) throws -> LAContext {
        let context = LAContext()
        if mode == .touch {
            context.localizedReason = "Sign with the NailedLab-TouchID test key"
            context.localizedFallbackTitle = ""
            guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil),
                  context.biometryType == .touchID else { throw TKError(.authenticationFailed) }
            return context
        }
        context.interactionNotAllowed = true
        guard !credential.isEmpty, context.setCredential(credential, type: .applicationPassword)
        else { throw TKError(.authenticationFailed) }
        return context
    }

    static func create(context: LAContext, mode: LabIdentity.Mode) throws -> Key {
        guard SecureEnclave.isAvailable,
              let acl = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                                       [.privateKeyUsage, mode == .touch ? .biometryCurrentSet : .applicationPassword], nil)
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

// One opt-in item per lab certificate. Never search other access groups.
enum SavedPIN {
    static let service = "io.github.olegman.NailedLab.SavedPIN"

    static func account(_ id: Data) throws -> String {
        guard id.count == SHA256.byteCount else { throw TKError(.badParameter) }
        return id.base64EncodedString()
    }

    static func query(_ id: Data) throws -> [String: Any] {
        guard let task = SecTaskCreateFromSelf(nil),
              let groups = SecTaskCopyValueForEntitlement(task, "keychain-access-groups" as CFString, nil) as? [String],
              let group = groups.first(where: { $0.hasSuffix("." + service) })
        else { throw failure(errSecMissingEntitlement) }
        return [kSecClass as String: kSecClassGenericPassword,
                kSecAttrAccessGroup as String: group,
                kSecAttrService as String: service,
                kSecAttrAccount as String: try account(id),
                kSecAttrSynchronizable as String: false,
                kSecUseDataProtectionKeychain as String: true]
    }

    static func failure(_ status: OSStatus) -> NSError {
        NSError(domain: NSOSStatusErrorDomain, code: Int(status))
    }

    static func save(_ pin: Data, id: Data) throws {
        let probe = try LabStore.context(mode: .touch)
        defer { probe.invalidate() }
        guard !pin.isEmpty, let acl = SecAccessControlCreateWithFlags(nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .biometryCurrentSet, nil)
        else { throw TKError(.authenticationFailed) }
        var item = try query(id)
        item[kSecAttrAccessControl as String] = acl
        item[kSecValueData as String] = pin
        let status = SecItemAdd(item as CFDictionary, nil)
        guard status == errSecSuccess else { throw failure(status) }
    }

    static func loadContext(id: Data) throws -> LAContext? {
        var item = try query(id)
        let auth = LAContext()
        defer { auth.invalidate() }
        auth.localizedReason = "Use saved NailedLab test PIN for one signature"
        auth.localizedFallbackTitle = ""
        item[kSecUseAuthenticationContext as String] = auth
        item[kSecReturnData as String] = true
        var result: CFTypeRef?
        let status = SecItemCopyMatching(item as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess else { throw failure(status) }
        guard var pin = result as? Data else { throw TKError(.corruptedData) }
        defer { pin.resetBytes(in: 0..<pin.count) }
        return try LabStore.context(mode: .pin, credential: pin)
    }

    static func forget(id: Data) throws {
        let status = SecItemDelete(try query(id) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw failure(status) }
    }
}
