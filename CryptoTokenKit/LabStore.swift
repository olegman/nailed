import CryptoTokenKit
import LocalAuthentication

enum LabStore {
    static func key(context: LAContext) throws -> SecKey {
        context.interactionNotAllowed = true
        let query: [CFString: Any] = [
            kSecClass: kSecClassKey, kSecAttrKeyClass: kSecAttrKeyClassPrivate,
            kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrTokenID: kSecAttrTokenIDSecureEnclave,
            kSecAttrApplicationTag: Data(LabIdentity.tag.utf8),
            kSecUseDataProtectionKeychain: true, kSecReturnRef: true,
            kSecUseAuthenticationContext: context
        ]
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess, let result, CFGetTypeID(result) == SecKeyGetTypeID() else {
            throw TKError(status == errSecItemNotFound ? .objectNotFound : .authenticationFailed)
        }
        return result as! SecKey
    }
}
