// SPDX-License-Identifier: Apache-2.0
import CryptoKit
import CryptoTokenKit
import LocalAuthentication

struct TokenIdentity {
    let certificate: SecCertificate
    let id: Data

    init(der: Data) throws {
        guard der.count <= 16384, let cert = SecCertificateCreateWithData(nil, der as CFData),
              SecCertificateCopyData(cert) as Data == der,
              let key = SecCertificateCopyKey(cert),
              SecKeyIsAlgorithmSupported(key, .verify, .ecdsaSignatureDigestX962SHA256),
              let bytes = SecKeyCopyExternalRepresentation(key, nil) as Data?,
              (try? P256.Signing.PublicKey(x963Representation: bytes)) != nil,
              let values = SecCertificateCopyValues(cert, [kSecOIDX509V1ValidityNotBefore, kSecOIDX509V1ValidityNotAfter] as CFArray, nil) as? [String: Any]
        else { throw TokenError.certificate }
        func date(_ oid: CFString) -> Double? {
            let item = values[oid as String] as? [String: Any]
            return item?[kSecPropertyKeyValue as String] as? Double
        }
        let now = CFAbsoluteTimeGetCurrent()
        guard let start = date(kSecOIDX509V1ValidityNotBefore), let end = date(kSecOIDX509V1ValidityNotAfter),
              start <= now, end >= now else { throw TokenError.certificate }
        certificate = cert
        id = Data(SHA256.hash(data: der))
    }

    var fingerprint: String {
        id.map { String(format: "%02X", $0) }.joined(separator: ":")
    }

    func items() throws -> [TKTokenKeychainItem] {
        guard let cert = TKTokenKeychainCertificate(certificate: certificate, objectID: id),
              let key = TKTokenKeychainKey(certificate: certificate, objectID: id)
        else { throw TKError(.corruptedData) }
        cert.label = SecCertificateCopySubjectSummary(certificate) as String? ?? "nailed"
        key.label = cert.label
        key.canSign = true
        key.canDecrypt = false
        key.canPerformKeyExchange = false
        key.isSuitableForLogin = false
        key.constraints = [NSNumber(value: TKTokenOperation.signData.rawValue): NSNumber(value: true)]
        return [cert, key]
    }

}

enum TokenError: String, LocalizedError {
    case requiresPIN = "Choose an existing nailed identity protected by an application password."
    case certificate = "A current certificate matching the nailed P-256 key is required."
    case conflict = "Disable the previous token before enabling a different identity."
    case unavailable = "Set up Touch ID before enabling the token."
    case duplicate = "A saved PIN already exists. Disable the token to clear it before trying again."
    var errorDescription: String? { rawValue }
}

enum TokenAccess {
    static let service = TokenXPC.host + ".savedPIN"

    static func group() throws -> String {
        guard let task = SecTaskCreateFromSelf(nil),
              let groups = SecTaskCopyValueForEntitlement(task, "keychain-access-groups" as CFString, nil) as? [String],
              let group = groups.first(where: { $0.hasSuffix(".io.github.olegman.NailedBridge.PIN") })
        else { throw failure(errSecMissingEntitlement) }
        return group
    }

    static func failure(_ status: OSStatus) -> NSError {
        NSError(domain: NSOSStatusErrorDomain, code: Int(status))
    }

    static func query(id: Data?) throws -> [CFString: Any] {
        var query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword, kSecAttrService: service,
            kSecAttrAccessGroup: try group(), kSecUseDataProtectionKeychain: true,
            kSecAttrSynchronizable: false
        ]
        if let id {
            guard id.count == SHA256.byteCount else { throw TKError(.badParameter) }
            query[kSecAttrAccount] = id.base64EncodedString()
        }
        return query
    }

    static func withPIN(id: Data, sign: (Data) throws -> Data) throws -> Data {
        var query = try query(id: id)
        let auth = LAContext()
        defer { auth.invalidate() }
        auth.localizedReason = "Nailed Bridge • Approve one signature with nailed"
        auth.localizedFallbackTitle = ""
        query[kSecUseAuthenticationContext] = auth
        query[kSecReturnData] = true
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess else { throw failure(status) }
        guard var pin = result as? Data else { throw TKError(.corruptedData) }
        defer { pin.resetBytes(in: 0..<pin.count) }
        return try sign(pin)
    }

    static func save(_ pin: Data, id: Data) throws {
        guard let acl = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                                       .biometryCurrentSet, nil) else { throw TKError(.authenticationFailed) }
        var item = try query(id: id)
        item[kSecAttrAccessControl] = acl
        item[kSecValueData] = pin
        let status = SecItemAdd(item as CFDictionary, nil)
        if status == errSecDuplicateItem { throw TokenError.duplicate }
        guard status == errSecSuccess else { throw failure(status) }
    }

    static func forget() throws {
        let status = SecItemDelete(try query(id: nil) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw failure(status) }
    }
}
