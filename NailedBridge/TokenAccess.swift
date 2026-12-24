// SPDX-License-Identifier: Apache-2.0
import CryptoKit
import CryptoTokenKit
import LocalAuthentication

enum InterfaceLanguage: String {
    case system, ru, en
    static let key = "InterfaceLanguage"

    func resolved(_ preferences: [String] = Locale.preferredLanguages) -> Self {
        guard self == .system else { return self }
        for identifier in preferences {
            switch Locale(identifier: identifier).language.languageCode?.identifier {
            case "ru": return .ru
            case "en": return .en
            default: continue
            }
        }
        return .en
    }

    static var current: Self {
        let choice = UserDefaults.standard.string(forKey: key) ?? ""
        return (Self(rawValue: choice) ?? .system).resolved()
    }

    var locale: Locale { Locale(identifier: self == .ru ? "ru_RU" : "en_US") }
}

func tr(_ russian: String, _ english: String) -> String {
    InterfaceLanguage.current == .ru ? russian : english
}

struct TokenIdentity {
    let certificate: SecCertificate
    let expires: Date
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
        expires = Date(timeIntervalSinceReferenceDate: end)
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
    case unavailable = "Set up Touch ID before enabling biometric signing."
    case duplicate = "A saved PIN already exists. Disable the token to clear it before trying again."
    var errorDescription: String? {
        switch self {
        case .requiresPIN: tr("Выбери существующий ключ nailed с защитой PIN.", rawValue)
        case .certificate: tr("Нужен действующий сертификат для ключа P-256 из nailed.", rawValue)
        case .conflict: tr("Перед сменой ключа отключи предыдущий токен.", rawValue)
        case .unavailable: tr("Сначала настрой Touch ID в macOS.", rawValue)
        case .duplicate: tr("PIN уже сохранён. Отключи токен, чтобы удалить PIN, и попробуй снова.", rawValue)
        }
    }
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

    static func restorationMode(id: Data, manualID: Data?,
                                checkSaved: (Data) throws -> Void = requireSavedEntry) throws -> TokenXPC.Mode {
        if let manualID {
            guard manualID == id else { throw TokenError.conflict }
            return .manual
        }
        try checkSaved(id)
        return .touchID
    }

    static func requireSavedEntry(id: Data) throws {
        var query = try query(id: id)
        let context = LAContext()
        context.localizedReason = tr("Nailed Bridge • Проверить регистрацию этого сертификата", "Nailed Bridge • Check registration for this certificate")
        context.localizedFallbackTitle = ""
        defer { context.invalidate() }
        query[kSecUseAuthenticationContext] = context
        query[kSecMatchLimit] = kSecMatchLimitOne
        query[kSecReturnAttributes] = true
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess else { throw failure(status) }
        guard let attributes = result as? [String: Any],
              attributes[kSecAttrAccount as String] as? String == id.base64EncodedString(),
              attributes[kSecAttrService as String] as? String == service
        else { throw TokenError.conflict }
    }

    static func withPIN(id: Data, sign: (Data) throws -> Data) throws -> Data {
        var query = try query(id: id)
        let auth = LAContext()
        defer { auth.invalidate() }
        auth.localizedReason = tr("Nailed Bridge • Подтвердить одну подпись через nailed", "Nailed Bridge • Approve one signature with nailed")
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

    static func forget(id: Data? = nil) throws {
        let status = SecItemDelete(try query(id: id) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw failure(status) }
    }
}
