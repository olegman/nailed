// SPDX-License-Identifier: Apache-2.0
import CryptoKit
import CryptoTokenKit
import LocalAuthentication
import Security
import Darwin
import Foundation

@objc(NailedDebugSigning) protocol DebugSigning {
    func sign(_ certificateID: Data, digest: Data, reply: @escaping (Data) -> Void)
}

enum DebugXPC {
    static let host = "io.github.olegman.NailedDebug"
    static let groupSuffix = "." + host + ".XPC"
    static let version = Data("xpc-v1".utf8)
    static let keyTag = Data((host + ".XPC.signing").utf8)

    static func group() throws -> String {
        guard let task = SecTaskCreateFromSelf(nil),
              let groups = SecTaskCopyValueForEntitlement(task, "com.apple.security.application-groups" as CFString, nil) as? [String],
              let group = groups.first(where: { $0.hasSuffix(groupSuffix) }),
              let team = group.split(separator: ".").first, team.count == 10,
              team.allSatisfy({ $0.isASCII && ($0.isUppercase || $0.isNumber) }),
              group == team + groupSuffix else { throw TKError(.authenticationFailed) }
        return group
    }

    static func requirement(_ id: String, group: String) -> String {
        "anchor apple generic and identifier \"\(id)\" and certificate leaf[subject.OU] = \"\(group.prefix(10))\""
    }

    static func verify(_ signature: Data, digest: Data, certificate: SecCertificate) -> Bool {
        guard digest.count == 32, (8...72).contains(signature.count),
              let key = SecCertificateCopyKey(certificate) else { return false }
        return SecKeyVerifySignature(key, .ecdsaSignatureDigestX962SHA256, digest as CFData, signature as CFData, nil)
    }
}

enum TokenAccess {
    static let driverID = "io.github.olegman.NailedDebug.Token"
    static let instance = "identity"
    static let service = "io.github.olegman.NailedDebug.Token.savedPIN"
    static let tag = "io.github.olegman.NailedDebug.identity"

    static func group() throws -> String {
        guard let task = SecTaskCreateFromSelf(nil),
              let groups = SecTaskCopyValueForEntitlement(task, "keychain-access-groups" as CFString, nil) as? [String],
              let group = groups.first(where: { $0.hasSuffix(".io.github.olegman.NailedDebug") })
        else { throw failure(errSecMissingEntitlement) }
        return group
    }

    static func failure(_ status: OSStatus) -> NSError {
        NSError(domain: NSOSStatusErrorDomain, code: Int(status))
    }

    static func publicBytes(_ key: SecKey) throws -> Data {
        guard let data = SecKeyCopyExternalRepresentation(key, nil) as Data?,
              data.count == 65, data.first == 4 else { throw TKError(.badParameter) }
        return data
    }

    struct Identity {
        let certificate: SecCertificate
        let id: Data
        let publicKey: Data
        let needsPIN: Bool

        init(der: Data, needsPIN: Bool) throws {
            guard let cert = SecCertificateCreateWithData(nil, der as CFData),
                  let key = SecCertificateCopyKey(cert) else { throw TKError(.corruptedData) }
            certificate = cert
            publicKey = try TokenAccess.publicBytes(key)
            id = Data(SHA256.hash(data: der))
            self.needsPIN = needsPIN
        }

        func items() throws -> [TKTokenKeychainItem] {
            guard let cert = TKTokenKeychainCertificate(certificate: certificate, objectID: id),
                  let key = TKTokenKeychainKey(certificate: certificate, objectID: id)
            else { throw TKError(.corruptedData) }
            cert.label = "NailedDebug"
            key.label = "NailedDebug"
            key.applicationTag = DebugXPC.keyTag
            key.canSign = true
            key.canDecrypt = false
            key.canPerformKeyExchange = false
            key.isSuitableForLogin = false
            key.constraints = [NSNumber(value: TKTokenOperation.signData.rawValue): NSNumber(value: true)]
            return [cert, key]
        }

        func resolve(_ context: LAContext) throws -> SecKey {
            let query: [CFString: Any] = [
                kSecClass: kSecClassKey, kSecAttrKeyClass: kSecAttrKeyClassPrivate,
                kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
                kSecAttrTokenID: kSecAttrTokenIDSecureEnclave,
                kSecAttrApplicationTag: Data(TokenAccess.tag.utf8),
                kSecUseDataProtectionKeychain: true, kSecAttrAccessGroup: try TokenAccess.group(),
                kSecUseAuthenticationContext: context, kSecReturnRef: true
            ]
            var result: CFTypeRef?
            let status = SecItemCopyMatching(query as CFDictionary, &result)
            guard status == errSecSuccess else { throw TokenAccess.failure(status) }
            guard let result, CFGetTypeID(result) == SecKeyGetTypeID() else { throw TKError(.objectNotFound) }
            let key = result as! SecKey
            guard let pub = SecKeyCopyPublicKey(key), try TokenAccess.publicBytes(pub) == publicKey
            else { throw TKError(.objectNotFound) }
            return key
        }

        func sign(_ digest: Data, context: LAContext) throws -> Data {
            guard digest.count == SHA256.byteCount else { throw TKError(.badParameter) }
            let key = try resolve(context)
            guard let sig = SecKeyCreateSignature(key, .ecdsaSignatureDigestX962SHA256, digest as CFData, nil)
            else { throw TKError(.authenticationFailed) }
            return sig as Data
        }
    }

    static func passwordContext(_ pin: Data) throws -> LAContext {
        let context = LAContext()
        context.interactionNotAllowed = true
        guard !pin.isEmpty, context.setCredential(pin, type: .applicationPassword)
        else { throw TKError(.authenticationFailed) }
        return context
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

    static func savedContext(id: Data) throws -> LAContext? {
        var query = try query(id: id)
        let auth = LAContext()
        defer { auth.invalidate() }
        auth.localizedReason = "Use the saved nailed PIN for one signature"
        auth.localizedFallbackTitle = ""
        query[kSecUseAuthenticationContext] = auth
        query[kSecReturnData] = true
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess else { throw failure(status) }
        guard var pin = result as? Data else { throw TKError(.corruptedData) }
        defer { pin.resetBytes(in: 0..<pin.count) }
        return try passwordContext(pin)
    }
}
