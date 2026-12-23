// SPDX-License-Identifier: Apache-2.0
import CryptoKit
import CryptoTokenKit
import LocalAuthentication
import Security
import Darwin
import Foundation

// Shared by the menu app and the persistent token extension. No socket or exported private key.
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
            key.canSign = true
            key.canDecrypt = false
            key.canPerformKeyExchange = false
            key.isSuitableForLogin = false
            let rule: AnyObject = needsPIN ? "PIN" as NSString : NSNumber(value: true)
            key.constraints = [NSNumber(value: TKTokenOperation.signData.rawValue): rule]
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

// A temporary CTK instance with a random public key, no certificate and no PIN.
// Result transport is separate from both the Unix socket and the saved PIN.
enum SocketProbe {
    static let prefix = "socket-probe-"
    static func report(_ instance: String) throws -> [CFString: Any] {
        guard instance.hasPrefix(prefix), UUID(uuidString: String(instance.dropFirst(prefix.count))) != nil
        else { throw TKError(.badParameter) }
        return [kSecClass: kSecClassGenericPassword, kSecAttrService: TokenAccess.driverID + ".probe",
                kSecAttrAccount: instance, kSecAttrAccessGroup: try TokenAccess.group(),
                kSecUseDataProtectionKeychain: true, kSecAttrSynchronizable: false]
    }
}

enum DebugPeer {
    static func check(path: String, team: String) -> String {
        guard path.hasPrefix("/var/folders/") || path.hasPrefix("/private/var/folders/"),
              path.hasSuffix("/T/NailedDebug.sock"), !path.contains(".."), !path.utf8.contains(0),
              team.count == 10, team.allSatisfy({ $0.isASCII && ($0.isUppercase || $0.isNumber) })
        else { return "Invalid test path or team" }
        var addr = sockaddr_un()
        let bytes = path.utf8CString
        guard bytes.count <= MemoryLayout.size(ofValue: addr.sun_path) else { return "Test path too long" }
        addr.sun_family = sa_family_t(AF_UNIX)
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        withUnsafeMutableBytes(of: &addr.sun_path) { $0.copyBytes(from: bytes.map { UInt8(bitPattern: $0) }) }
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return "socket errno \(errno)" }
        defer { close(fd) }
        guard fcntl(fd, F_SETFL, O_NONBLOCK) == 0 else { return "fcntl errno \(errno)" }
        let rc = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        if rc != 0 {
            guard errno == EINPROGRESS else { return "connect errno \(errno)" }
            var poller = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
            guard poll(&poller, 1, 1500) > 0 else { return "connect timeout" }
            var error: Int32 = 0
            var n = socklen_t(MemoryLayout.size(ofValue: error))
            guard getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &n) == 0, error == 0 else { return "connect failed \(error)" }
        }
        var uid: uid_t = 0
        var gid: gid_t = 0
        guard getpeereid(fd, &uid, &gid) == 0, uid == geteuid() else { return "Peer user check failed" }
        var token = audit_token_t()
        var length = socklen_t(MemoryLayout.size(ofValue: token))
        guard getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &length) == 0,
              length == MemoryLayout.size(ofValue: token) else { return "Peer audit token errno \(errno)" }
        let attributes = [kSecGuestAttributeAudit: withUnsafeBytes(of: token) { Data($0) }] as CFDictionary
        var code: SecCode?
        let status = SecCodeCopyGuestWithAttributes(nil, attributes, [], &code)
        guard status == errSecSuccess, let code else { return "Peer lookup OSStatus \(status)" }
        var requirement: SecRequirement?
        let rule = "anchor apple generic and identifier \"io.github.olegman.NailedDebug\" and certificate leaf[subject.OU] = \"\(team)\""
        guard SecRequirementCreateWithString(rule as CFString, [], &requirement) == errSecSuccess,
              let requirement else { return "Invalid signing requirement" }
        let result = SecCodeCheckValidity(code, [], requirement)
        return result == errSecSuccess ? "PASS • NailedDebug socket and process signature verified" : "Peer signature OSStatus \(result)"
    }
}
