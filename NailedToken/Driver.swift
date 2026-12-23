// SPDX-License-Identifier: Apache-2.0
import CryptoTokenKit
import LocalAuthentication

@objc(NailedTokenDriver)
final class NailedTokenDriver: TKTokenDriver, TKTokenDriverDelegate {
    override init() {
        super.init()
        delegate = self
    }

    func tokenDriver(_ driver: TKTokenDriver, tokenFor configuration: TKToken.Configuration) throws -> TKToken {
        if configuration.instanceID.hasPrefix(SocketProbe.prefix) {
            let instance = configuration.instanceID
            var report = try SocketProbe.report(instance)
            let token = ProbeToken(tokenDriver: driver, instanceID: instance)
            guard let data = configuration.configurationData, let path = String(data: data, encoding: .utf8),
                  let team = try TokenAccess.group().split(separator: ".").first else { return token }
            let result = DebugPeer.check(path: path, team: String(team))
            report[kSecValueData] = Data(result.utf8)
            report[kSecAttrAccessible] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            SecItemAdd(report as CFDictionary, nil)
            return token
        }
        guard configuration.instanceID == TokenAccess.instance else { throw TKError(.tokenNotFound) }
        return NailedToken(tokenDriver: driver, instanceID: configuration.instanceID)
    }
}

final class NailedToken: TKToken, TKTokenDelegate {
    override init(tokenDriver: TKTokenDriver, instanceID: TKToken.InstanceID) {
        super.init(tokenDriver: tokenDriver, instanceID: instanceID)
        delegate = self
    }

    func createSession(_ token: TKToken) throws -> TKTokenSession {
        guard let info = configuration.configurationData, info == Data([1]) || info == Data([0]),
              let cert = configuration.keychainItems.compactMap({ $0 as? TKTokenKeychainCertificate }).first
        else { throw TKError(.corruptedData) }
        let identity = try TokenAccess.Identity(der: cert.data, needsPIN: info == Data([1]))
        return NailedSession(token: self, identity: identity)
    }
}

final class ManualPIN: TKTokenPasswordAuthOperation {
    weak var session: NailedSession?
    override func finish() throws {
        defer { password = nil }
        guard let session, let password else { throw TKError(.authenticationFailed) }
        session.accept(try TokenAccess.passwordContext(Data(password.utf8)))
    }
}

final class NailedSession: TKTokenSession, TKTokenSessionDelegate {
    let identity: TokenAccess.Identity
    private let lock = NSLock()
    private var manual: LAContext?

    init(token: TKToken, identity: TokenAccess.Identity) {
        self.identity = identity
        super.init(token: token)
        delegate = self
    }

    func accept(_ context: LAContext) {
        lock.withLock {
            manual?.invalidate()
            manual = context
        }
    }

    func tokenSession(_ session: TKTokenSession, beginAuthFor operation: TKTokenOperation,
                      constraint: Any) throws -> TKTokenAuthOperation {
        guard identity.needsPIN, operation == .signData, constraint as? String == "PIN"
        else { throw TKError(.badParameter) }
        let auth = ManualPIN()
        auth.session = self
        return auth
    }

    func tokenSession(_ session: TKTokenSession, supports operation: TKTokenOperation,
                      keyObjectID: Any, algorithm: TKTokenKeyAlgorithm) -> Bool {
        operation == .signData && keyObjectID as? Data == identity.id &&
            (algorithm.isAlgorithm(.ecdsaSignatureDigestX962SHA256) ||
             algorithm.isAlgorithm(.ecdsaSignatureDigestX962))
    }

    private func authorization() throws -> LAContext {
        if !identity.needsPIN {
            let context = LAContext()
            context.localizedReason = "Sign with the nailed Secure Enclave key"
            return context
        }
        if let auth = lock.withLock({ let current = manual; manual = nil; return current }) { return auth }
        do {
            if let saved = try TokenAccess.savedContext(id: identity.id) { return saved }
        } catch { throw TKError(.authenticationFailed) }
        throw TKError(.authenticationNeeded)
    }

    func tokenSession(_ session: TKTokenSession, sign dataToSign: Data, keyObjectID: Any,
                      algorithm: TKTokenKeyAlgorithm) throws -> Data {
        guard dataToSign.count == 32,
              tokenSession(session, supports: .signData, keyObjectID: keyObjectID, algorithm: algorithm)
        else { throw TKError(.badParameter) }
        let context = try authorization()
        defer { context.invalidate() }
        do { return try identity.sign(dataToSign, context: context) }
        catch { throw TKError(.authenticationFailed) }
    }
}

final class ProbeToken: TKToken, TKTokenDelegate {
    override init(tokenDriver: TKTokenDriver, instanceID: TKToken.InstanceID) {
        super.init(tokenDriver: tokenDriver, instanceID: instanceID)
        delegate = self
    }

    func createSession(_ token: TKToken) throws -> TKTokenSession {
        throw TKError(.objectNotFound)
    }
}
