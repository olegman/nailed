import CryptoTokenKit
import LocalAuthentication
import CryptoKit
import OSLog

@objc(NailedLabDriver)
final class NailedLabDriver: TKTokenDriver, TKTokenDriverDelegate {
    override init() {
        super.init()
        delegate = self
    }

    func tokenDriver(_ driver: TKTokenDriver, tokenFor configuration: TKToken.Configuration) throws -> TKToken {
        guard LabIdentity.Mode(rawValue: configuration.instanceID) != nil else { throw TKError(.tokenNotFound) }
        return LabToken(tokenDriver: driver, instanceID: configuration.instanceID)
    }
}

final class LabToken: TKToken, TKTokenDelegate {
    override init(tokenDriver: TKTokenDriver, instanceID: TKToken.InstanceID) {
        super.init(tokenDriver: tokenDriver, instanceID: instanceID)
        delegate = self
    }

    func createSession(_ token: TKToken) throws -> TKTokenSession {
        guard let blob = configuration.configurationData, !blob.isEmpty,
              let cert = configuration.keychainItems.compactMap({ $0 as? TKTokenKeychainCertificate }).first,
              let parsed = SecCertificateCreateWithData(nil, cert.data as CFData),
              let pub = SecCertificateCopyKey(parsed) else { throw TKError(.objectNotFound) }
        guard let mode = LabIdentity.Mode(rawValue: configuration.instanceID) else { throw TKError(.tokenNotFound) }
        return LabSession(token: self, mode: mode, blob: blob, id: Data(SHA256.hash(data: cert.data)),
                          publicKey: try LabIdentity.publicBytes(pub))
    }
}

final class PINOperation: TKTokenPasswordAuthOperation {
    weak var session: LabSession?
    override func finish() throws {
        defer { password = nil }
        guard let session, let password, !password.isEmpty else { throw TKError(.authenticationFailed) }
        session.context = try LabStore.context(pin: password)
    }
}

final class LabSession: TKTokenSession, TKTokenSessionDelegate {
    let mode: LabIdentity.Mode
    let blob: Data
    let id: Data
    let publicKey: Data
    var context: LAContext?
    init(token: TKToken, mode: LabIdentity.Mode, blob: Data, id: Data, publicKey: Data) {
        self.mode = mode
        self.blob = blob
        self.id = id
        self.publicKey = publicKey
        super.init(token: token)
        delegate = self
    }

    func tokenSession(_ session: TKTokenSession, beginAuthFor operation: TKTokenOperation,
                      constraint: Any) throws -> TKTokenAuthOperation {
        guard mode == .pin, operation == .signData, constraint as? String == LabIdentity.constraint else {
            throw TKError(.badParameter)
        }
        let auth = PINOperation()
        auth.session = self
        return auth
    }

    func tokenSession(_ session: TKTokenSession, supports operation: TKTokenOperation,
                      keyObjectID: Any, algorithm: TKTokenKeyAlgorithm) -> Bool {
        operation == .signData && keyObjectID as? Data == id &&
            (algorithm.isAlgorithm(.ecdsaSignatureDigestX962SHA256) ||
             algorithm.isAlgorithm(.ecdsaSignatureDigestX962))
    }

    func tokenSession(_ session: TKTokenSession, sign dataToSign: Data, keyObjectID: Any,
                      algorithm: TKTokenKeyAlgorithm) throws -> Data {
        guard tokenSession(session, supports: .signData, keyObjectID: keyObjectID, algorithm: algorithm)
        else { throw TKError(.badParameter) }
        let request = try SigningRequest(data: dataToSign, key: keyObjectID, expected: id,
                                         algorithm: .ecdsaSignatureDigestX962SHA256)
        if mode == .touch {
            do {
                let auth = try LabStore.context(mode: .touch)
                defer { auth.invalidate() }
                return try LabStore.sign(request, blob: blob, context: auth, matching: publicKey)
            } catch {
                let log = Logger(subsystem: LabIdentity.driverID, category: "TouchID")
                let cause = error as NSError
                log.error("Touch ID signing failed: \(cause.domain, privacy: .public) \(cause.code)")
                throw TKError(.authenticationFailed)
            }
        }
        // CTK first tries the signature. Only a missing item requests manual PIN.
        var signingContext = context
        context = nil
        if signingContext == nil {
            do { signingContext = try SavedPIN.loadContext(id: id) }
            catch {
                let log = Logger(subsystem: LabIdentity.driverID, category: "SavedPIN")
                log.error("Lab PIN lookup failed: \((error as NSError).code)")
                throw TKError(.authenticationFailed)
            }
        }
        guard let context = signingContext else { throw TKError(.authenticationNeeded) }
        defer { context.invalidate() }
        do { return try LabStore.sign(request, blob: blob, context: context, matching: publicKey) }
        catch { throw TKError(.authenticationFailed) }
    }
}
