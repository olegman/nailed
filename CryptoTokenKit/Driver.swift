import CryptoTokenKit
import LocalAuthentication
import CryptoKit

@objc(NailedLabDriver)
final class NailedLabDriver: TKTokenDriver, TKTokenDriverDelegate {
    override init() {
        super.init()
        delegate = self
    }

    func tokenDriver(_ driver: TKTokenDriver, tokenFor configuration: TKToken.Configuration) throws -> TKToken {
        guard configuration.instanceID == LabIdentity.instance else { throw TKError(.tokenNotFound) }
        return LabToken(tokenDriver: driver, instanceID: configuration.instanceID)
    }
}

final class LabToken: TKToken, TKTokenDelegate {
    override init(tokenDriver: TKTokenDriver, instanceID: TKToken.InstanceID) {
        super.init(tokenDriver: tokenDriver, instanceID: instanceID)
        delegate = self
    }

    func createSession(_ token: TKToken) throws -> TKTokenSession {
        guard let cert = configuration.keychainItems.compactMap({ $0 as? TKTokenKeychainCertificate }).first,
              let parsed = SecCertificateCreateWithData(nil, cert.data as CFData),
              let pub = SecCertificateCopyKey(parsed) else { throw TKError(.objectNotFound) }
        return LabSession(token: self, id: Data(SHA256.hash(data: cert.data)),
                          publicKey: try LabIdentity.publicBytes(pub))
    }
}

final class PINOperation: TKTokenPasswordAuthOperation {
    weak var session: LabSession?
    override func finish() throws {
        defer { password = nil }
        guard let session, let password, !password.isEmpty else { throw TKError(.authenticationFailed) }
        let context = LAContext()
        guard context.setCredential(Data(password.utf8), type: .applicationPassword) else {
            throw TKError(.authenticationFailed)
        }
        session.context = context
    }
}

final class LabSession: TKTokenSession, TKTokenSessionDelegate {
    let id: Data
    let publicKey: Data
    var context: LAContext?
    init(token: TKToken, id: Data, publicKey: Data) {
        self.id = id
        self.publicKey = publicKey
        super.init(token: token)
        delegate = self
    }

    func tokenSession(_ session: TKTokenSession, beginAuthFor operation: TKTokenOperation,
                      constraint: Any) throws -> TKTokenAuthOperation {
        guard operation == .signData, constraint as? String == LabIdentity.constraint else {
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
        guard let context else { throw TKError(.authenticationNeeded) }
        defer { context.invalidate(); self.context = nil }
        return try request.sign(with: LabStore.key(context: context), matching: publicKey)
    }
}
