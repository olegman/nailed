import CryptoTokenKit
import CryptoKit
import Security

enum LabIdentity {
    // Never fall back to the installed app's tag, socket or access group.
    static let driverID = "io.github.olegman.NailedLab.Token"
    static let instance = "lab"
    static let constraint = "PIN"

    static func publicBytes(_ key: SecKey) throws -> Data {
        guard let bytes = SecKeyCopyExternalRepresentation(key, nil) as Data?,
              bytes.count == 65, bytes.first == 4 else { throw TKError(.badParameter) }
        return bytes
    }

    static func items(certificate: SecCertificate, publicKey: SecKey) throws -> [TKTokenKeychainItem] {
        guard let certKey = SecCertificateCopyKey(certificate),
              try publicBytes(certKey) == publicBytes(publicKey) else { throw TKError(.badParameter) }
        let id = Data(SHA256.hash(data: SecCertificateCopyData(certificate) as Data))
        guard let cert = TKTokenKeychainCertificate(certificate: certificate, objectID: id),
              let key = TKTokenKeychainKey(certificate: certificate, objectID: id) else {
            throw TKError(.corruptedData)
        }
        cert.label = "NailedLab"
        key.label = "NailedLab"
        key.canSign = true
        key.canDecrypt = false
        key.canPerformKeyExchange = false
        key.isSuitableForLogin = false
        key.constraints = [NSNumber(value: TKTokenOperation.signData.rawValue): constraint]
        return [cert, key]
    }
}

struct SigningRequest {
    let digest: Data
    init(data: Data, key: Any, expected: Data, algorithm: SecKeyAlgorithm) throws {
        guard key as? Data == expected, expected.count == 32 else { throw TKError(.objectNotFound) }
        guard data.count == 32, algorithm == .ecdsaSignatureDigestX962SHA256 ||
                algorithm == .ecdsaSignatureDigestX962 else { throw TKError(.badParameter) }
        digest = data
    }

    func sign(with key: SecKey, matching expected: Data) throws -> Data {
        guard let pub = SecKeyCopyPublicKey(key), try LabIdentity.publicBytes(pub) == expected else {
            throw TKError(.objectNotFound)
        }
        var error: Unmanaged<CFError>?
        guard let signature = SecKeyCreateSignature(key, .ecdsaSignatureDigestX962SHA256,
                                                     digest as CFData, &error) else {
            if let cause = error?.takeRetainedValue() { throw cause }
            throw TKError(.authenticationFailed)
        }
        return signature as Data
    }
}
