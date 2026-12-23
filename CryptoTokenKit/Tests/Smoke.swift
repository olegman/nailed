import CryptoTokenKit
import CryptoKit

@main
enum Smoke {
    static func rejects(_ action: () throws -> Void) {
        do { try action(); fatalError("unexpected success") } catch {}
    }

    static func main() throws {
        let issuer = P256.Signing.PrivateKey()
        let der = try LabCertificate.make(publicKey: issuer.publicKey.x963Representation) {
            try issuer.signature(for: $0).derRepresentation
        }
        try der.write(to: URL(fileURLWithPath: CommandLine.arguments[1]))
        let cert = SecCertificateCreateWithData(nil, der as CFData)!
        guard let pub = SecCertificateCopyKey(cert) else { throw TKError(.corruptedData) }
        let items = try LabIdentity.items(certificate: cert, publicKey: pub)
        let keyItem = items[1] as! TKTokenKeychainKey
        precondition(keyItem.canSign && !keyItem.canDecrypt && !keyItem.canPerformKeyExchange)
        let op = NSNumber(value: TKTokenOperation.signData.rawValue)
        precondition(keyItem.constraints?[op] as? String == "PIN")
        precondition(LabIdentity.Mode.pin.rawValue == "lab" && LabIdentity.Mode.touch.rawValue != "lab")
        let touchDER = try LabCertificate.make(publicKey: issuer.publicKey.x963Representation, mode: .touch) {
            try issuer.signature(for: $0).derRepresentation
        }
        let touch = SecCertificateCreateWithData(nil, touchDER as CFData)!
        let touchItems = try LabIdentity.items(certificate: touch, publicKey: pub, mode: .touch)
        precondition(SecCertificateCopySubjectSummary(touch) as String? == "NailedLab-TouchID")
        precondition(touchItems[1].constraints?[op] as? Bool == true)
        precondition(touchItems[1].objectID as? Data != keyItem.objectID as? Data)
        let id = Data(SHA256.hash(data: der))
        precondition(keyItem.objectID as? Data == id && items[0].objectID as? Data == id)
        let account = try SavedPIN.account(id)
        let other = try SavedPIN.account(Data(SHA256.hash(data: touchDER)))
        precondition(account != other && Data(base64Encoded: account) == id)
        rejects { _ = try SavedPIN.account(Data()) }
        rejects { _ = try LabStore.context(mode: .pin, credential: Data()) }
        let secret = P256.Signing.PrivateKey()
        let raw = secret.x963Representation
        let attributes: [CFString: Any] = [kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
                                            kSecAttrKeyClass: kSecAttrKeyClassPrivate]
        let key = SecKeyCreateWithData(raw as CFData, attributes as CFDictionary, nil)!
        let digest = SHA256.hash(data: Data("test".utf8))
        let request = try SigningRequest(data: Data(digest), key: id, expected: id,
                                         algorithm: .ecdsaSignatureDigestX962SHA256)
        let probe = try secret.signature(for: LabDigest(request))
        precondition(secret.publicKey.isValidSignature(probe, for: digest))
        let sig = try request.sign(with: key, matching: secret.publicKey.x963Representation)
        let signature = try P256.Signing.ECDSASignature(derRepresentation: sig)
        precondition(secret.publicKey.isValidSignature(signature, for: digest))
        rejects { _ = try LabIdentity.items(certificate: cert, publicKey: SecKeyCopyPublicKey(key)!) }
        rejects { _ = try request.sign(with: key, matching: LabIdentity.publicBytes(pub)) }
        rejects { _ = try SigningRequest(data: Data(), key: id, expected: id, algorithm: .ecdsaSignatureDigestX962) }
        rejects { _ = try SigningRequest(data: Data(digest), key: "wrong", expected: id, algorithm: .ecdsaSignatureDigestX962) }
        rejects { _ = try SigningRequest(data: Data(digest), key: id, expected: id, algorithm: .rsaSignatureDigestPKCS1v15SHA256) }
        print("PASS: CTK metadata, P-256 signing and verification, mismatches, length and algorithm")
    }
}
