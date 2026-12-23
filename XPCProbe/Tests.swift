import Foundation
import CryptoKit
import Security

@main enum Tests {
    static func main() {
        let team = "ABCDE12345"
        precondition(Probe.valid(team) && !Probe.valid("invalid") && !Probe.valid("ABCD.12345"))
        for id in [Probe.host, Probe.client, Probe.control] {
            var requirement: SecRequirement?
            precondition(SecRequirementCreateWithString(Probe.requirement(id, team: team) as CFString, [], &requirement) == 0)
        }
        let id = Relay.prefix + UUID().uuidString
        let signer = RelaySigner(instance: id, team: team, der: Data())
        let digest = Data(repeating: 5, count: 32)
        precondition(!signer.claim("wrong", digest: digest))
        precondition(!signer.claim(id, digest: Data()))
        precondition(signer.claim(id, digest: digest))
        precondition(!signer.claim(id, digest: digest))
        precondition(!Relay.valid("relay-bad"))
        precondition(Relay.validFingerprint(Array(repeating: "AB", count: 32).joined(separator: ":")))
        precondition(!Relay.validFingerprint("AB"))
        precondition(!Relay.verify(Data(), digest, der: Data()))
        let key = P256.Signing.PrivateKey()
        let der = try! LabCertificate.make(publicKey: key.publicKey.x963Representation, commonName: "NailedDebug") {
            try key.signature(for: $0).derRepresentation
        }
        let hash = SHA256.hash(data: Data("relay-test".utf8))
        let signature = try! key.signature(for: hash).derRepresentation
        precondition(Relay.verify(signature, Data(hash), der: der))
        precondition(!Relay.verify(signature, digest, der: der))
        let signingKey = SecKeyCreateWithData(key.x963Representation as CFData, [
            kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass: kSecAttrKeyClassPrivate
        ] as CFDictionary, nil)!
        let issued = try! RelayCertificate.issue(source: der, instance: id) { digest in
            SecKeyCreateSignature(signingKey, .ecdsaSignatureDigestX962SHA256, digest as CFData, nil)! as Data
        }
        let issuedCert = try! RelayCertificate.validate(issued, source: der, instance: id)
        precondition(SecCertificateCopySubjectSummary(issuedCert) as String? == "NailedXPC-" + id.dropFirst(6).prefix(8))
        precondition(Probe.fingerprint(issued) != Probe.fingerprint(der))
        precondition(Relay.verify(signature, Data(hash), der: issued))
        let other = P256.Signing.PrivateKey()
        let otherSource = try! LabCertificate.make(publicKey: other.publicKey.x963Representation, commonName: "NailedDebug") {
            try other.signature(for: $0).derRepresentation
        }
        precondition((try? RelayCertificate.validate(issued, source: otherSource, instance: id)) == nil)
        precondition((try? RelayCertificate.validate(der, source: der, instance: id)) == nil)
        print("PASS: unique relay subject, new fingerprint, same signing key")
        print("PASS: single-use authorization, instance and digest checks")
        var successes = 0
        let exchange = Exchange("test") { successes += 1 }
        exchange.ping("other") { precondition($0.isEmpty) }
        exchange.confirm("") { precondition(!$0) }
        exchange.ping("test") { value in
            precondition(UUID(uuidString: value) != nil)
            exchange.confirm("wrong") { precondition(!$0) }
            exchange.confirm(value) { precondition($0) }
            exchange.confirm(value) { precondition(!$0) }
        }
        precondition(successes == 1)
        let bytes = try! Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[1]))
        let wrongSource = try! JSONSerialization.data(withJSONObject: ["ok":true, "certificate":bytes.base64EncodedString()])
        precondition((try? PublicSource.parse(wrongSource)) == nil)
        precondition(Probe.fingerprint(Data()) == nil)
        let cert = Exchange("test", der: bytes) { successes += 1 }
        cert.ping("test") { value in
            cert.confirm(value) { precondition(!$0) }
            cert.certificate("invalid") { precondition($0.isEmpty) }
            cert.certificate(value) { precondition($0 == bytes) }
            cert.certificate(value) { precondition($0.isEmpty) }
            cert.received("bad") { precondition(!$0) }
            cert.received(Probe.fingerprint(bytes)!) { precondition($0) }
            cert.received(Probe.fingerprint(bytes)!) { precondition(!$0) }
        }
        precondition(successes == 2)
        print("PASS: requirements, challenge, rejected mismatches and replay")
    }
}
