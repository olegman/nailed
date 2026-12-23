// SPDX-License-Identifier: Apache-2.0
import CryptoKit
import CryptoTokenKit

@main
enum Smoke {
    static func main() throws {
        for id in [DebugXPC.host, TokenAccess.driverID] {
            var req: SecRequirement?
            let rule = DebugXPC.requirement(id, group: "ABCDE12345" + DebugXPC.groupSuffix)
            precondition(SecRequirementCreateWithString(rule as CFString, [], &req) == errSecSuccess)
        }
        let key = P256.Signing.PrivateKey()
        let der = try LabCertificate.make(publicKey: key.publicKey.x963Representation, commonName: "NailedDebug") {
            try key.signature(for: $0).derRepresentation
        }
        for pin in [true, false] {
            let identity = try TokenAccess.Identity(der: der, needsPIN: pin)
            precondition(identity.publicKey == key.publicKey.x963Representation)
            precondition(identity.id == Data(SHA256.hash(data: der)))
            let items = try identity.items()
            precondition(items.count == 2 && items.allSatisfy { $0.objectID as? Data == identity.id })
            let item = items[1] as! TKTokenKeychainKey
            let rule = item.constraints?[NSNumber(value: TKTokenOperation.signData.rawValue)]
            precondition(rule as? Bool == true && item.applicationTag == DebugXPC.keyTag)
            let hash = SHA256.hash(data: Data("test".utf8))
            let sig = try key.signature(for: hash).derRepresentation
            precondition(DebugXPC.verify(sig, digest: Data(hash), certificate: identity.certificate))
            precondition(!DebugXPC.verify(sig, digest: identity.id, certificate: identity.certificate))
            precondition(item.canSign && !item.canDecrypt && !item.canPerformKeyExchange && !item.isSuitableForLogin)
        }
        precondition((try? TokenAccess.Identity(der: Data(), needsPIN: true)) == nil)
        precondition((try? TokenAccess.passwordContext(Data())) == nil)
        print("PASS: debug certificate, object IDs, authentication rules and signing-only permissions")
    }
}
