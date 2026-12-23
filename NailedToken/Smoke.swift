// SPDX-License-Identifier: Apache-2.0
import CryptoKit
import CryptoTokenKit

@main
enum Smoke {
    static func main() throws {
        let sample = "/var/folders/xx/example/T/NailedDebug.sock"
        for bad in ["/tmp/other.sock", sample + ".other", "/var/folders/../T/NailedDebug.sock"] {
            precondition(DebugPeer.check(path: bad, team: "ABCDEFGHIJ") == "Invalid test path or team")
        }
        precondition(DebugPeer.check(path: sample, team: "bad") == "Invalid test path or team")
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
            precondition(pin ? rule as? String == "PIN" : rule as? Bool == true)
            precondition(item.canSign && !item.canDecrypt && !item.canPerformKeyExchange && !item.isSuitableForLogin)
        }
        precondition((try? TokenAccess.Identity(der: Data(), needsPIN: true)) == nil)
        precondition((try? TokenAccess.passwordContext(Data())) == nil)
        print("PASS: debug certificate, object IDs, authentication rules and signing-only permissions")
    }
}
