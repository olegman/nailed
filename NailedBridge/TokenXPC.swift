// SPDX-License-Identifier: Apache-2.0
import CryptoKit
import CryptoTokenKit
import Security
import Darwin
import Foundation

@objc(NailedBridgeSigning) protocol TokenSigning {
    func sign(_ certificateID: Data, digest: Data, reply: @escaping (Data) -> Void)
}

enum TokenXPC {
    static let host = "io.github.olegman.NailedBridge"
    static let groupSuffix = "." + host + ".XPC"
    enum Mode: String {
        case touchID = "xpc-v1" // Existing registrations
        case manual = "xpc-manual-v1"

        var data: Data { Data(rawValue.utf8) }

        init?(data: Data?) {
            guard let data, let value = String(data: data, encoding: .utf8) else { return nil }
            self.init(rawValue: value)
        }
    }
    static let driverID = host + ".Token"
    static let instance = "identity"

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
