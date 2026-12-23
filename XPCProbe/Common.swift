// SPDX-License-Identifier: Apache-2.0
import Foundation
import Security
import OSLog
import CryptoKit

@objc(NailedProbeProtocol) protocol ProbeProtocol {
    func certificate(_ challenge: String, reply: @escaping (Data) -> Void)
    func received(_ fingerprint: String, reply: @escaping (Bool) -> Void)
    func ping(_ id: String, reply: @escaping (String) -> Void)
    func confirm(_ id: String, reply: @escaping (Bool) -> Void)
}

enum Probe {
    static func fingerprint(_ der: Data) -> String? {
        guard der.count <= 16384, let certificate = SecCertificateCreateWithData(nil, der as CFData),
              SecCertificateCopyData(certificate) as Data == der else { return nil }
        return SHA256.hash(data: der).map { String(format: "%02X", $0) }.joined(separator: ":")
    }

    static let control = "io.github.olegman.NailedXPC.Control"
    static func runClient(team: String, id: String) {
        let log = Logger(subsystem: host, category: "XPC")
        log.notice("Starting XPC ping")
        let connection = NSXPCConnection(machServiceName: Probe.service(team), options: [])
        connection.setCodeSigningRequirement(Probe.requirement(Probe.host, team: team))
        connection.remoteObjectInterface = NSXPCInterface(with: ProbeProtocol.self)
        connection.resume()
        let done = DispatchSemaphore(value: 0)
        defer { connection.invalidate() }
        let proxy = connection.remoteObjectProxyWithErrorHandler { [log] error in
            log.error("XPC error: \((error as NSError).code, privacy: .public)")
            done.signal()
        }
        guard let peer = proxy as? ProbeProtocol else { return }
        peer.ping(id) { challenge in
            guard UUID(uuidString: challenge.hasPrefix("cert-") ? String(challenge.dropFirst(5)) : challenge) != nil else { done.signal(); return }
            if challenge.hasPrefix("cert-") {
                peer.certificate(challenge) { data in
                    guard let digest = fingerprint(data) else { done.signal(); return }
                    peer.received(digest) { _ in done.signal() }
                }
            } else {
                peer.confirm(challenge) { _ in done.signal() }
            }
        }
        if done.wait(timeout: .now() + 4) == .timedOut { log.error("XPC timeout") }
    }

    static let host = "io.github.olegman.NailedXPC"
    static let client = host + ".Token"
    static let prefix = "xpc-"

    static func team() -> String? {
        var own: SecCode?
        var binary: SecStaticCode?
        var info: CFDictionary?
        guard SecCodeCopySelf([], &own) == errSecSuccess, let own,
              SecCodeCopyStaticCode(own, [], &binary) == errSecSuccess, let binary,
              SecCodeCopySigningInformation(binary, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
              let fields = info as? [String: Any],
              let id = fields[kSecCodeInfoTeamIdentifier as String] as? String, valid(id) else { return nil }
        return id
    }

    static func valid(_ id: String) -> Bool {
        id.utf8.count == 10 && id.utf8.allSatisfy { (65...90).contains($0) || (48...57).contains($0) }
    }

    static func service(_ team: String) -> String { team + "." + host + ".ping" }

    static func requirement(_ id: String, team: String) -> String {
        precondition(valid(team) && (id == host || id == client || id == control))
        return "anchor apple generic and identifier \"\(id)\" and certificate leaf[subject.OU] = \"\(team)\""
    }
}

@objc(NailedRelayProtocol) protocol RelayProtocol {
    func sign(_ instance: String, digest: Data, reply: @escaping (Data) -> Void)
}

enum Relay {
    static let prefix = "relay-"
    static func validFingerprint(_ value: String) -> Bool {
        let fields = value.split(separator: ":", omittingEmptySubsequences: false)
        return fields.count == 32 && fields.allSatisfy {
            $0.utf8.count == 2 && $0.allSatisfy { $0.isASCII && $0.isHexDigit }
        }
    }
    static func valid(_ instance: String) -> Bool {
        instance.hasPrefix(prefix) && UUID(uuidString: String(instance.dropFirst(prefix.count))) != nil
    }
    static func verify(_ signature: Data, _ digest: Data, der: Data) -> Bool {
        guard digest.count == 32, (8...72).contains(signature.count),
              Probe.fingerprint(der) != nil,
              let cert = SecCertificateCreateWithData(nil, der as CFData),
              let key = SecCertificateCopyKey(cert) else { return false }
        return SecKeyVerifySignature(key, .ecdsaSignatureDigestX962SHA256,
                                     digest as CFData, signature as CFData, nil)
    }
}
