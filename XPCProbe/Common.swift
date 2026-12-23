// SPDX-License-Identifier: Apache-2.0
import Foundation
import Security
import OSLog

@objc(NailedProbeProtocol) protocol ProbeProtocol {
    func ping(_ id: String, reply: @escaping (String) -> Void)
    func confirm(_ id: String, reply: @escaping (Bool) -> Void)
}

enum Probe {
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
            guard UUID(uuidString: challenge) != nil else { done.signal(); return }
            peer.confirm(challenge) { _ in done.signal() }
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
