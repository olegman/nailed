// SPDX-License-Identifier: Apache-2.0
import CryptoTokenKit
import AppKit

final class Exchange: NSObject, ProbeProtocol {
    let expected: String
    let complete: () -> Void
    private var pending: String?
    private let lock = NSLock()

    init(_ id: String, complete: @escaping () -> Void) {
        self.expected = id
        self.complete = complete
    }

    func ping(_ id: String, reply: @escaping (String) -> Void) {
        let value = lock.withLock { () -> String in
            guard id == expected, pending == nil else { return "" }
            let nonce = UUID().uuidString
            pending = nonce
            return nonce
        }
        reply(value)
    }

    func confirm(_ id: String, reply: @escaping (Bool) -> Void) {
        let accepted = lock.withLock { () -> Bool in
            guard pending == id else { return false }
            pending = nil
            return true
        }
        reply(accepted)
        if accepted { complete() }
    }
}

final class Host: NSObject, NSXPCListenerDelegate {
    let id = Probe.prefix + UUID().uuidString
    let listener: NSXPCListener
    let team: String
    var passed = false

    init(team: String, expectedClient: String) {
        self.team = team
        listener = NSXPCListener(machServiceName: Probe.service(team))
        super.init()
        listener.delegate = self
        listener.setConnectionCodeSigningRequirement(Probe.requirement(expectedClient, team: team))
    }

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        guard connection.effectiveUserIdentifier == geteuid() else { return false }
        connection.exportedInterface = NSXPCInterface(with: ProbeProtocol.self)
        connection.exportedObject = Exchange(id) { [weak self] in
            DispatchQueue.main.async { self?.passed = true }
        }
        connection.resume()
        return true
    }
}

#if !TEST
@main enum Main {
    static func main() {
        if CommandLine.arguments.contains("--register") { return }
        guard CommandLine.arguments.dropFirst().first == "probe", let team = Probe.team()
        else { print("STOP: missing test flag or team"); return }
        NSApplication.shared.setActivationPolicy(.prohibited)
        let control = CommandLine.arguments.contains("control")
        let host = Host(team: team, expectedClient: control ? Probe.control : Probe.client)
        host.listener.resume()
        defer { host.listener.invalidate() }
        if control {
            let process = Process()
            process.executableURL = Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/NailedXPCControl")
            process.arguments = [host.id]
            do { try process.run() } catch { print("STOP: control launch failed", error); return }
            let deadline = Date().addingTimeInterval(7)
            while !host.passed && Date() < deadline {
                RunLoop.main.run(until: Date().addingTimeInterval(0.1))
            }
            print(host.passed ? "PASS: sandbox control" : "FAIL: sandbox control")
            return
        }
        guard let driver = TKTokenDriver.Configuration.driverConfigurations[Probe.client]
        else { print("STOP: test extension unavailable"); return }
        let watcher = TKTokenWatcher()
        let token = driver.addTokenConfiguration(for: host.id)
        defer { driver.removeTokenConfiguration(for: host.id) }
        token.configurationData = Data(host.id.utf8)
        let deadline = Date().addingTimeInterval(12)
        while !host.passed && Date() < deadline {
            RunLoop.main.run(until: Date().addingTimeInterval(0.1))
        }
        if host.passed {
            print("PASS: CryptoTokenKit extension and host completed mutually authenticated XPC")
        } else {
            let visible = watcher.tokenIDs.contains { $0.contains(host.id) }
            print("INCONCLUSIVE: no XPC reply, temporary token visible = \(visible)")
        }
    }
}
#endif
