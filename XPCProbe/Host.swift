// SPDX-License-Identifier: Apache-2.0
import CryptoTokenKit
import AppKit
import Security

enum PublicSource {
    struct Failure: Error { let message: String }
    struct Response: Decodable { let ok: Bool; let certificate: Data }

    static func parse(_ line: Data) throws -> Data {
        let response = try JSONDecoder().decode(Response.self, from: line)
        guard response.ok, response.certificate.count <= 16384,
              let cert = SecCertificateCreateWithData(nil, response.certificate as CFData),
              SecCertificateCopySubjectSummary(cert) as String? == "NailedDebug",
              Probe.fingerprint(response.certificate) != nil
        else { throw Failure(message: "Invalid NailedDebug certificate") }
        return response.certificate
    }

    static func fetch(team: String) throws -> Data {
        guard Probe.valid(team) else { throw Failure(message: "Invalid team") }
        let path = FileManager.default.temporaryDirectory.appendingPathComponent("NailedDebug-Cert.sock").path
        var addr = sockaddr_un()
        let bytes = path.utf8CString
        guard bytes.count <= MemoryLayout.size(ofValue: addr.sun_path) else { throw Failure(message: "Test path too long") }
        addr.sun_family = sa_family_t(AF_UNIX)
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        withUnsafeMutableBytes(of: &addr.sun_path) { $0.copyBytes(from: bytes.map { UInt8(bitPattern: $0) }) }
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw Failure(message: "socket errno \(errno)") }
        defer { close(fd) }
        guard fcntl(fd, F_SETFL, O_NONBLOCK) == 0 else { throw Failure(message: "fcntl errno \(errno)") }
        let rc = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        if rc != 0 {
            guard errno == EINPROGRESS else { throw Failure(message: "connect errno \(errno)") }
            var poller = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
            guard poll(&poller, 1, 1500) > 0 else { throw Failure(message: "connect timeout") }
            var error: Int32 = 0
            var n = socklen_t(MemoryLayout.size(ofValue: error))
            guard getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &n) == 0, error == 0 else { throw Failure(message: "connect failed \(error)") }
        }
        var uid: uid_t = 0
        var gid: gid_t = 0
        guard getpeereid(fd, &uid, &gid) == 0, uid == geteuid() else { throw Failure(message: "Peer user check failed") }
        var token = audit_token_t()
        var length = socklen_t(MemoryLayout.size(ofValue: token))
        guard getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &length) == 0,
              length == MemoryLayout.size(ofValue: token) else { throw Failure(message: "Peer audit token errno \(errno)") }
        let attributes = [kSecGuestAttributeAudit: withUnsafeBytes(of: token) { Data($0) }] as CFDictionary
        var code: SecCode?
        let status = SecCodeCopyGuestWithAttributes(nil, attributes, [], &code)
        guard status == errSecSuccess, let code else { throw Failure(message: "Peer lookup OSStatus \(status)") }
        var requirement: SecRequirement?
        let rule = "anchor apple generic and identifier \"io.github.olegman.NailedDebug\" and certificate leaf[subject.OU] = \"\(team)\""
        guard SecRequirementCreateWithString(rule as CFString, [], &requirement) == errSecSuccess,
              let requirement else { throw Failure(message: "Invalid signing requirement") }
        let result = SecCodeCheckValidity(code, [], requirement)
        guard result == errSecSuccess else { throw Failure(message: "Unexpected socket peer") }
        var noPipe: Int32 = 1
        guard setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noPipe, 4) == 0 else { throw Failure(message: "Socket setup") }
        let command = Array("{\"cmd\":\"CERTIFICATE\"}\n".utf8)
        guard send(fd, command, command.count, 0) == command.count else { throw Failure(message: "Send failed") }
        var response = Data()
        var buffer = [UInt8](repeating: 0, count: 4096)
        let deadline = ProcessInfo.processInfo.systemUptime + 3
        while response.count < 32768 && ProcessInfo.processInfo.systemUptime < deadline {
            var wait = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            guard poll(&wait, 1, 3000) > 0 else { break }
            let count = recv(fd, &buffer, buffer.count, 0)
            guard count > 0 else { break }
            response.append(contentsOf: buffer.prefix(count))
            if let end = response.firstIndex(of: 10) { return try parse(response.prefix(upTo: end)) }
        }
        throw Failure(message: "Missing certificate response")
    }
}

final class Exchange: NSObject, ProbeProtocol {
    let expected: String
    let complete: () -> Void
    private let der: Data?
    private var pending: String?
    private var sent = false
    private let lock = NSLock()

    init(_ id: String, der: Data? = nil, complete: @escaping () -> Void) {
        self.der = der
        self.expected = id
        self.complete = complete
    }

    func ping(_ id: String, reply: @escaping (String) -> Void) {
        let value = lock.withLock { () -> String in
            guard id == expected, pending == nil else { return "" }
            let nonce = (der == nil ? "" : "cert-") + UUID().uuidString
            pending = nonce
            return nonce
        }
        reply(value)
    }

    func certificate(_ challenge: String, reply: @escaping (Data) -> Void) {
        let result = lock.withLock { () -> Data in
            guard let der, pending == challenge, !sent else { return Data() }
            sent = true
            return der
        }
        reply(result)
    }

    func received(_ fingerprint: String, reply: @escaping (Bool) -> Void) {
        let accepted = lock.withLock { () -> Bool in
            guard let der, sent, pending != nil, Probe.fingerprint(der) == fingerprint else { return false }
            pending = nil
            return true
        }
        reply(accepted)
        if accepted { complete() }
    }

    func confirm(_ id: String, reply: @escaping (Bool) -> Void) {
        let accepted = lock.withLock { () -> Bool in
            guard der == nil, pending == id else { return false }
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
    var der: Data?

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
        connection.exportedObject = Exchange(id, der: der) { [weak self] in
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
        if !control && CommandLine.arguments.contains("certificate") {
            do { host.der = try PublicSource.fetch(team: team) }
            catch { print("STOP: certificate source failed \(error)"); return }
        }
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
            if let der = host.der, let digest = Probe.fingerprint(der) {
                print("PASS: NailedDebug certificate received by CTK over XPC. SHA-256 " + digest)
            } else {
                print("PASS: CryptoTokenKit extension and host completed mutually authenticated XPC")
            }
        } else {
            let visible = watcher.tokenIDs.contains { $0.contains(host.id) }
            print("INCONCLUSIVE: no XPC reply, temporary token visible = \(visible)")
        }
    }
}
#endif
