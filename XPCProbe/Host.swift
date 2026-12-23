// SPDX-License-Identifier: Apache-2.0
import CryptoTokenKit
import CryptoKit
import AppKit
import Security
import LocalAuthentication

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

    static func withPeer(team: String, signing: Bool, action: (Int32) throws -> Data) throws -> Data {
        guard Probe.valid(team) else { throw Failure(message: "Invalid team") }
        let path = FileManager.default.temporaryDirectory.appendingPathComponent(signing ? "NailedDebug.sock" : "NailedDebug-Cert.sock").path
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
        return try action(fd)
    }

    static func fetch(team: String, signing: Bool = false) throws -> Data {
        try withPeer(team: team, signing: signing) { fd in
            try parse(command(fd, ["cmd": "CERTIFICATE"]))
        }
    }

    static func command(_ fd: Int32, _ fields: [String: String]) throws -> Data {
        var line = try JSONSerialization.data(withJSONObject: fields) + Data([10])
        defer { line.resetBytes(in: 0..<line.count) }
        let count = line.withUnsafeBytes { send(fd, $0.baseAddress, $0.count, 0) }
        guard count == line.count else { throw Failure(message: "Send failed") }
        var response = Data()
        var buffer = [UInt8](repeating: 0, count: 4096)
        let deadline = ProcessInfo.processInfo.systemUptime + 3
        while response.count < 32768 && ProcessInfo.processInfo.systemUptime < deadline {
            var wait = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            guard poll(&wait, 1, 3000) > 0 else { break }
            let count = recv(fd, &buffer, buffer.count, 0)
            guard count > 0 else { break }
            response.append(contentsOf: buffer.prefix(count))
            if let end = response.firstIndex(of: 10) { return Data(response.prefix(upTo: end)) }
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
    var signer: RelaySigner?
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
        if let signer {
            connection.exportedInterface = NSXPCInterface(with: RelayProtocol.self)
            connection.exportedObject = signer
            connection.resume()
            return true
        }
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
        if CommandLine.arguments.count >= 3, Relay.valid(CommandLine.arguments[2]), let team = Probe.team() {
            do { try relayMode(CommandLine.arguments[1], instance: CommandLine.arguments[2], team: team) }
            catch { print("STOP: \(error)"); exit(1) }
            return
        }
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

private typealias RelayError = PublicSource.Failure

enum TemporaryPIN {
    static func query(_ instance: String, team: String) -> [CFString: Any] {
        [kSecClass: kSecClassGenericPassword, kSecUseDataProtectionKeychain: true,
         kSecAttrAccessGroup: team + "." + Probe.host + ".RelayPIN",
         kSecAttrService: Probe.host + ".one-shot", kSecAttrAccount: instance,
         kSecAttrSynchronizable: false]
    }

    static func save(_ bytes: Data, instance: String, team: String) throws {
        let auth = LAContext()
        guard !bytes.isEmpty, bytes.count <= 255,
              auth.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil),
              auth.biometryType == .touchID,
              let acl = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                                        .biometryCurrentSet, nil)
        else { throw RelayError(message: "Check Touch ID and test PIN length") }
        var item = query(instance, team: team)
        item[kSecAttrAccessControl] = acl
        item[kSecValueData] = bytes
        let status = SecItemAdd(item as CFDictionary, nil)
        guard status == errSecSuccess else { throw RelayError(message: "Temporary item OSStatus \(status)") }
    }

    static func remove(_ instance: String, team: String) throws {
        let status = SecItemDelete(query(instance, team: team) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound
        else { throw RelayError(message: "Cleanup OSStatus \(status)") }
    }

    static func consume(_ instance: String, team: String) throws -> Data {
        let auth = LAContext()
        defer { auth.invalidate() }
        auth.localizedReason = "Approve one NailedDebug test signature through XPC"
        auth.localizedFallbackTitle = ""
        var item = query(instance, team: team)
        item[kSecUseAuthenticationContext] = auth
        item[kSecReturnData] = true
        var value: CFTypeRef?
        let status = SecItemCopyMatching(item as CFDictionary, &value)
        guard status == errSecSuccess, let pin = value as? Data else {
            throw RelayError(message: "Touch ID or Keychain OSStatus \(status)")
        }
        try remove(instance, team: team)
        return pin
    }
}

final class RelaySigner: NSObject, RelayProtocol {
    let instance: String
    let team: String
    let der: Data
    private let lock = NSLock()
    private var used = false

    init(instance: String, team: String, der: Data) {
        self.instance = instance
        self.team = team
        self.der = der
    }

    func claim(_ id: String, digest: Data) -> Bool {
        lock.withLock {
            guard !used, id == instance, Relay.valid(id), digest.count == 32 else { return false }
            used = true
            return true
        }
    }

    struct Response: Decodable { let ok: Bool; let signature: Data? }

    static func request(team: String, der: Data, digest: Data, password: () throws -> Data) throws -> Data {
        try PublicSource.withPeer(team: team, signing: true) { fd in
            let source = try PublicSource.parse(PublicSource.command(fd, ["cmd":"CERTIFICATE"]))
            guard source == der else {
                throw RelayError(message: "Unexpected test certificate")
            }
            var pin = try password()
            defer { pin.resetBytes(in: 0..<pin.count) }
            guard let text = String(data: pin, encoding: .utf8), !text.isEmpty else {
                throw RelayError(message: "Invalid test PIN")
            }
            let login = try PublicSource.command(fd, ["cmd":"LOGIN", "pin":text])
            guard try JSONDecoder().decode(Response.self, from: login).ok else {
                throw RelayError(message: "Debug login rejected")
            }
            let answer = try PublicSource.command(fd, ["cmd":"SIGN", "algorithm":"ECDSA",
                                                        "digest":digest.base64EncodedString()])
            let result = try JSONDecoder().decode(Response.self, from: answer)
            guard result.ok, let sig = result.signature, Relay.verify(sig, digest, der: source)
            else { throw RelayError(message: "Debug signing or verification failed") }
            return sig
        }
    }

    func sign(_ id: String, digest: Data, reply: @escaping (Data) -> Void) {
        guard claim(id, digest: digest) else { reply(Data()); return }
        defer { fflush(stdout) }
        do {
            let signature = try Self.request(team: team, der: der, digest: digest) {
                try TemporaryPIN.consume(instance, team: team)
            }
            reply(signature)
            print("PASS: XPC relay verified one NailedDebug signature")
        } catch {
            do { try TemporaryPIN.remove(instance, team: team) }
            catch { print("STOP: temporary item cleanup failed") }
            print("STOP: " + ((error as? RelayError)?.message ?? "Relay request failed"))
            reply(Data())
        }
    }
}

enum RelayCertificate {
    static func name(_ instance: String) -> String {
        "NailedXPC-" + instance.dropFirst(Relay.prefix.count).prefix(8)
    }

    static func publicBytes(_ der: Data) throws -> Data {
        guard let cert = SecCertificateCreateWithData(nil, der as CFData),
              let key = SecCertificateCopyKey(cert),
              let bytes = SecKeyCopyExternalRepresentation(key, nil) else { throw TKError(.badParameter) }
        return bytes as Data
    }

    static func issue(source: Data, instance: String, sign: (Data) throws -> Data) throws -> Data {
        try LabCertificate.make(publicKey: publicBytes(source), commonName: name(instance)) { body in
            try sign(Data(SHA256.hash(data: body)))
        }
    }

    static func validate(_ data: Data, source: Data, instance: String) throws -> SecCertificate {
        guard let cert = SecCertificateCreateWithData(nil, data as CFData),
              SecCertificateCopySubjectSummary(cert) as String? == name(instance),
              try publicBytes(data) == publicBytes(source) else { throw TKError(.badParameter) }
        return cert
    }
}

@MainActor
func relayMode(_ mode: String, instance: String, team: String) throws {
    guard Relay.valid(instance), Probe.valid(team) else { throw TKError(.badParameter) }
    if mode == "cleanup" {
        try TemporaryPIN.remove(instance, team: team)
        guard let driver = TKTokenDriver.Configuration.driverConfigurations[Probe.client]
        else { throw TKError(.tokenNotFound) }
        driver.removeTokenConfiguration(for: instance)
        return
    }
    guard mode == "prepare" || mode == "relay" else { throw TKError(.badParameter) }
    let der = try PublicSource.fetch(team: team, signing: true)
    guard CommandLine.arguments.count == (mode == "prepare" ? 4 : 5),
          let fingerprint = Probe.fingerprint(der), Relay.validFingerprint(fingerprint), fingerprint == CommandLine.arguments[3] else {
        throw RelayError(message: "Expected the previous NailedDebug certificate")
    }
    if mode == "prepare" {
        NSApplication.shared.setActivationPolicy(.accessory)
        NSApp.activate()
        let alert = NSAlert()
        alert.messageText = "NailedXPC • NailedDebug test PIN only"
        alert.informativeText = "Sign a temporary certificate for \(RelayCertificate.name(instance)) with the test PIN. Touch ID approves one connection."
        let field = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 320, height: 24))
        alert.accessoryView = field
        alert.window.initialFirstResponder = field
        alert.addButton(withTitle: "Continue")
        alert.addButton(withTitle: "Cancel")
        guard alert.runModal() == .alertFirstButtonReturn else { throw TKError(.authenticationFailed) }
        var pin = Data(field.stringValue.utf8)
        field.stringValue = ""
        defer { pin.resetBytes(in: 0..<pin.count) }
        guard !pin.isEmpty, pin.count <= 255 else { throw TKError(.badParameter) }
        let issued = try RelayCertificate.issue(source: der, instance: instance) { digest in
            try RelaySigner.request(team: team, der: der, digest: digest) { pin }
        }
        try TemporaryPIN.save(pin, instance: instance, team: team)
        print("CERT " + issued.base64EncodedString())
        return
    }
    guard let issued = Data(base64Encoded: CommandLine.arguments[4]),
          let issuedHash = Probe.fingerprint(issued) else { throw TKError(.badParameter) }
    let cert = try RelayCertificate.validate(issued, source: der, instance: instance)
    NSApplication.shared.setActivationPolicy(.prohibited)
    let host = Host(team: team, expectedClient: Probe.client)
    host.signer = RelaySigner(instance: instance, team: team, der: der)
    host.listener.resume()
    defer { host.listener.invalidate() }
    guard let driver = TKTokenDriver.Configuration.driverConfigurations[Probe.client],
          let certificate = TKTokenKeychainCertificate(certificate: cert, objectID: Data(instance.utf8)),
          let key = TKTokenKeychainKey(certificate: cert, objectID: Data(instance.utf8))
    else { throw TKError(.tokenNotFound) }
    certificate.label = RelayCertificate.name(instance)
    key.label = certificate.label
    key.canSign = true
    key.canDecrypt = false
    key.canPerformKeyExchange = false
    key.isSuitableForLogin = false
    key.constraints = [NSNumber(value: TKTokenOperation.signData.rawValue): NSNumber(value: true)]
    let config = driver.addTokenConfiguration(for: instance)
    defer { driver.removeTokenConfiguration(for: instance) }
    config.configurationData = Data(issuedHash.utf8)
    config.keychainItems = [certificate, key]
    print("READY relay " + issuedHash)
    fflush(stdout)
    let deadline = Date().addingTimeInterval(300)
    while Date() < deadline {
        RunLoop.main.run(until: Date().addingTimeInterval(0.25))
    }
    try TemporaryPIN.remove(instance, team: team)
}
