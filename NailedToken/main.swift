// SPDX-License-Identifier: Apache-2.0
import AppKit
import CryptoTokenKit
import CryptoKit
import LocalAuthentication
import Security

// A separate entry point: do not start AppService, refreshState or the signing server.
private func publicCertificate() throws -> Data {
    let context = LAContext()
    context.interactionNotAllowed = true
    let query: [CFString: Any] = [
        kSecClass: kSecClassCertificate,
        kSecAttrAccessGroup: try TokenAccess.group(),
        kSecUseDataProtectionKeychain: true,
        kSecUseAuthenticationContext: context,
        kSecMatchLimit: kSecMatchLimitAll,
        kSecReturnData: true
    ]
    var result: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &result)
    guard status == errSecSuccess else { throw TokenAccess.failure(status) }
    let matches = (result as? [Data] ?? []).filter { der in
        guard let cert = SecCertificateCreateWithData(nil, der as CFData) else { return false }
        return SecCertificateCopySubjectSummary(cert) as String? == "NailedDebug"
    }
    guard matches.count == 1 else { throw TokenAccess.failure(errSecInvalidItemRef) }
    return matches[0]
}

private func serveOnce() throws {
    let der = try publicCertificate()
    let fd = socket(AF_UNIX, SOCK_STREAM, 0)
    guard fd >= 0 else { throw POSIXError(.EIO) }
    defer { close(fd) }
    let path = FileManager.default.temporaryDirectory.appendingPathComponent("NailedDebug-Cert.sock").path
    var address = sockaddr_un()
    let bytes = path.utf8CString
    guard bytes.count <= MemoryLayout.size(ofValue: address.sun_path) else { throw POSIXError(.ENAMETOOLONG) }
    address.sun_family = sa_family_t(AF_UNIX)
    address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
    withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: bytes.map { UInt8(bitPattern: $0) }) }
    let result = withUnsafePointer(to: &address) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
        }
    }
    guard result == 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
    defer { unlink(path) }
    guard listen(fd, 1) == 0 else { throw POSIXError(.EIO) }
    print("READY NailedDebug public certificate")
    fflush(stdout)
    var ready = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
    guard poll(&ready, 1, 15000) > 0 else { throw POSIXError(.ETIMEDOUT) }
    let client = accept(fd, nil, nil)
    guard client >= 0 else { throw POSIXError(.EIO) }
    defer { close(client) }
    var uid: uid_t = 0
    var gid: gid_t = 0
    guard getpeereid(client, &uid, &gid) == 0, uid == geteuid() else { throw POSIXError(.EPERM) }
    var timeout = timeval(tv_sec: 3, tv_usec: 0)
    var noPipe: Int32 = 1
    guard setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout.size(ofValue: timeout))) == 0,
          setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &noPipe, 4) == 0 else { throw POSIXError(.EIO) }
    let expected = Array("{\"cmd\":\"CERTIFICATE\"}\n".utf8)
    var request = [UInt8](repeating: 0, count: expected.count)
    guard recv(client, &request, expected.count, MSG_WAITALL) == expected.count, request == expected
    else { throw POSIXError(.EINVAL) }
    let response = try JSONSerialization.data(withJSONObject: ["ok": true, "certificate": der.base64EncodedString()]) + Data([10])
    try response.withUnsafeBytes { bytes in
        guard send(client, bytes.baseAddress, bytes.count, 0) == bytes.count else { throw POSIXError(.EIO) }
    }
    print("Source SHA-256 " + SHA256.hash(data: der).map { String(format: "%02X", $0) }.joined(separator: ":"))
}


// Registered only in this user's GUI session. No login item or on-disk LaunchAgent.
final class DebugJob {
    static let shared = DebugJob()
    private var target: String?
    private static let domain = "gui/\(getuid())"
    private static let prefix = DebugXPC.host + ".signer."

    private static func launchctl(_ arguments: [String]) throws {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/bin/launchctl")
        p.arguments = arguments
        try p.run()
        p.waitUntilExit()
        guard p.terminationStatus == 0 else {
            throw NSError(domain: "NailedDebug", code: Int(p.terminationStatus),
                          userInfo: [NSLocalizedDescriptionKey: "XPC \(arguments[0]) failed. Quit other NailedDebug instances and retry."])
        }
    }

    func start() throws {
        guard target == nil else { return }
        let group = try DebugXPC.group()
        let label = Self.prefix + UUID().uuidString
        guard let path = Bundle.main.executablePath else { throw TKError(.badParameter) }
        let job: [String: Any] = [
            "Label": label, "MachServices": [group + ".sign": true], "RunAtLoad": true,
            "ProgramArguments": [path, "--debug-xpc", String(getpid()), label]
        ]
        let file = FileManager.default.temporaryDirectory.appendingPathComponent(label + ".plist")
        try PropertyListSerialization.data(fromPropertyList: job, format: .xml, options: 0).write(to: file, options: .withoutOverwriting)
        defer { try? FileManager.default.removeItem(at: file) }
        try Self.launchctl(["bootstrap", Self.domain, file.path])
        target = Self.domain + "/" + label
    }

    func stop() {
        if let target {
            do { try Self.launchctl(["bootout", target]) }
            catch { NSLog("Check temporary job with launchctl print %@", target) }
            self.target = nil
        }
    }

    static func run() throws {
        let args = CommandLine.arguments
        guard args.count == 4, let owner = Int32(args[2]), owner > 1,
              args[3].hasPrefix(prefix), UUID(uuidString: String(args[3].dropFirst(prefix.count))) != nil
        else { throw TKError(.badParameter) }
        // Also unload after Xcode Stop or a crashed menu app.
        let watch = DispatchSource.makeProcessSource(identifier: owner, eventMask: .exit, queue: .main)
        let unload: () -> Void = {
            try? launchctl(["bootout", domain + "/" + args[3]])
            exit(0)
        }
        watch.setEventHandler { unload() }
        watch.resume()
        guard kill(owner, 0) == 0 else { unload(); return }
        NSApplication.shared.setActivationPolicy(.prohibited)
        let group = try DebugXPC.group()
        let signer = DebugSigner(owner: owner)
        let listener = NSXPCListener(machServiceName: group + ".sign")
        listener.delegate = signer
        listener.setConnectionCodeSigningRequirement(DebugXPC.requirement(TokenAccess.driverID, group: group))
        listener.resume()
        withExtendedLifetime((listener, signer, watch)) { NSApp.run() }
    }
}

final class DebugSigner: NSObject, NSXPCListenerDelegate, DebugSigning {
    private let owner: pid_t
    private let lock = NSLock()
    init(owner: pid_t) { self.owner = owner }

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        guard connection.effectiveUserIdentifier == geteuid() else { return false }
        connection.exportedInterface = NSXPCInterface(with: DebugSigning.self)
        connection.exportedObject = self
        connection.resume()
        return true
    }

    private func activeCertificate(_ id: Data) throws -> Data {
        guard kill(owner, 0) == 0,
              let config = TKTokenDriver.Configuration.driverConfigurations[TokenAccess.driverID]?.tokenConfigurations[TokenAccess.instance],
              config.configurationData == DebugXPC.version,
              let item = config.keychainItems.compactMap({ $0 as? TKTokenKeychainCertificate }).first,
              item.objectID as? Data == id, Data(SHA256.hash(data: item.data)) == id
        else { throw TKError(.tokenNotFound) }
        return item.data
    }

    func sign(_ certificateID: Data, digest: Data, reply: @escaping (Data) -> Void) {
        guard digest.count == 32, certificateID.count == 32, lock.try() else { reply(Data()); return }
        defer { lock.unlock() }
        do {
            let identity = try TokenAccess.Identity(der: activeCertificate(certificateID), needsPIN: true)
            guard let context = try TokenAccess.savedContext(id: certificateID)
            else { throw TKError(.authenticationFailed) }
            defer { context.invalidate() }
            _ = try activeCertificate(certificateID)
            let signature = try identity.sign(digest, context: context)
            reply(signature)
        } catch { reply(Data()) }
    }
}

if CommandLine.arguments.dropFirst().first == "--debug-xpc" {
    do { try DebugJob.run() }
    catch { NSLog("NailedDebug XPC startup failed"); exit(1) }
    exit(0)
}

if CommandLine.arguments.contains("--public-certificate-only") {
    do { try serveOnce() }
    catch { print("STOP: public certificate unavailable: \(error)"); exit(1) }
    exit(0)
}
NSApplication.shared.setActivationPolicy(.accessory)
let center = NotificationCenter.default
let started = center.addObserver(forName: NSApplication.didFinishLaunchingNotification, object: NSApp, queue: .main) { _ in
    do { try DebugJob.shared.start() }
    catch { NSAlert(error: error).runModal() }
}
let stopping = center.addObserver(forName: NSApplication.willTerminateNotification, object: NSApp, queue: .main) { _ in
    DebugJob.shared.stop()
}
NailedApp.main()
