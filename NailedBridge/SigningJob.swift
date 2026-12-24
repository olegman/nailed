// SPDX-License-Identifier: Apache-2.0
import AppKit
import CryptoKit
import CryptoTokenKit

// Registered only in this user's GUI session. No login item or on-disk LaunchAgent.
final class SigningJob {
    static let shared = SigningJob()
    private var target: String?
    private static let domain = "gui/\(getuid())"
    private static let prefix = TokenXPC.host + ".signer."

    private static func launchctl(_ arguments: [String]) throws {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/bin/launchctl")
        p.arguments = arguments
        try p.run()
        p.waitUntilExit()
        guard p.terminationStatus == 0 else {
            throw NSError(domain: "NailedBridge", code: Int(p.terminationStatus),
                          userInfo: [NSLocalizedDescriptionKey: tr("Ошибка XPC \(arguments[0]). Закрой другие копии Nailed Bridge и повтори попытку.", "XPC \(arguments[0]) failed. Quit other copies of Nailed Bridge and retry.")])
        }
    }

    func start() throws {
        guard target == nil else { return }
        let group = try TokenXPC.group()
        let label = Self.prefix + UUID().uuidString
        guard let path = Bundle.main.executablePath else { throw TKError(.badParameter) }
        let job: [String: Any] = [
            "Label": label, "MachServices": [group + ".sign": true, group + ".manual": true], "RunAtLoad": true,
            "ProgramArguments": [path, "--ctk-signer", String(getpid()), label]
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
        NSApplication.shared.setActivationPolicy(.accessory)
        let group = try TokenXPC.group()
        let signer = TokenSigner(owner: owner)
        let listener = NSXPCListener(machServiceName: group + ".sign")
        listener.delegate = signer
        listener.setConnectionCodeSigningRequirement(TokenXPC.requirement(TokenXPC.driverID, group: group))
        let control = NSXPCListener(machServiceName: group + ".manual")
        signer.controlListener = control
        control.delegate = signer
        control.setConnectionCodeSigningRequirement(TokenXPC.requirement(TokenXPC.host, group: group))
        control.resume()
        listener.resume()
        withExtendedLifetime((listener, control, signer, watch)) { NSApp.run() }
    }
}

@objc protocol ManualControl {
    func arm(_ id: Data, reply: @escaping (Bool) -> Void)
    func status(reply: @escaping (Int) -> Void)
}

// Only a deadline and public certificate ID are retained between requests.
struct ManualWindow {
    private var pending: (Data, ContinuousClock.Instant)?

    mutating func arm(_ id: Data, now: ContinuousClock.Instant = .now) {
        pending = (id, now.advanced(by: .seconds(60)))
    }

    func remaining(now: ContinuousClock.Instant = .now) -> Int {
        guard let (_, limit) = pending, limit > now else { return 0 }
        let duration = now.duration(to: limit).components
        return Int(duration.seconds) + (duration.attoseconds > 0 ? 1 : 0)
    }

    mutating func needsPIN(_ mode: TokenXPC.Mode, id: Data) -> Bool {
        let once = take(id)
        return mode == .manual || once
    }

    mutating func take(_ id: Data, now: ContinuousClock.Instant = .now) -> Bool {
        defer { pending = nil }
        guard let (expected, limit) = pending else { return false }
        return id == expected && now < limit
    }
}

final class TokenSigner: NSObject, NSXPCListenerDelegate, TokenSigning, ManualControl {
    fileprivate weak var controlListener: NSXPCListener?
    private var manual = ManualWindow()
    private let owner: pid_t
    private let lock = NSLock()
    init(owner: pid_t) { self.owner = owner }

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        guard connection.effectiveUserIdentifier == geteuid() else { return false }
        if listener === controlListener {
            guard connection.processIdentifier == owner else { return false }
            connection.exportedInterface = NSXPCInterface(with: ManualControl.self)
        } else {
            connection.exportedInterface = NSXPCInterface(with: TokenSigning.self)
        }
        connection.exportedObject = self
        connection.resume()
        return true
    }

    func status(reply: @escaping (Int) -> Void) {
        guard NSXPCConnection.current()?.processIdentifier == owner else { reply(-2); return }
        guard lock.try() else { reply(-1); return }
        let seconds = manual.remaining()
        lock.unlock()
        reply(seconds)
    }

    func arm(_ id: Data, reply: @escaping (Bool) -> Void) {
        guard NSXPCConnection.current()?.processIdentifier == owner,
              id.count == 32, lock.try() else { reply(false); return }
        defer { lock.unlock() }
        guard (try? activeCertificate(id).mode) == .touchID else { reply(false); return }
        manual.arm(id)
        reply(true)
    }

    private func activeCertificate(_ id: Data) throws -> (der: Data, mode: TokenXPC.Mode) {
        guard kill(owner, 0) == 0,
              let config = TKTokenDriver.Configuration.driverConfigurations[TokenXPC.driverID]?.tokenConfigurations[TokenXPC.instance],
              let mode = TokenXPC.Mode(data: config.configurationData),
              let item = config.keychainItems.compactMap({ $0 as? TKTokenKeychainCertificate }).first,
              item.objectID as? Data == id, Data(SHA256.hash(data: item.data)) == id
        else { throw TKError(.tokenNotFound) }
        return (item.data, mode)
    }

    func sign(_ certificateID: Data, digest: Data, reply: @escaping (Data) -> Void) {
        guard digest.count == 32, certificateID.count == 32, lock.try() else { reply(Data()); return }
        defer { lock.unlock() }
        do {
            let (der, mode) = try activeCertificate(certificateID)
            if manual.needsPIN(mode, id: certificateID) {
                let identity = try TokenIdentity(der: der)
                let deadline = ContinuousClock.now.advanced(by: .seconds(30))
                var pin = try DispatchQueue.main.sync {
                    try Self.prompt(identity, until: deadline)
                }
                defer { pin.resetBytes(in: 0..<pin.count) }
                let signed = try NailedClient.sign(id: certificateID, digest: digest) { usePIN in
                    guard ContinuousClock.now < deadline,
                          try self.activeCertificate(certificateID).mode == mode else { throw TKError(.authenticationFailed) }
                    return try usePIN(pin)
                }
                reply(signed)
                return
            }
            let signature = try NailedClient.sign(id: certificateID, digest: digest) { usePIN in
                try TokenAccess.withPIN(id: certificateID) { pin in
                    guard try self.activeCertificate(certificateID).mode == .touchID else { throw TKError(.authenticationFailed) }
                    return try usePIN(pin)
                }
            }
            reply(signature)
        } catch { reply(Data()) }
    }
}

extension TokenSigner {
    @MainActor
    private static func prompt(_ identity: TokenIdentity, until deadline: ContinuousClock.Instant) throws -> Data {
        let alert = NSAlert()
        alert.messageText = tr("Nailed Bridge • Подписать один раз с PIN?", "Nailed Bridge • Sign once with a PIN?")
        alert.informativeText = tr(
            "Запросить подпись может любое приложение. Вводи PIN от nailed, только если сам начал подключение.\nPIN не сохранится. Окно закроется через 30 секунд.",
            "Any app can request a signature. Enter your nailed PIN only if you started the connection.\nThe PIN won’t be saved. This window closes in 30 seconds."
        ) + "\nSHA-256\n\(identity.fingerprint)"
        let field = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 320, height: 24))
        alert.accessoryView = field
        alert.window.initialFirstResponder = field
        alert.addButton(withTitle: tr("Подписать", "Sign"))
        alert.addButton(withTitle: tr("Отмена", "Cancel")).keyEquivalent = "\u{1b}"
        let remaining = ContinuousClock.now.duration(to: deadline).components
        let seconds = Double(remaining.seconds) + Double(remaining.attoseconds) / 1e18
        guard seconds > 0 else { throw TKError(.authenticationFailed) }
        let timer = Timer(timeInterval: seconds, repeats: false) { _ in
            MainActor.assumeIsolated { NSApp.abortModal() }
        }
        RunLoop.main.add(timer, forMode: .modalPanel)
        defer {
            timer.invalidate()
            field.stringValue = ""
            alert.window.orderOut(nil)
        }
        NSApp.activate()
        guard alert.runModal() == .alertFirstButtonReturn,
              ContinuousClock.now < deadline, !field.stringValue.isEmpty
        else { throw TKError(.authenticationFailed) }
        return Data(field.stringValue.utf8)
    }
}
