import AppKit
import CryptoKit
import CryptoTokenKit

@main
@MainActor
final class NailedLab: NSObject, NSApplicationDelegate {
    private let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 540, height: 410),
                                  styleMask: [.titled, .closable, .miniaturizable],
                                  backing: .buffered, defer: false)
    private let input = NSSecureTextField()
    private let message = NSTextField(wrappingLabelWithString: "Choose a new lab PIN. Never use your VPN PIN.")

    private lazy var selector = NSSegmentedControl(labels: ["PIN", "Touch ID"], trackingMode: .selectOne,
                                                   target: self, action: #selector(changeMode))
    private lazy var savedButtons = NSStackView(views: [
        NSButton(title: "Save lab PIN with Touch ID", target: self, action: #selector(savePIN)),
        NSButton(title: "Forget saved PIN", target: self, action: #selector(forgetPIN))
    ])
    private var mode: LabIdentity.Mode { selector.selectedSegment == 1 ? .touch : .pin }

    @objc private func changeMode() {
        input.isHidden = mode == .touch
        savedButtons.isHidden = input.isHidden
        refresh()
    }

    static func main() {
        let app = NSApplication.shared
        let host = NailedLab()
        app.delegate = host
        withExtendedLifetime(host) { app.run() }
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        window.title = "NailedLab"
        window.isReleasedWhenClosed = false
        input.placeholderString = "Lab PIN only (existing to save, new to create)"
        selector.selectedSegment = 0
        let buttons = NSStackView(views: [
            NSButton(title: "Create test token", target: self, action: #selector(registerToken)),
            NSButton(title: "Check registration", target: self, action: #selector(refresh)),
            NSButton(title: "Remove test token", target: self, action: #selector(removeToken))
        ])
        let stack = NSStackView(views: [NSTextField(labelWithString: "Disposable Secure Enclave identity · 7 days"),
                                        selector, input, buttons, savedButtons, message])
        stack.orientation = .vertical
        stack.spacing = 16
        stack.frame = NSRect(x: 20, y: 20, width: 500, height: 370)
        input.widthAnchor.constraint(equalToConstant: 470).isActive = true
        message.isSelectable = true
        message.preferredMaxLayoutWidth = 470
        message.lineBreakMode = .byCharWrapping
        window.contentView?.addSubview(stack)
        window.center()
        window.makeKeyAndOrderFront(nil)
        NSApp.activate()
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }

    @objc private func registerToken() { run(create) }
    @objc private func refresh() { run(check) }
    @objc private func removeToken() {
        let alert = NSAlert()
        alert.messageText = "Remove only the \(mode.label) test identity?"
        alert.addButton(withTitle: "Cancel")
        alert.addButton(withTitle: "Remove")
        guard alert.runModal() == .alertSecondButtonReturn else { return }
        run {
            if mode == .pin { try SavedPIN.forget(id: pinToken().id) }
            try driverConfig().removeTokenConfiguration(for: mode.rawValue)
            return "Lab token removed."
        }
    }

    private func pinToken() throws -> (id: Data, blob: Data, publicKey: Data) {
        guard mode == .pin,
              let token = try driverConfig().tokenConfigurations[LabIdentity.Mode.pin.rawValue],
              let blob = token.configurationData, !blob.isEmpty,
              let cert = token.keychainItems.compactMap({ $0 as? TKTokenKeychainCertificate }).first,
              let parsed = SecCertificateCreateWithData(nil, cert.data as CFData),
              let pub = SecCertificateCopyKey(parsed) else { throw LabError.incompleteRegistration }
        return (Data(SHA256.hash(data: cert.data)), blob, try LabIdentity.publicBytes(pub))
    }

    @objc private func savePIN() {
        run {
            let token = try pinToken()
            var pin = Data(input.stringValue.utf8)
            input.stringValue = ""
            defer { pin.resetBytes(in: 0..<pin.count) }
            let auth = try LabStore.context(mode: .pin, credential: pin)
            defer { auth.invalidate() }
            let digest = SHA256.hash(data: Data("NailedLab PIN check".utf8) + token.id)
            let request = try SigningRequest(data: Data(digest), key: token.id, expected: token.id,
                                             algorithm: .ecdsaSignatureDigestX962SHA256)
            let sig = try LabStore.sign(request, blob: token.blob, context: auth, matching: token.publicKey)
            let pub = try P256.Signing.PublicKey(x963Representation: token.publicKey)
            guard try pub.isValidSignature(P256.Signing.ECDSASignature(derRepresentation: sig), for: digest)
            else { throw TKError(.authenticationFailed) }
            try SavedPIN.save(pin, id: token.id)
            return "Saved lab PIN with Touch ID. " + (try check())
        }
    }

    @objc private func forgetPIN() {
        run {
            try SavedPIN.forget(id: pinToken().id)
            return "Saved PIN cleared. Test key and certificate unchanged."
        }
    }

    func run(_ action: () throws -> String) {
        defer { input.stringValue = "" }
        do { message.stringValue = try action() }
        catch { message.stringValue = "Lab error: " + String(describing: error) }
    }

    func driverConfig() throws -> TKTokenDriver.Configuration {
        guard let driver = TKTokenDriver.Configuration.driverConfigurations[LabIdentity.driverID]
        else { throw LabError.driverUnavailable }
        return driver
    }

    func check() throws -> String {
        let driver = try driverConfig()
        guard let token = driver.tokenConfigurations[mode.rawValue] else {
            return "Driver found. No \(mode.label) token registered."
        }
        guard token.keychainItems.count == 2, token.configurationData?.isEmpty == false
        else { throw LabError.incompleteRegistration }
        guard let cert = token.keychainItems.compactMap({ $0 as? TKTokenKeychainCertificate }).first
        else { throw LabError.incompleteRegistration }
        let fingerprint = SHA256.hash(data: cert.data).map { String(format: "%02X", $0) }.joined(separator: ":")
        return "\(mode.label) registered. Client SHA-256 (select and copy):\n" + fingerprint
    }

    func create() throws -> String {
        let driver = try driverConfig()
        guard driver.tokenConfigurations[mode.rawValue] == nil else { throw LabError.alreadyExists }
        let mode = self.mode
        let pin = mode == .pin ? input.stringValue : ""
        guard mode == .touch || pin.count >= 8 else { throw LabError.pinTooShort }
        let context = try LabStore.context(mode: mode, pin: pin)
        defer { context.invalidate() }
        let key = try LabStore.create(context: context, mode: mode)
        let pub = key.publicKey.x963Representation
        let der = try LabCertificate.make(publicKey: pub, mode: mode) { try key.signature(for: $0).derRepresentation }
        guard let cert = SecCertificateCreateWithData(nil, der as CFData),
              let publicKey = SecKeyCreateWithData(pub as CFData, [
                kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
                kSecAttrKeyClass: kSecAttrKeyClassPublic
              ] as CFDictionary, nil) else { throw TKError(.corruptedData) }
        let items = try LabIdentity.items(certificate: cert, publicKey: publicKey, mode: mode)
        // Check restoration with a fresh authentication context before registration.
        let auth = try LabStore.context(mode: mode, pin: pin)
        defer { auth.invalidate() }
        let id = Data(SHA256.hash(data: der))
        let digest = SHA256.hash(data: Data("NailedLab probe".utf8))
        let request = try SigningRequest(data: Data(digest), key: id, expected: id,
                                         algorithm: .ecdsaSignatureDigestX962SHA256)
        let sig = try LabStore.sign(request, blob: key.dataRepresentation, context: auth, matching: pub)
        guard try key.publicKey.isValidSignature(P256.Signing.ECDSASignature(derRepresentation: sig), for: digest)
        else { throw TKError(.authenticationFailed) }
        let config = driver.addTokenConfiguration(for: mode.rawValue)
        config.configurationData = key.dataRepresentation
        config.keychainItems = items
        return try check()
    }

    enum LabError: Error { case pinTooShort, driverUnavailable, alreadyExists, incompleteRegistration }
}
