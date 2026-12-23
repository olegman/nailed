// SPDX-License-Identifier: Apache-2.0
import SwiftUI
import AppKit
import CryptoKit
import CryptoTokenKit
import LocalAuthentication
import ServiceManagement

private final class LoginItem: ObservableObject {
    @Published var status = SMAppService.mainApp.status

    func setEnabled(_ enabled: Bool) throws {
        let service = SMAppService.mainApp
        defer { status = service.status }
        if enabled { try service.register() }
        else { try service.unregister() }
        if service.status == .requiresApproval {
            SMAppService.openSystemSettingsLoginItems()
        }
    }
}

struct TokenMenu: View {
    @StateObject private var login = LoginItem()

    var body: some View {
        Text("Nailed Bridge")
            .onAppear { login.status = SMAppService.mainApp.status }
        Button("Check nailed connection") {
            perform {
                let version = try NailedClient.check()
                let alert = NSAlert()
                alert.messageText = "Verified nailed • " + version
                alert.informativeText = "Protocol 1. No PIN, certificate or signing requests."
                alert.runModal()
            }
        }
        Button("Enable with Touch ID…") { perform(enable) }
        Button("Show Certificate…") { perform { try show(NailedClient.identity()) } }
        Button("Disable and Forget PIN…") { perform(disable) }
        Divider()
        if login.status == .requiresApproval {
            Button("Review Login Items…") { SMAppService.openSystemSettingsLoginItems() }
        } else {
            Toggle("Launch at Login", isOn: Binding(
                get: { login.status == .enabled },
                set: { enabled in perform { try login.setEnabled(enabled) } }
            ))
        }
        Divider()
        Button("Quit Nailed Bridge") { NSApp.terminate(nil) }
    }

    private static func driver() throws -> TKTokenDriver.Configuration {
        guard let driver = TKTokenDriver.Configuration.driverConfigurations[TokenXPC.driverID]
        else { throw TKError(.tokenNotFound) }
        return driver
    }

    static func registered() throws -> Bool {
        try driver().tokenConfigurations[TokenXPC.instance] != nil
    }

    private func perform(_ action: () throws -> Void) {
        NSApp.activate()
        do { try action() }
        catch { NSAlert(error: error).runModal() }
    }

    private func show(_ identity: TokenIdentity) throws {
        let alert = NSAlert()
        alert.messageText = SecCertificateCopySubjectSummary(identity.certificate) as String? ?? "nailed"
        let status = try Self.registered() ? "Token registered" : "Token disabled"
        alert.informativeText = "\(status)\nSHA-256\n\(identity.fingerprint)"
        alert.runModal()
    }

    private func enable() throws {
        let identity = try NailedClient.identity()
        let driver = try Self.driver()
        if let current = driver.tokenConfigurations[TokenXPC.instance] {
            guard current.configurationData == TokenXPC.version, current.keychainItems.count == 2,
                  current.keychainItems.allSatisfy({ $0.objectID as? Data == identity.id })
            else { throw TokenError.conflict }
            try SigningJob.shared.start()
            return try show(identity)
        }
        let auth = LAContext()
        guard auth.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil),
              auth.biometryType == .touchID else { throw TokenError.unavailable }
        let items = try identity.items()
        let alert = NSAlert()
        alert.messageText = "Enable signing with Touch ID?"
        alert.informativeText = """
        Enter the nailed PIN to verify it and save it in this Mac’s Keychain.
        Any app can request a signature. Approve only requests you expect.
        SHA-256
        \(identity.fingerprint)
        """
        let field = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 320, height: 24))
        alert.accessoryView = field
        alert.window.initialFirstResponder = field
        alert.addButton(withTitle: "Enable")
        alert.addButton(withTitle: "Cancel")
        guard alert.runModal() == .alertFirstButtonReturn else { return }
        var pin = Data(field.stringValue.utf8)
        field.stringValue = ""
        defer { pin.resetBytes(in: 0..<pin.count) }
        let challenge = Data(SHA256.hash(data: Data(UUID().uuidString.utf8)))
        _ = try NailedClient.sign(id: identity.id, digest: challenge) { try $0(pin) }
        try SigningJob.shared.start()
        do { try TokenAccess.save(pin, id: identity.id) }
        catch { SigningJob.shared.stop(); throw error }
        let config = driver.addTokenConfiguration(for: TokenXPC.instance)
        config.configurationData = TokenXPC.version
        config.keychainItems = items
        try show(identity)
    }

    private func disable() throws {
        let alert = NSAlert()
        alert.messageText = "Disable the hardware token and forget its saved PIN?"
        alert.informativeText = "Your nailed key and certificate will stay on this Mac."
        alert.addButton(withTitle: "Cancel")
        alert.addButton(withTitle: "Disable")
        guard alert.runModal() == .alertSecondButtonReturn else { return }
        SigningJob.shared.stop()
        try TokenAccess.forget()
        let driver = try Self.driver()
        if driver.tokenConfigurations[TokenXPC.instance] != nil {
            driver.removeTokenConfiguration(for: TokenXPC.instance)
        }
    }
}
