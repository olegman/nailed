// SPDX-License-Identifier: Apache-2.0
import SwiftUI
import AppKit
import CryptoKit
import CryptoTokenKit
import LocalAuthentication

struct TokenMenu: View {
    @EnvironmentObject var app: AppService

    var body: some View {
        Text("NailedDebug • isolated test")
        Button("Check debug socket") {
            Task { @MainActor in
                do { let result = try await probe(); NSApp.activate(); notify(result) }
                catch { notify(error.localizedDescription) }
            }
        }.disabled(!app.serverStatus.isRunning)
        Button("Prepare test identity…") {
            perform {
                try withPIN("Choose a new test PIN (8+ characters). Use the same PIN to resume.") { pin in
                    guard pin.count >= 8, let core = app.core as? NailedCore else { throw TKError(.badParameter) }
                    try core.prepareDebugIdentity(pin: pin)
                    app.refreshState()
                    try showFingerprint(identity())
                }
            }
        }.disabled(app.hasCertificate)
        Button("Enable CryptoTokenKit") { perform { try enable() } }
        Button("Pause CryptoTokenKit") {
            perform {
                let removed = try unregisterIdentity()
                let status = removed ? "NailedDebug token paused." : "NailedDebug token already inactive."
                notify(status + " Saved PIN unchanged. Use Enable CryptoTokenKit to resume.")
            }
        }
        Button("Use Touch ID…") { perform { try save() } }
        Button("Show SHA-256") { perform { try showFingerprint(identity()) } }
        Button("Forget saved PIN") {
            perform {
                try forget()
                notify("Saved test PIN removed. The key and certificate are unchanged.")
            }
        }
        Button("Disable CryptoTokenKit") {
            perform {
                _ = try unregisterIdentity()
                try forget()
                notify("Test token disabled and saved PIN cleared.")
            }
        }
    }

    private func probe() async throws -> String {
        let config = try driver()
        let instance = SocketProbe.prefix + UUID().uuidString
        let report = try SocketProbe.report(instance)
        let path = FileManager.default.temporaryDirectory.appendingPathComponent("NailedDebug.sock").path
        let team = String(try TokenAccess.group().prefix(10))
        let baseline = await Task.detached { DebugPeer.check(path: path, team: team) }.value
        guard baseline.hasPrefix("PASS") else { return "Host • " + baseline }
        var lookup = report
        lookup[kSecReturnData] = true
        let token = config.addTokenConfiguration(for: instance)
        defer {
            config.removeTokenConfiguration(for: instance)
            SecItemDelete(report as CFDictionary)
        }
        token.configurationData = Data(path.utf8)
        // A public-only placeholder forces CTK to instantiate this diagnostic driver.
        let tag = Data(instance.utf8)
        guard let key = TKTokenKeychainKey(certificate: nil, objectID: tag) else { throw TKError(.badParameter) }
        key.keyType = kSecAttrKeyTypeECSECPrimeRandom as String
        key.keySizeInBits = 256
        let expected = P256.Signing.PrivateKey().publicKey.x963Representation
        key.publicKeyData = expected
        key.applicationTag = tag
        key.label = instance
        key.canSign = true
        key.canDecrypt = false
        key.canPerformKeyExchange = false
        key.isSuitableForLogin = false
        key.constraints = [NSNumber(value: TKTokenOperation.signData.rawValue): NSNumber(value: true)]
        token.keychainItems = [key]
        for attempt in 0..<32 {
            try await Task.sleep(nanoseconds: 250_000_000)
            var data: CFTypeRef?
            let status = SecItemCopyMatching(lookup as CFDictionary, &data)
            if status == errSecSuccess, let bytes = data as? Data {
                return "Extension • " + String(decoding: bytes, as: UTF8.self)
            }
            guard status == errSecItemNotFound else { throw TokenAccess.failure(status) }
            if attempt == 2 || attempt == 12 {
                await Task.detached { Self.activateProbe(tag: tag, expected: expected) }.value
            }
        }
        return "No extension report. Socket access unknown."
    }

    nonisolated private static func activateProbe(tag: Data, expected: Data) {
        let context = LAContext()
        context.interactionNotAllowed = true
        let query: [CFString: Any] = [kSecClass: kSecClassKey, kSecAttrKeyClass: kSecAttrKeyClassPrivate,
            kSecAttrApplicationTag: tag, kSecAttrAccessGroup: "com.apple.token",
            kSecUseDataProtectionKeychain: true, kSecReturnRef: true, kSecUseAuthenticationContext: context]
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              let result, CFGetTypeID(result) == SecKeyGetTypeID() else { return }
        let key = result as! SecKey
        guard let publicKey = SecKeyCopyPublicKey(key),
              (try? TokenAccess.publicBytes(publicKey)) == expected else { return }
        // Trigger the temporary driver only. ProbeToken always rejects session creation.
        _ = SecKeyCreateSignature(key, .ecdsaSignatureDigestX962SHA256, Data(repeating: 0, count: 32) as CFData, nil)
    }

    private func perform(_ action: () throws -> Void) {
        NSApp.activate()
        do { try action() }
        catch {
            let failure = error as NSError
            notify("\(failure.localizedDescription) (\(failure.domain) \(failure.code))")
        }
    }

    private func notify(_ title: String) {
        let alert = NSAlert()
        alert.messageText = title
        alert.runModal()
    }

    private func withPIN(_ reason: String, action: (Data) throws -> Void) throws {
        let alert = NSAlert()
        alert.messageText = "NailedDebug • test PIN only"
        alert.informativeText = reason
        let field = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 320, height: 24))
        alert.accessoryView = field
        alert.window.initialFirstResponder = field
        alert.addButton(withTitle: "Continue")
        alert.addButton(withTitle: "Cancel")
        guard alert.runModal() == .alertFirstButtonReturn else { return }
        var pin = Data(field.stringValue.utf8)
        field.stringValue = ""
        defer { pin.resetBytes(in: 0..<pin.count) }
        try action(pin)
    }

    private func identity() throws -> TokenAccess.Identity {
        guard let core = app.core, let der = try core.exportCertificate(),
              try core.getCertificateInfo()?.isValid == true else { throw TKError(.objectNotFound) }
        let identity = try TokenAccess.Identity(der: der, needsPIN: core.protectionType == .applicationPassword)
        let context = LAContext()
        context.interactionNotAllowed = true
        defer { context.invalidate() }
        _ = try identity.resolve(context)
        return identity
    }

    private func showFingerprint(_ identity: TokenAccess.Identity) {
        let alert = NSAlert()
        alert.messageText = "NailedDebug • client SHA-256"
        let value = identity.id.map { String(format: "%02X", $0) }.joined(separator: ":")
        alert.informativeText = value
        alert.addButton(withTitle: "Copy SHA-256")
        alert.addButton(withTitle: "Close")
        if alert.runModal() == .alertFirstButtonReturn {
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(value, forType: .string)
        }
    }

    private func driver() throws -> TKTokenDriver.Configuration {
        guard let driver = TKTokenDriver.Configuration.driverConfigurations[TokenAccess.driverID]
        else { throw TKError(.tokenNotFound) }
        return driver
    }

    private func unregisterIdentity() throws -> Bool {
        let config = try driver()
        guard config.tokenConfigurations[TokenAccess.instance] != nil else { return false }
        config.removeTokenConfiguration(for: TokenAccess.instance)
        return true
    }

    private func enable() throws {
        let identity = try identity()
        let driver = try driver()
        let items = try identity.items()
        if let current = driver.tokenConfigurations[TokenAccess.instance] {
            guard current.keychainItems.count == 2,
                  current.keychainItems.allSatisfy({ $0.objectID as? Data == identity.id }),
                  current.configurationData == Data([identity.needsPIN ? 1 : 0])
            else { return notify("Disable the old debug token before registering another certificate.") }
        } else {
            let config = driver.addTokenConfiguration(for: TokenAccess.instance)
            config.configurationData = Data([identity.needsPIN ? 1 : 0])
            config.keychainItems = items
        }
        showFingerprint(identity)
    }

    private func save() throws {
        let identity = try identity()
        guard identity.needsPIN else { return notify("This key already uses system authentication.") }
        let probe = LAContext()
        guard probe.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil),
              probe.biometryType == .touchID else { return notify("Touch ID is unavailable.") }
        try withPIN("Save the test PIN on this Mac. Each CryptoTokenKit signature requires Touch ID.") { pin in
            let auth = try TokenAccess.passwordContext(pin)
            defer { auth.invalidate() }
            let digest = SHA256.hash(data: Data("NailedDebug verify PIN".utf8) + identity.id)
            let signature = try identity.sign(Data(digest), context: auth)
            let pub = try P256.Signing.PublicKey(x963Representation: identity.publicKey)
            guard try pub.isValidSignature(P256.Signing.ECDSASignature(derRepresentation: signature), for: digest),
                  let acl = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                                            .biometryCurrentSet, nil)
            else { throw TKError(.authenticationFailed) }
            var item = try TokenAccess.query(id: identity.id)
            item[kSecAttrAccessControl] = acl
            item[kSecValueData] = pin
            let status = SecItemAdd(item as CFDictionary, nil)
            if status == errSecDuplicateItem { return notify("Already saved. Forget the saved PIN before replacing it.") }
            guard status == errSecSuccess else { throw TokenAccess.failure(status) }
            notify("Test PIN saved for CryptoTokenKit.")
        }
    }

    private func forget() throws {
        let status = SecItemDelete(try TokenAccess.query(id: nil) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw TokenAccess.failure(status) }
    }
}
