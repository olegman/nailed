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

private struct Snapshot {
    var version = "—"
    var hasDriver = false
    var expires: Date?
    var biometric = false

    var token: String {
        guard hasDriver else { return "—" }
        if matched { return tr("Активен", "Active") }
        return registered ? tr("Зарегистрирован", "Registered") : tr("Не зарегистрирован", "Not registered")
    }

    var expiry: String {
        guard let expires else { return "—" }
        let language = InterfaceLanguage.current
        let formatter = DateFormatter()
        formatter.locale = language.locale
        formatter.dateFormat = language == .ru ? "dd.MM.yyyy" : "MMM d, yyyy"
        return tr("до ", "Until ") + formatter.string(from: expires)
    }
    var mode: TokenXPC.Mode?
    var matched = false
    var registered = false
    var issue: Error?

    static func read() -> Self {
        var result = Self()
        let auth = LAContext()
        result.biometric = auth.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
            && auth.biometryType == .touchID
        auth.invalidate()
        do {
            guard let driver = TKTokenDriver.Configuration.driverConfigurations[TokenXPC.driverID]
            else { throw TKError(.tokenNotFound) }
            let config = driver.tokenConfigurations[TokenXPC.instance]
            result.registered = config != nil
            result.mode = TokenXPC.Mode(data: config?.configurationData)
            result.hasDriver = true
            result.version = try NailedClient.check()
            guard let config else { return result }
            let identity = try NailedClient.identity()
            result.expires = identity.expires
            guard result.mode != nil,
                  config.keychainItems.count == 2,
                  config.keychainItems.allSatisfy({ $0.objectID as? Data == identity.id })
            else { throw TokenError.conflict }
            result.matched = true
        } catch { result.issue = error }
        return result
    }
}

@MainActor private final class PanelState: ObservableObject {
    @Published var info: Snapshot?
    @Published var seconds: Int?
    @Published var page = 0
    @Published var arming = false
    @Published var hover: String?
    private var reading = false
    private var probe: NSXPCConnection?

    var headline: String {
        guard let info else { return tr("Проверяем компоненты…", "Checking components…") }
        if info.issue != nil { return tr("Нужна проверка", "Needs attention") }
        if !info.registered { return tr("Токен не зарегистрирован", "Token not registered") }
        guard let seconds, seconds >= -1 else { return tr("Сервис подписи недоступен", "Signing service unavailable") }
        if seconds == -1 { return tr("Выполняется запрос…", "Processing request…") }
        if seconds > 0 { return tr("Ожидается запрос подписи", "Waiting for a signature request") }
        if info.mode == .manual { return tr("PIN при каждой подписи", "PIN required for every signature") }
        return info.biometric ? tr("Токен готов к подписи", "Token ready to sign") : tr("Доступен ручной ввод PIN", "Manual PIN entry available")
    }

    func refresh() {
        guard !reading else { return }
        reading = true
        Task {
            let value = await Task.detached { Snapshot.read() }.value
            info = value
            reading = false
            poll()
        }
    }

    func poll() {
        guard info?.registered == true else { seconds = nil; return }
        guard probe == nil else { return }
        do {
            let group = try TokenXPC.group()
            let channel = NSXPCConnection(machServiceName: group + ".manual", options: [])
            channel.setCodeSigningRequirement(TokenXPC.requirement(TokenXPC.host, group: group))
            channel.remoteObjectInterface = NSXPCInterface(with: ManualControl.self)
            probe = channel
            channel.resume()
            let finish: (Int) -> Void = { [weak self, weak channel] value in
                DispatchQueue.main.async {
                    guard let self, let channel, self.probe === channel else { return }
                    self.seconds = value
                    self.probe = nil
                    channel.invalidate()
                }
            }
            DispatchQueue.main.asyncAfter(deadline: .now() + 2) { finish(-2) }
            guard let control = channel.remoteObjectProxyWithErrorHandler({ _ in finish(-2) }) as? ManualControl
            else { finish(-2); return }
            control.status(reply: finish)
        } catch { seconds = -2 }
    }
}

struct TokenMenu: View {
    @AppStorage(InterfaceLanguage.key) private var language = InterfaceLanguage.system
    @StateObject private var login = LoginItem()
    @StateObject private var panel = PanelState()

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 9) {
                if panel.page != 0 {
                    Button { panel.page = 0 } label: { Image(systemName: "chevron.left") }
                        .buttonStyle(.plain).accessibilityLabel(tr("Назад", "Back"))
                }
                Text(["Nailed Bridge", tr("Настройки", "Settings"), tr("Диагностика", "Diagnostics")][panel.page])
                    .font(.system(size: 17, weight: .semibold))
                Spacer()
                if panel.page == 0 {
                    Button { panel.page = 1 } label: { Image(systemName: "gearshape").font(.title3) }
                        .buttonStyle(.plain).help(tr("Настройки", "Settings")).accessibilityLabel(tr("Настройки", "Settings"))
                } else {
                    Text(Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0.5.0").foregroundStyle(.secondary)
                }
            }.padding(.horizontal, 7)
            if panel.page == 0 {
                overview
            } else if panel.page == 1 {
                settings
            } else {
                diagnostics
            }
        }
        .padding(13)
        .frame(width: 330)
        .background { surface }
        .environment(\.locale, language.resolved().locale)
        .onChange(of: language) { panel.hover = nil; panel.refresh() }
        .onAppear {
            panel.page = 0
            panel.hover = nil
            login.status = SMAppService.mainApp.status
        }
        .task {
            var tick = 0
            while !Task.isCancelled {
                if tick % 15 == 0 { panel.refresh() }
                else if panel.seconds ?? 0 > 0 || tick % 3 == 0 { panel.poll() }
                tick += 1
                do { try await Task.sleep(for: .seconds(1)) } catch { return }
            }
        }
    }

    @ViewBuilder private var surface: some View {
        if #available(macOS 26, *) {
            Color.clear.glassEffect(.regular, in: RoundedRectangle(cornerRadius: 20))
        } else {
            RoundedRectangle(cornerRadius: 14).fill(.regularMaterial)
        }
    }

    private var overview: some View {
        VStack(alignment: .leading, spacing: 9) {
            HStack(spacing: 8) {
                Circle().fill(panel.info == nil ? Color.secondary :
                    (panel.info?.matched == true && (panel.seconds ?? -2) >= -1 ? Color.green : Color.orange))
                    .frame(width: 9, height: 9)
                Text(panel.headline).fontWeight(.medium)
            }.padding(.horizontal, 7)
            Divider()
            detail("square.stack.3d.up", "nailed", panel.info?.version)
            detail("server.rack", tr("Сервис подписи", "Signing service"), panel.seconds.map { $0 == -2 ? tr("Нет ответа", "No response") : tr("Работает", "Running") })
            detail("cpu", tr("Токен macOS", "macOS token"), panel.info?.token)
            detail("doc.badge.clock", tr("Сертификат", "Certificate"), panel.info?.expiry)
            if panel.info?.mode == .manual {
                detail("keyboard", tr("Подпись", "Signing"), tr("Ввод PIN", "Manual PIN"))
            } else {
                detail("touchid", "Touch ID", panel.info.map { $0.biometric ? tr("Доступен", "Available") : tr("Недоступен", "Unavailable") })
            }
            Divider()
            VStack(spacing: 1) {
                if panel.info?.mode != .manual {
                    action("circle.grid.3x3.fill", tr("Ввести PIN один раз", "Enter PIN once"),
                           trailing: (panel.seconds ?? 0) > 0 ? tr("\(panel.seconds ?? 0) с", "\(panel.seconds ?? 0) s") : "") {
                        perform(armManual)
                    }.disabled(panel.arming || panel.info?.matched != true || panel.seconds != 0)
                }
                action("waveform.path.ecg", tr("Диагностика", "Diagnostics"), next: true) {
                    panel.page = 2
                    panel.refresh()
                }
            }
        }
    }

    private var settings: some View {
        VStack(spacing: 3) {
            Picker(tr("Язык", "Language"), selection: $language) {
                Text(tr("Как в системе", "System default")).tag(InterfaceLanguage.system)
                Text("Русский").tag(InterfaceLanguage.ru)
                Text("English").tag(InterfaceLanguage.en)
            }.pickerStyle(.menu).padding(7)
            if login.status == .requiresApproval {
                action("gearshape", tr("Настроить вход в систему…", "Manage login items…")) { SMAppService.openSystemSettingsLoginItems() }
            } else {
                Toggle(tr("Запускать при входе", "Launch at login"), isOn: Binding(
                    get: { login.status == .enabled },
                    set: { enabled in perform { try login.setEnabled(enabled) } }
                )).toggleStyle(.switch).controlSize(.small).padding(7)
            }
            Divider()
            action(panel.info?.mode == .manual ? "checkmark" : "keyboard",
                   tr("PIN при каждой подписи", "Ask for PIN every time")) { perform(enableManual) }
                .disabled(panel.info?.mode == .manual || panel.seconds == -1)
            action(panel.info?.mode == .touchID ? "checkmark" : "touchid", "Touch ID") { perform(enable) }
                .disabled(panel.info?.mode == .touchID || panel.seconds == -1)

            action("arrow.clockwise", tr("Восстановить регистрацию", "Restore registration")) { perform {
                try Self.restoreRegistration()
                try SigningJob.shared.start()
                try show(NailedClient.identity())
            } }
            action("trash", panel.info?.mode == .manual ? tr("Отключить токен…", "Disable token…") :
                   tr("Отключить токен и забыть PIN…", "Disable token and forget PIN…")) { perform(disable) }
            Divider()
            action("power", tr("Завершить Nailed Bridge", "Quit Nailed Bridge")) { NSApp.terminate(nil) }
        }
    }

    private var diagnostics: some View {
        VStack(alignment: .leading, spacing: 5) {
            Text(panel.info?.issue?.localizedDescription ?? panel.headline).fontWeight(.medium).padding(.horizontal, 7)
            Text(tr("Проверка не запрашивает PIN и не подключается к VPN.", "This check won’t ask for a PIN or connect to the VPN."))
                .font(.callout).foregroundStyle(.secondary).padding(.horizontal, 7)
            Divider()
            action("arrow.clockwise", tr("Проверить снова", "Check again")) {
                panel.info = nil
                panel.refresh()
            }
            action("doc.text", tr("Показать сертификат…", "Show certificate…")) { perform { try show(NailedClient.identity()) } }
        }
    }

    private func detail(_ symbol: String, _ title: String, _ value: String?) -> some View {
        HStack(spacing: 8) {
            Image(systemName: symbol).frame(width: 18)
            Text(title)
            Spacer()
            Text(value ?? "—").foregroundStyle(.secondary).lineLimit(1)
        }.padding(.horizontal, 7)
    }

    private func action(_ symbol: String, _ title: String, trailing: String = "",
                        next: Bool = false, run: @escaping () -> Void) -> some View {
        Button(action: run) {
            HStack(spacing: 8) {
                Image(systemName: symbol).frame(width: 18)
                Text(title)
                Spacer()
                if next { Image(systemName: "chevron.right").foregroundStyle(.secondary) }
                if !trailing.isEmpty { Text(trailing).monospacedDigit().foregroundStyle(.secondary) }
            }
            .padding(.horizontal, 7).frame(height: 30)
            .background(.primary.opacity(panel.hover == title ? 0.09 : 0), in: RoundedRectangle(cornerRadius: 7))
            .contentShape(Rectangle())
        }.buttonStyle(.plain).onHover { inside in
            if inside { panel.hover = title } else if panel.hover == title { panel.hover = nil }
        }
    }

    private static func driver() throws -> TKTokenDriver.Configuration {
        guard let driver = TKTokenDriver.Configuration.driverConfigurations[TokenXPC.driverID]
        else { throw TKError(.tokenNotFound) }
        return driver
    }

    static func registered() throws -> Bool {
        try driver().tokenConfigurations[TokenXPC.instance] != nil
    }

    // Only the public certificate fingerprint is needed after an extension update.
    private static let manualID = "ManualCertificateSHA256"

    private static func checkedMode(_ config: TKToken.Configuration?, id: Data) throws -> TokenXPC.Mode? {
        guard let config else { return nil }
        guard let mode = TokenXPC.Mode(data: config.configurationData),
              config.keychainItems.count == 2,
              config.keychainItems.allSatisfy({ $0.objectID as? Data == id })
        else { throw TokenError.conflict }
        return mode
    }

    static func restoreRegistration() throws {
        let identity = try NailedClient.identity()
        let driver = try driver()
        if try checkedMode(driver.tokenConfigurations[TokenXPC.instance], id: identity.id) != nil { return }
        let mode = try TokenAccess.restorationMode(id: identity.id,
            manualID: UserDefaults.standard.data(forKey: manualID))
        let items = try identity.items()
        let config = driver.addTokenConfiguration(for: TokenXPC.instance)
        config.configurationData = mode.data
        config.keychainItems = items
    }

    private func enableManual() throws {
        let identity = try NailedClient.identity()
        let driver = try Self.driver()
        let existing = driver.tokenConfigurations[TokenXPC.instance]
        let previous = try Self.checkedMode(existing, id: identity.id)
        guard previous != .manual else { return }
        let items = try identity.items()
        let alert = NSAlert()
        alert.messageText = tr("Запрашивать PIN при каждой подписи?", "Ask for a PIN for every signature?")
        alert.informativeText = tr(
            "Bridge удалит свой сохранённый PIN для этого сертификата, если он есть. Новый PIN сохраняться не будет. Запросить подпись может любое приложение. Вводи PIN только при ожидаемом запросе.",
            "Bridge will remove its saved PIN for this certificate if present. PINs won’t be saved. Any app can request a signature. Enter your PIN only when you expect a request."
        ) + "\nSHA-256\n\(identity.fingerprint)"
        alert.addButton(withTitle: tr("Отмена", "Cancel"))
        alert.addButton(withTitle: tr("Включить ручной ввод", "Enable manual entry"))
        guard alert.runModal() == .alertSecondButtonReturn else { return }
        guard try Self.checkedMode(driver.tokenConfigurations[TokenXPC.instance], id: identity.id) == previous
        else { throw TokenError.conflict }
        try SigningJob.shared.start()
        do { try TokenAccess.forget(id: identity.id) }
        catch {
            if existing == nil { SigningJob.shared.stop() }
            throw error
        }
        UserDefaults.standard.set(identity.id, forKey: Self.manualID)
        let config = existing ?? driver.addTokenConfiguration(for: TokenXPC.instance)
        config.configurationData = TokenXPC.Mode.manual.data
        if existing == nil { config.keychainItems = items }
        try show(identity)
    }

    private func perform(_ action: () throws -> Void) {
        defer { panel.refresh() }
        NSApp.activate()
        do { try action() }
        catch { NSAlert(error: error).runModal() }
    }

    private func show(_ identity: TokenIdentity) throws {
        let alert = NSAlert()
        alert.messageText = SecCertificateCopySubjectSummary(identity.certificate) as String? ?? "nailed"
        let status = try Self.registered() ? tr("Токен зарегистрирован", "Token registered") : tr("Токен отключён", "Token disabled")
        alert.informativeText = "\(status)\nSHA-256\n\(identity.fingerprint)"
        alert.runModal()
    }

    private func armManual() throws {
        guard try Self.registered() else { throw TKError(.tokenNotFound) }
        let id = try NailedClient.identity().id
        let group = try TokenXPC.group()
        let channel = NSXPCConnection(machServiceName: group + ".manual", options: [])
        channel.setCodeSigningRequirement(TokenXPC.requirement(TokenXPC.host, group: group))
        channel.remoteObjectInterface = NSXPCInterface(with: ManualControl.self)
        channel.resume()
        let finish: (Bool) -> Void = { ready in
            DispatchQueue.main.async {
                channel.invalidate()
                panel.arming = false
                panel.poll()
                if ready { panel.seconds = 60; return }
                NSApp.activate()
                let alert = NSAlert()
                alert.messageText = tr("Не удалось включить разовый PIN", "Couldn’t enable one-time PIN entry")
                alert.informativeText = tr("Проверь регистрацию токена и дождись завершения предыдущего запроса.", "Check token registration and wait for the previous request to finish.")
                alert.runModal()
            }
        }
        guard let control = channel.remoteObjectProxyWithErrorHandler({ _ in finish(false) }) as? ManualControl
        else { channel.invalidate(); throw TKError(.communicationError) }
        panel.arming = true
        control.arm(id, reply: finish)
    }

    private func enable() throws {
        let identity = try NailedClient.identity()
        let driver = try Self.driver()
        let existing = driver.tokenConfigurations[TokenXPC.instance]
        let previous = try Self.checkedMode(existing, id: identity.id)
        if previous == .touchID {
            try SigningJob.shared.start()
            return try show(identity)
        }
        let auth = LAContext()
        guard auth.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil),
              auth.biometryType == .touchID else { throw TokenError.unavailable }
        let items = try identity.items()
        let alert = NSAlert()
        alert.messageText = tr("Включить подпись с Touch ID?", "Enable signing with Touch ID?")
        alert.informativeText = tr(
            "Введи PIN от nailed для проверки и сохранения в Связке ключей этого Mac.\nЗапросить подпись может любое приложение. Подтверждай только ожидаемые запросы.",
            "Enter your nailed PIN to verify it and save it in this Mac’s Keychain.\nAny app can request a signature. Approve only requests you expect."
        ) + "\nSHA-256\n\(identity.fingerprint)"
        let field = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 320, height: 24))
        alert.accessoryView = field
        alert.window.initialFirstResponder = field
        alert.addButton(withTitle: tr("Включить", "Enable"))
        alert.addButton(withTitle: tr("Отмена", "Cancel"))
        guard alert.runModal() == .alertFirstButtonReturn else { return }
        var pin = Data(field.stringValue.utf8)
        field.stringValue = ""
        defer { pin.resetBytes(in: 0..<pin.count) }
        let challenge = Data(SHA256.hash(data: Data(UUID().uuidString.utf8)))
        _ = try NailedClient.sign(id: identity.id, digest: challenge) { try $0(pin) }
        guard try Self.checkedMode(driver.tokenConfigurations[TokenXPC.instance], id: identity.id) == previous
        else { throw TokenError.conflict }
        try SigningJob.shared.start()
        do { try TokenAccess.save(pin, id: identity.id) }
        catch {
            if existing == nil { SigningJob.shared.stop() }
            throw error
        }
        UserDefaults.standard.removeObject(forKey: Self.manualID)
        let config = existing ?? driver.addTokenConfiguration(for: TokenXPC.instance)
        config.configurationData = TokenXPC.Mode.touchID.data
        if existing == nil { config.keychainItems = items }
        try show(identity)
    }

    private func disable() throws {
        let alert = NSAlert()
        let driver = try Self.driver()
        let manual = TokenXPC.Mode(data: driver.tokenConfigurations[TokenXPC.instance]?.configurationData) == .manual
        alert.messageText = manual ? tr("Отключить токен?", "Disable token?") :
            tr("Отключить токен и удалить сохранённый PIN?", "Disable the token and delete the saved PIN?")
        alert.informativeText = tr("Ключ и сертификат nailed останутся на этом Mac.", "Your nailed key and certificate will stay on this Mac.")
        alert.addButton(withTitle: tr("Отмена", "Cancel"))
        alert.addButton(withTitle: tr("Отключить", "Disable"))
        guard alert.runModal() == .alertSecondButtonReturn else { return }
        if !manual { try TokenAccess.forget() }
        SigningJob.shared.stop()
        UserDefaults.standard.removeObject(forKey: Self.manualID)
        if driver.tokenConfigurations[TokenXPC.instance] != nil {
            driver.removeTokenConfiguration(for: TokenXPC.instance)
        }
    }
}
