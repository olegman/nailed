// SPDX-License-Identifier: Apache-2.0
import Foundation

@main enum ManualWindowTest {
    static func main() {
        precondition(InterfaceLanguage.system.resolved(["ru-RU", "en"]) == .ru)
        precondition(InterfaceLanguage.system.resolved(["en-GB", "ru"]) == .en)
        precondition(InterfaceLanguage.system.resolved(["fr", "ru-UA"]) == .ru)
        precondition(InterfaceLanguage.system.resolved(["fr"]) == .en)
        precondition(InterfaceLanguage.ru.resolved(["en"]) == .ru)
        precondition(InterfaceLanguage.en.resolved(["ru"]) == .en)
        if let choice = UserDefaults.standard.string(forKey: InterfaceLanguage.key), ["ru", "en"].contains(choice) {
            precondition(tr("ru", "en") == choice)
        }
        let now = ContinuousClock.now
        let id = Data(repeating: 1, count: 32)
        let noLookup: (Data) -> Void = { _ in fatalError("Manual mode must skip saved PIN lookup") }
        precondition((try? TokenAccess.restorationMode(id: id, manualID: id, checkSaved: noLookup)) == .manual)
        precondition((try? TokenAccess.restorationMode(id: id, manualID: Data(), checkSaved: noLookup)) == nil)
        var checked = false
        let restored = try? TokenAccess.restorationMode(id: id, manualID: nil) { checked = $0 == id }
        precondition(checked && restored == .touchID)
        precondition((try? TokenAccess.restorationMode(id: id, manualID: nil) { _ in throw TokenError.conflict }) == nil)
        print("PASS registration recovery and certificate mismatch")
        var window = ManualWindow()
        precondition(TokenXPC.Mode(data: Data("xpc-v1".utf8)) == .touchID)
        precondition(TokenXPC.Mode(data: TokenXPC.Mode.manual.data) == .manual)
        precondition(TokenXPC.Mode(data: nil) == nil)
        precondition(TokenXPC.Mode(data: Data("other".utf8)) == nil)
        precondition(!window.needsPIN(.touchID, id: id))
        window.arm(id)
        precondition(window.needsPIN(.manual, id: id))
        precondition(window.needsPIN(.manual, id: id))
        precondition(!window.needsPIN(.touchID, id: id))
        window.arm(id)
        precondition(window.needsPIN(.touchID, id: id))
        precondition(!window.needsPIN(.touchID, id: id))
        print("PASS persistent PIN, legacy Touch ID, mode changes, unknown registration")
        window.arm(id, now: now)
        precondition(window.remaining(now: now) == 60)
        precondition(window.remaining(now: now.advanced(by: .milliseconds(59500))) == 1)
        precondition(window.remaining(now: now.advanced(by: .seconds(60))) == 0)
        precondition(window.take(id, now: now.advanced(by: .seconds(59))))
        precondition(window.remaining(now: now) == 0)
        // The choice is consumed before any prompt, including cancelled attempts.
        precondition(!window.take(id, now: now.advanced(by: .seconds(59))))
        window.arm(id, now: now)
        precondition(!window.take(id, now: now.advanced(by: .seconds(60))))
        window.arm(id, now: now)
        precondition(!window.take(Data(repeating: 2, count: 32), now: now))
        precondition(!window.take(id, now: now))
        print("PASS manual window: default, single attempt, expiry, certificate binding")
    }
}
