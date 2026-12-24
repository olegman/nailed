// SPDX-License-Identifier: Apache-2.0
import AppKit
import SwiftUI

if CommandLine.arguments.dropFirst().first == "--ctk-signer" {
    do { try SigningJob.run() }
    catch { NSLog("NailedBridge XPC startup failed"); exit(1) }
    exit(0)
}


final class MenuDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        do {
            if CommandLine.arguments.dropFirst().first == "--restore-registration" {
                try TokenMenu.restoreRegistration()
            }
            if try TokenMenu.registered() { try SigningJob.shared.start() }
        } catch { NSAlert(error: error).runModal() }
    }

    func applicationWillTerminate(_ notification: Notification) {
        SigningJob.shared.stop()
    }
}

private enum MenuIcon {
    static let chip: NSImage = {
        let image = NSImage(size: NSSize(width: 18, height: 18), flipped: false) { _ in
            NSColor.black.setStroke()
            let chip = NSBezierPath(roundedRect: NSRect(x: 3, y: 3, width: 12, height: 12),
                                    xRadius: 2.75, yRadius: 2.75)
            chip.lineWidth = 1.35
            chip.stroke()
            let pins = NSBezierPath()
            for v in [7.25, 10.75] {
                for (edge, tip) in [(3.0, 0.95), (15.0, 17.05)] {
                    pins.move(to: NSPoint(x: v, y: edge))
                    pins.line(to: NSPoint(x: v, y: tip))
                    pins.move(to: NSPoint(x: edge, y: v))
                    pins.line(to: NSPoint(x: tip, y: v))
                }
            }
            pins.lineWidth = 1.5
            pins.lineCapStyle = .round
            pins.stroke()
            let n = NSBezierPath()
            n.move(to: NSPoint(x: 6.5, y: 6))
            n.line(to: NSPoint(x: 6.5, y: 12))
            n.line(to: NSPoint(x: 11.5, y: 6))
            n.line(to: NSPoint(x: 11.5, y: 12))
            n.lineWidth = 1.5
            n.lineCapStyle = .round
            n.lineJoinStyle = .round
            n.stroke()
            return true
        }
        image.isTemplate = true
        return image
    }()
}

struct TokenApp: App {
    @NSApplicationDelegateAdaptor(MenuDelegate.self) var delegate

    var body: some Scene {
        MenuBarExtra {
            TokenMenu()
        } label: {
            Image(nsImage: MenuIcon.chip)
                .renderingMode(.template)
                .accessibilityLabel("Nailed Bridge")
        }
        .menuBarExtraStyle(.window)
    }
}

NSApplication.shared.setActivationPolicy(.accessory)
TokenApp.main()
