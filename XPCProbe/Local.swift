import Foundation

final class Local: NSObject, NSXPCListenerDelegate {
    var der: Data?
    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection c: NSXPCConnection) -> Bool {
        c.exportedInterface = NSXPCInterface(with: ProbeProtocol.self)
        c.exportedObject = Exchange("local", der: der) {}
        c.resume()
        return true
    }
}
@main enum LocalCheck {
    static func main() throws {
        let delegate = Local()
        delegate.der = try Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[1]))
        let listener = NSXPCListener.anonymous()
        listener.delegate = delegate
        listener.resume()
        defer { listener.invalidate(); withExtendedLifetime(delegate) {} }
        let client = NSXPCConnection(listenerEndpoint: listener.endpoint)
        client.remoteObjectInterface = NSXPCInterface(with: ProbeProtocol.self)
        client.resume()
        defer { client.invalidate() }
        let done = DispatchSemaphore(value: 0)
        let remote = client.remoteObjectProxyWithErrorHandler { print($0.localizedDescription) } as! ProbeProtocol
        remote.ping("local") { value in
            remote.certificate(value) { bytes in
                guard bytes == delegate.der, let hash = Probe.fingerprint(bytes) else { return }
                remote.received(hash) { ok in if ok { done.signal() } }
            }
        }
        print(done.wait(timeout: .now() + 4) == .success ? "PASS anonymous XPC" : "FAIL")
    }
}
