import Foundation

final class Local: NSObject, NSXPCListenerDelegate {
    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection c: NSXPCConnection) -> Bool {
        c.exportedInterface = NSXPCInterface(with: ProbeProtocol.self)
        c.exportedObject = Exchange("local") {}
        c.resume()
        return true
    }
}
@main enum LocalCheck {
    static func main() {
        let delegate = Local()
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
            remote.confirm(value) { ok in if ok { done.signal() } }
        }
        print(done.wait(timeout: .now() + 4) == .success ? "PASS anonymous XPC" : "FAIL")
    }
}
