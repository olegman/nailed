// SPDX-License-Identifier: Apache-2.0
import CryptoTokenKit
import OSLog

@objc(XPCProbeDriver)
final class XPCProbeDriver: TKTokenDriver, TKTokenDriverDelegate {
    override init() {
        super.init()
        delegate = self
    }

    func tokenDriver(_ driver: TKTokenDriver, tokenFor config: TKToken.Configuration) throws -> TKToken {
        let id = config.instanceID
        if Relay.valid(id) { return RelayToken(tokenDriver: driver, instanceID: id) }
        guard id.hasPrefix(Probe.prefix), UUID(uuidString: String(id.dropFirst(Probe.prefix.count))) != nil,
              let team = Probe.team() else { throw TKError(.badParameter) }
        Probe.runClient(team: team, id: id)
        return TKToken(tokenDriver: driver, instanceID: id)
    }
}

final class RelayToken: TKToken, TKTokenDelegate {
    override init(tokenDriver: TKTokenDriver, instanceID: TKToken.InstanceID) {
        super.init(tokenDriver: tokenDriver, instanceID: instanceID)
        delegate = self
    }

    func createSession(_ token: TKToken) throws -> TKTokenSession {
        guard let cert = configuration.keychainItems.compactMap({ $0 as? TKTokenKeychainCertificate }).first,
              let hash = Probe.fingerprint(cert.data), configuration.configurationData == Data(hash.utf8) else { throw TKError(.objectNotFound) }
        return RelaySession(token: self, instance: configuration.instanceID, der: cert.data)
    }
}

final class RelaySession: TKTokenSession, TKTokenSessionDelegate {
    let instance: String
    let der: Data
    init(token: TKToken, instance: String, der: Data) {
        self.instance = instance
        self.der = der
        super.init(token: token)
        delegate = self
    }

    func tokenSession(_ session: TKTokenSession, supports operation: TKTokenOperation,
                      keyObjectID: Any, algorithm: TKTokenKeyAlgorithm) -> Bool {
        operation == .signData && keyObjectID as? Data == Data(instance.utf8) &&
            (algorithm.isAlgorithm(.ecdsaSignatureDigestX962SHA256) ||
             algorithm.isAlgorithm(.ecdsaSignatureDigestX962))
    }

    func tokenSession(_ session: TKTokenSession, sign digest: Data, keyObjectID: Any,
                      algorithm: TKTokenKeyAlgorithm) throws -> Data {
        guard digest.count == 32, let team = Probe.team(),
              tokenSession(session, supports: .signData, keyObjectID: keyObjectID, algorithm: algorithm)
        else { throw TKError(.badParameter) }
        let channel = NSXPCConnection(machServiceName: Probe.service(team), options: [])
        channel.setCodeSigningRequirement(Probe.requirement(Probe.host, team: team))
        channel.remoteObjectInterface = NSXPCInterface(with: RelayProtocol.self)
        channel.resume()
        defer { channel.invalidate() }
        let result = Response()
        let proxy = channel.remoteObjectProxyWithErrorHandler { _ in result.done.signal() }
        guard let peer = proxy as? RelayProtocol else { throw TKError(.authenticationFailed) }
        peer.sign(instance, digest: digest) { signature in
            result.lock.withLock { result.signature = signature }
            result.done.signal()
        }
        guard result.done.wait(timeout: .now() + 45) == .success else { throw TKError(.authenticationFailed) }
        let signature = result.lock.withLock { result.signature }
        guard Relay.verify(signature, digest, der: der) else { throw TKError(.authenticationFailed) }
        return signature
    }

    private final class Response: @unchecked Sendable {
        let done = DispatchSemaphore(value: 0)
        let lock = NSLock()
        var signature = Data()
    }
}
