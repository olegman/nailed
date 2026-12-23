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
        guard id.hasPrefix(Probe.prefix), UUID(uuidString: String(id.dropFirst(Probe.prefix.count))) != nil,
              let team = Probe.team() else { throw TKError(.badParameter) }
        Probe.runClient(team: team, id: id)
        return TKToken(tokenDriver: driver, instanceID: id)
    }
}
