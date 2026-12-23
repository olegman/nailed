// SPDX-License-Identifier: Apache-2.0
import Foundation

@main enum Control {
    static func main() {
        guard CommandLine.arguments.count == 2, let team = Probe.team() else { return }
        let id = CommandLine.arguments[1]
        guard id.hasPrefix(Probe.prefix) else { return }
        Probe.runClient(team: team, id: id)
    }
}
