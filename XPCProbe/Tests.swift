import Foundation
import Security

@main enum Tests {
    static func main() {
        let team = "ABCDE12345"
        precondition(Probe.valid(team) && !Probe.valid("invalid") && !Probe.valid("ABCD.12345"))
        for id in [Probe.host, Probe.client, Probe.control] {
            var requirement: SecRequirement?
            precondition(SecRequirementCreateWithString(Probe.requirement(id, team: team) as CFString, [], &requirement) == 0)
        }
        var successes = 0
        let exchange = Exchange("test") { successes += 1 }
        exchange.ping("other") { precondition($0.isEmpty) }
        exchange.confirm("") { precondition(!$0) }
        exchange.ping("test") { value in
            precondition(UUID(uuidString: value) != nil)
            exchange.confirm("wrong") { precondition(!$0) }
            exchange.confirm(value) { precondition($0) }
            exchange.confirm(value) { precondition(!$0) }
        }
        precondition(successes == 1)
        print("PASS: requirements, challenge, rejected mismatches and replay")
    }
}
