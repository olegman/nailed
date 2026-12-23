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
        let bytes = try! Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[1]))
        let wrongSource = try! JSONSerialization.data(withJSONObject: ["ok":true, "certificate":bytes.base64EncodedString()])
        precondition((try? PublicSource.parse(wrongSource)) == nil)
        precondition(Probe.fingerprint(Data()) == nil)
        let cert = Exchange("test", der: bytes) { successes += 1 }
        cert.ping("test") { value in
            cert.confirm(value) { precondition(!$0) }
            cert.certificate("invalid") { precondition($0.isEmpty) }
            cert.certificate(value) { precondition($0 == bytes) }
            cert.certificate(value) { precondition($0.isEmpty) }
            cert.received("bad") { precondition(!$0) }
            cert.received(Probe.fingerprint(bytes)!) { precondition($0) }
            cert.received(Probe.fingerprint(bytes)!) { precondition(!$0) }
        }
        precondition(successes == 2)
        print("PASS: requirements, challenge, rejected mismatches and replay")
    }
}
