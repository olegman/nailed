import CryptoTokenKit
import LocalAuthentication

@main
enum LabHost {
    static func main() throws {
        let args = Array(CommandLine.arguments.dropFirst())
        guard args == ["unregister"] || (args.count == 2 && args.first == "register") else {
            print("Usage: NailedLab register test-certificate.der | unregister")
            return
        }
        guard let driver = TKTokenDriver.Configuration.driverConfigurations[LabIdentity.driverID]
        else { throw TKError(.tokenNotFound) }
        if args == ["unregister"] {
            driver.removeTokenConfiguration(for: LabIdentity.instance)
            return
        }
        let der = try Data(contentsOf: URL(fileURLWithPath: args[1]))
        guard let certificate = SecCertificateCreateWithData(nil, der as CFData),
              let pub = SecKeyCopyPublicKey(try LabStore.key(context: LAContext())) else {
            throw TKError(.objectNotFound)
        }
        let items = try LabIdentity.items(certificate: certificate, publicKey: pub)
        let config = driver.tokenConfigurations[LabIdentity.instance] ??
            driver.addTokenConfiguration(for: LabIdentity.instance)
        config.keychainItems = items
    }
}
