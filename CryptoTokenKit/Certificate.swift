import CryptoKit
import CryptoTokenKit

// Fixed lab-only X.509 v3 profile. No CA, trust settings or external tools.
enum LabCertificate {
    private static func der(_ tag: UInt8, _ value: Data) -> Data {
        let n = value.count
        precondition(n < 65536)
        let length: [UInt8] = n < 128 ? [UInt8(n)] :
            (n < 256 ? [0x81, UInt8(n)] : [0x82, UInt8(n >> 8), UInt8(n & 255)])
        return Data([tag] + length) + value
    }
    private static func seq(_ parts: Data...) -> Data { der(0x30, parts.reduce(Data(), +)) }
    private static func oid(_ bytes: UInt8...) -> Data { der(6, Data(bytes)) }

    #if !NAILED_CTK_DEBUG
    static func make(publicKey: Data, mode: LabIdentity.Mode = .pin, sign: (Data) throws -> Data) throws -> Data {
        try make(publicKey: publicKey, commonName: mode.label, sign: sign)
    }
    #endif

    static func make(publicKey: Data, commonName: String, sign: (Data) throws -> Data) throws -> Data {
        guard publicKey.count == 65, publicKey.first == 4 else { throw TKError(.badParameter) }
        let algorithm = seq(oid(42,134,72,206,61,4,3,2))
        let name = seq(der(0x31, seq(oid(85,4,3), der(12, Data(commonName.utf8)))))
        let clock = DateFormatter()
        clock.locale = Locale(identifier: "en_US_POSIX")
        clock.timeZone = TimeZone(secondsFromGMT: 0)
        clock.dateFormat = "yyMMddHHmmss'Z'"
        let now = Date()
        func time(_ offset: TimeInterval) -> Data {
            der(23, Data(clock.string(from: now.addingTimeInterval(offset)).utf8))
        }
        let curve = seq(oid(42,134,72,206,61,2,1), oid(42,134,72,206,61,3,1,7))
        let spki = seq(curve, der(3, Data([0]) + publicKey))
        let critical = Data([1,1,255])
        let basic = seq(oid(85,29,19), critical, der(4, seq()))
        let usage = seq(oid(85,29,15), critical, der(4, der(3, Data([7,128]))))
        let client = seq(oid(85,29,37), der(4, seq(oid(43,6,1,5,5,7,3,2))))
        let serial = Data([1]) + Data(SHA256.hash(data: publicKey).prefix(15))
        let tbs = seq(der(160, Data([2,1,2])), der(2, serial), algorithm, name,
                      seq(time(-300), time(7 * 86400)), name, spki, der(163, seq(basic, usage, client)))
        let signature = try sign(tbs)
        let key = try P256.Signing.PublicKey(x963Representation: publicKey)
        guard try key.isValidSignature(P256.Signing.ECDSASignature(derRepresentation: signature), for: tbs)
        else { throw TKError(.authenticationFailed) }
        return seq(tbs, algorithm, der(3, Data([0]) + signature))
    }
}
