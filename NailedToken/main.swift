// SPDX-License-Identifier: Apache-2.0
import AppKit
import CryptoKit
import LocalAuthentication
import Security

// A separate entry point: do not start AppService, refreshState or the signing server.
private func publicCertificate() throws -> Data {
    let context = LAContext()
    context.interactionNotAllowed = true
    let query: [CFString: Any] = [
        kSecClass: kSecClassCertificate,
        kSecAttrAccessGroup: try TokenAccess.group(),
        kSecUseDataProtectionKeychain: true,
        kSecUseAuthenticationContext: context,
        kSecMatchLimit: kSecMatchLimitAll,
        kSecReturnData: true
    ]
    var result: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &result)
    guard status == errSecSuccess else { throw TokenAccess.failure(status) }
    let matches = (result as? [Data] ?? []).filter { der in
        guard let cert = SecCertificateCreateWithData(nil, der as CFData) else { return false }
        return SecCertificateCopySubjectSummary(cert) as String? == "NailedDebug"
    }
    guard matches.count == 1 else { throw TokenAccess.failure(errSecInvalidItemRef) }
    return matches[0]
}

private func serveOnce() throws {
    let der = try publicCertificate()
    let fd = socket(AF_UNIX, SOCK_STREAM, 0)
    guard fd >= 0 else { throw POSIXError(.EIO) }
    defer { close(fd) }
    let path = FileManager.default.temporaryDirectory.appendingPathComponent("NailedDebug-Cert.sock").path
    var address = sockaddr_un()
    let bytes = path.utf8CString
    guard bytes.count <= MemoryLayout.size(ofValue: address.sun_path) else { throw POSIXError(.ENAMETOOLONG) }
    address.sun_family = sa_family_t(AF_UNIX)
    address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
    withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: bytes.map { UInt8(bitPattern: $0) }) }
    let result = withUnsafePointer(to: &address) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
        }
    }
    guard result == 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
    defer { unlink(path) }
    guard listen(fd, 1) == 0 else { throw POSIXError(.EIO) }
    print("READY NailedDebug public certificate")
    fflush(stdout)
    var ready = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
    guard poll(&ready, 1, 15000) > 0 else { throw POSIXError(.ETIMEDOUT) }
    let client = accept(fd, nil, nil)
    guard client >= 0 else { throw POSIXError(.EIO) }
    defer { close(client) }
    var uid: uid_t = 0
    var gid: gid_t = 0
    guard getpeereid(client, &uid, &gid) == 0, uid == geteuid() else { throw POSIXError(.EPERM) }
    var timeout = timeval(tv_sec: 3, tv_usec: 0)
    var noPipe: Int32 = 1
    guard setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout.size(ofValue: timeout))) == 0,
          setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &noPipe, 4) == 0 else { throw POSIXError(.EIO) }
    let expected = Array("{\"cmd\":\"CERTIFICATE\"}\n".utf8)
    var request = [UInt8](repeating: 0, count: expected.count)
    guard recv(client, &request, expected.count, MSG_WAITALL) == expected.count, request == expected
    else { throw POSIXError(.EINVAL) }
    let response = try JSONSerialization.data(withJSONObject: ["ok": true, "certificate": der.base64EncodedString()]) + Data([10])
    try response.withUnsafeBytes { bytes in
        guard send(client, bytes.baseAddress, bytes.count, 0) == bytes.count else { throw POSIXError(.EIO) }
    }
    print("Source SHA-256 " + SHA256.hash(data: der).map { String(format: "%02X", $0) }.joined(separator: ":"))
}

if CommandLine.arguments.contains("--public-certificate-only") {
    do { try serveOnce() }
    catch { print("STOP: public certificate unavailable: \(error)"); exit(1) }
    exit(0)
}
NSApplication.shared.setActivationPolicy(.accessory)
NailedApp.main()
