// SPDX-License-Identifier: Apache-2.0
import Foundation
import Security
import CryptoKit

enum NailedClient {
    struct Failure: LocalizedError {
        let message: String
        var errorDescription: String? { message }
    }
    private static let path = "/tmp/nailed_signing.sock"
    private static let rule = #"anchor apple generic and identifier "com.ne-bknn.nailed" and certificate leaf[subject.OU] = "6RQQWGRA2K""#

    private static func withPeer<T>(_ action: (Int32) throws -> T) throws -> T {
        var addr = sockaddr_un()
        let bytes = path.utf8CString
        guard bytes.count <= MemoryLayout.size(ofValue: addr.sun_path) else { throw Failure(message: tr("Слишком длинный путь к сокету", "Socket path too long")) }
        addr.sun_family = sa_family_t(AF_UNIX)
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        withUnsafeMutableBytes(of: &addr.sun_path) { $0.copyBytes(from: bytes.map { UInt8(bitPattern: $0) }) }
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw Failure(message: tr("Ошибка сокета \(errno)", "socket errno \(errno)")) }
        defer { close(fd) }
        guard fcntl(fd, F_SETFL, O_NONBLOCK) == 0 else { throw Failure(message: tr("Ошибка fcntl \(errno)", "fcntl errno \(errno)")) }
        let rc = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        if rc != 0 {
            guard errno == EINPROGRESS else { throw Failure(message: tr("Ошибка подключения \(errno)", "connect errno \(errno)")) }
            var poller = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
            guard poll(&poller, 1, 1500) > 0 else { throw Failure(message: tr("Время ожидания подключения истекло", "connect timeout")) }
            var error: Int32 = 0
            var n = socklen_t(MemoryLayout.size(ofValue: error))
            guard getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &n) == 0, error == 0 else { throw Failure(message: tr("Не удалось подключиться \(error)", "connect failed \(error)")) }
        }
        var uid: uid_t = 0
        var gid: gid_t = 0
        guard getpeereid(fd, &uid, &gid) == 0, uid == geteuid() else { throw Failure(message: tr("Не удалось проверить пользователя процесса", "Peer user check failed")) }
        var token = audit_token_t()
        var length = socklen_t(MemoryLayout.size(ofValue: token))
        guard getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &length) == 0,
              length == MemoryLayout.size(ofValue: token) else { throw Failure(message: tr("Ошибка токена аудита процесса \(errno)", "Peer audit token errno \(errno)")) }
        let attributes = [kSecGuestAttributeAudit: withUnsafeBytes(of: token) { Data($0) }] as CFDictionary
        var code: SecCode?
        let status = SecCodeCopyGuestWithAttributes(nil, attributes, [], &code)
        guard status == errSecSuccess, let code else { throw Failure(message: tr("Поиск процесса \(status)", "Peer lookup OSStatus \(status)")) }
        var requirement: SecRequirement?
        guard SecRequirementCreateWithString(rule as CFString, [], &requirement) == errSecSuccess,
              let requirement else { throw Failure(message: tr("Некорректное требование к подписи", "Invalid signing requirement")) }
        let result = SecCodeCheckValidity(code, [], requirement)
        guard result == errSecSuccess else { throw Failure(message: tr("Недействительная подпись nailed (OSStatus \(result))", "Invalid nailed signature (OSStatus \(result))")) }
        var disk: SecStaticCode?
        guard SecCodeCopyStaticCode(code, [], &disk) == errSecSuccess, let disk,
              SecStaticCodeCheckValidity(disk, SecCSFlags(rawValue: kSecCSStrictValidate), requirement) == errSecSuccess
        else { throw Failure(message: tr("Не удалось проверить nailed на диске.", "Cannot verify nailed on disk.")) }
        var noPipe: Int32 = 1
        guard setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noPipe, 4) == 0 else { throw Failure(message: tr("Ошибка настройки сокета", "Socket setup")) }
        return try action(fd)
    }

    private static func command(_ fd: Int32, _ fields: [String: String]) throws -> Data {
        var line = try JSONSerialization.data(withJSONObject: fields) + Data([10])
        defer { line.resetBytes(in: 0..<line.count) }
        let count = line.withUnsafeBytes { send(fd, $0.baseAddress, $0.count, 0) }
        guard count == line.count else { throw Failure(message: tr("Ошибка отправки", "Send failed")) }
        var response = Data()
        var buffer = [UInt8](repeating: 0, count: 4096)
        let deadline = ProcessInfo.processInfo.systemUptime + 3
        while response.count < 32768 && ProcessInfo.processInfo.systemUptime < deadline {
            var wait = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            guard poll(&wait, 1, 3000) > 0 else { break }
            let count = recv(fd, &buffer, buffer.count, 0)
            guard count > 0 else { break }
            response.append(contentsOf: buffer.prefix(count))
            if let end = response.firstIndex(of: 10) { return Data(response.prefix(upTo: end)) }
        }
        throw Failure(message: tr("Нет ответа от nailed", "Missing response from nailed"))
    }

    private struct Response: Decodable {
        let ok: Bool
        let version: String?
        let `protocol`: Int?
        let type: String?
        let certificate: Data?
        let signature: Data?
    }

    private static func request(_ fd: Int32, _ name: String, _ args: [String: String] = [:]) throws -> Response {
        var fields = args
        fields["cmd"] = name
        let result = try JSONDecoder().decode(Response.self, from: command(fd, fields))
        guard result.ok else { throw Failure(message: tr("nailed отклонил команду \(name). Проверь ключ и состояние сервера.", "nailed rejected \(name). Check its identity and server status.")) }
        return result
    }

    private static func version(_ fd: Int32) throws -> String {
        let response = try request(fd, "VERSION")
        guard response.protocol == 1, let version = response.version, !version.isEmpty else {
            throw Failure(message: tr("Неподдерживаемый протокол nailed.", "Unsupported nailed protocol."))
        }
        return version
    }

    static func check() throws -> String { try withPeer(version) }

    private static func identity(_ fd: Int32) throws -> TokenIdentity {
        _ = try version(fd)
        guard try request(fd, "KEY_TYPE").type == "application-password" else { throw TokenError.requiresPIN }
        guard let der = try request(fd, "CERTIFICATE").certificate else { throw TokenError.certificate }
        return try TokenIdentity(der: der)
    }

    static func identity() throws -> TokenIdentity { try withPeer(identity) }

    static func sign(id: Data, digest: Data, authorize: ((Data) throws -> Data) throws -> Data) throws -> Data {
        guard id.count == 32, digest.count == 32 else { throw TokenError.certificate }
        return try withPeer { fd in
            let current = try identity(fd)
            guard current.id == id else { throw TokenError.conflict }
            return try authorize { pin in
                guard !pin.isEmpty, pin.count <= 1024, let text = String(data: pin, encoding: .utf8)
                else { throw Failure(message: tr("Неверный формат PIN.", "Invalid PIN format.")) }
                _ = try request(fd, "LOGIN", ["pin": text])
                let response = try request(fd, "SIGN", ["algorithm":"ECDSA", "digest": digest.base64EncodedString()])
                guard let sig = response.signature, TokenXPC.verify(sig, digest: digest, certificate: current.certificate)
                else { throw Failure(message: tr("Не удалось проверить подпись.", "Signature verification failed.")) }
                return sig
            }
        }
    }
}
