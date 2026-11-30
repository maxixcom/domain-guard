import Foundation
import Network

struct IPInfoHTTPError: LocalizedError {
    let status: Int
    var errorDescription: String? { "IPinfo вернул HTTP \(status)." }
}

final class ExitProbe {
    private let queue: DispatchQueue
    private let interface: String
    private let source: IPAddress
    private var process: Process?
    private var completion: ((Result<IPInfo, Error>) -> Void)?

    init(interface: String, source: IPAddress, queue: DispatchQueue) {
        self.queue = queue
        self.interface = interface
        self.source = source
    }

    func start(_ completion: @escaping (Result<IPInfo, Error>) -> Void) {
        self.completion = completion
        let process = Process()
        let output = Pipe()
        let host = source.isIPv4 ? "ipinfo.io" : "v6.ipinfo.io"
        process.executableURL = URL(fileURLWithPath: "/usr/bin/curl")
        process.arguments = [
            "-q", source.isIPv4 ? "-4" : "-6", "--noproxy", "*", "--proto", "=https",
            "--interface", "if!\(interface)", "--connect-timeout", "4", "--max-time", "6",
            "--max-filesize", "16384", "--silent", "--write-out", "\n%{http_code}|%{local_ip}|%{remote_ip}",
            "https://\(host)/json"
        ]
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice

        do { try process.run() } catch {
            finish(.failure(GuardError("Не удалось запустить проверку IPinfo: \(error.localizedDescription)")))
            return
        }
        self.process = process
        DispatchQueue.global(qos: .utility).async { [weak self] in
            let data = output.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            guard let self else { return }
            self.queue.async { [self] in
                guard self.process === process else { return }
                let result = Result { try self.validate(data, exitStatus: process.terminationStatus) }
                self.finish(result)
            }
        }
    }

    func cancel() {
        completion = nil
        if let process, process.isRunning { process.terminate() }
        process = nil
    }

    static func decodeResponse(_ data: Data, exitStatus: Int32) throws -> (IPInfo, IPAddress, IPAddress) {
        guard exitStatus == 0 else {
            let reason = exitStatus == 28 ? "IPinfo не ответил вовремя." : "Не удалось связаться с IPinfo (curl \(exitStatus))."
            throw GuardError(reason)
        }
        guard let separator = data.lastIndex(of: 0x0a) else {
            throw GuardError("IPinfo вернул неполный ответ.")
        }
        let fields = String(decoding: data[data.index(after: separator)...], as: UTF8.self)
            .split(separator: "|", omittingEmptySubsequences: false)
        guard fields.count == 3, let status = Int(fields[0]) else {
            throw GuardError("Не удалось прочитать результат проверки IPinfo.")
        }
        guard status == 200 else { throw IPInfoHTTPError(status: status) }
        let info = try JSONDecoder().decode(IPInfo.self, from: data[..<separator])
        guard let local = IPAddress(NWEndpoint.Host(String(fields[1]))),
              let remote = IPAddress(NWEndpoint.Host(String(fields[2]))),
              let observed = IPAddress(NWEndpoint.Host(info.ip)),
              observed.isIPv4 == local.isIPv4, remote.isIPv4 == local.isIPv4,
              info.country.utf8.count == 2, Locale.Region.isoRegions.contains(Locale.Region(info.country)) else {
            throw GuardError("IPinfo вернул некорректную страну или IP.")
        }
        return (info, local, remote)
    }

    private func validate(_ data: Data, exitStatus: Int32) throws -> IPInfo {
        let (info, local, remote) = try Self.decodeResponse(data, exitStatus: exitStatus)
        guard local == source else {
            throw GuardError("IPinfo использовал другой локальный адрес, чем целевое соединение.")
        }
        guard remote.routeInterface == interface else {
            throw GuardError("Маршрут к IPinfo не совпадает с интерфейсом соединения.")
        }
        return info
    }

    private func finish(_ result: Result<IPInfo, Error>) {
        let callback = completion
        cancel()
        callback?(result)
    }
}
