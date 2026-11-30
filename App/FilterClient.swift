import Foundation

private final class Reply {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<FilterStatus, Error>?

    init(_ continuation: CheckedContinuation<FilterStatus, Error>) {
        self.continuation = continuation
    }

    @discardableResult
    func finish(_ result: Result<FilterStatus, Error>) -> Bool {
        let continuation = lock.withLock {
            let current = self.continuation
            self.continuation = nil
            return current
        }
        continuation?.resume(with: result)
        return continuation != nil
    }
}

enum FilterClient {
    enum Command {
        case status
        case apply(Profile)
        case clearProfile
        case clearHistory(through: Date)
    }

    static func request(_ command: Command = .status) async throws -> FilterStatus {
        let team = try ServiceIdentity.team()
        let payload: Data?
        if case .apply(let profile) = command {
            payload = try JSONEncoder().encode(profile)
        } else {
            payload = nil
        }
        return try await withCheckedThrowingContinuation { continuation in
            let reply = Reply(continuation)
            let connection = NSXPCConnection(machServiceName: ServiceIdentity.service(team: team), options: .privileged)
            connection.setCodeSigningRequirement(ServiceIdentity.requirement(for: ServiceIdentity.provider, team: team))
            connection.remoteObjectInterface = NSXPCInterface(with: FilterControl.self)
            connection.invalidationHandler = {
                reply.finish(.failure(TransportError("Служба фильтра недоступна.")))
            }
            connection.resume()
            let finish: (Result<FilterStatus, Error>) -> Void = { result in
                if reply.finish(result) { connection.invalidate() }
            }
            let receive: (Data?, String?) -> Void = { data, error in
                do {
                    if let error { throw GuardError(error) }
                    guard let data else { throw TransportError("Служба вернула пустой ответ.") }
                    finish(.success(try JSONDecoder().decode(FilterStatus.self, from: data)))
                } catch { finish(.failure(error)) }
            }
            let remote = connection.remoteObjectProxyWithErrorHandler { error in
                finish(.failure(TransportError(error.localizedDescription)))
            } as? FilterControl
            guard let remote else {
                finish(.failure(TransportError("Не удалось связаться с фильтром.")))
                return
            }
            let timeout: TimeInterval
            switch command {
            case .apply:
                guard let payload else {
                    finish(.failure(TransportError("Не удалось подготовить профиль.")))
                    return
                }
                remote.apply(payload, reply: receive)
                timeout = 90
            case .clearProfile:
                remote.clearProfile(reply: receive)
                timeout = 90
            case .clearHistory(let date):
                remote.clearHistory(through: date.timeIntervalSince1970, reply: receive)
                timeout = 5
            case .status:
                remote.status(reply: receive)
                timeout = 3
            }
            DispatchQueue.global().asyncAfter(deadline: .now() + timeout) {
                finish(.failure(TransportError("Фильтр не ответил вовремя.")))
            }
        }
    }
}

struct TransportError: LocalizedError {
    let message: String
    init(_ message: String) { self.message = message }
    var errorDescription: String? { message }
}
