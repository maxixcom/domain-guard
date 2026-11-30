import Foundation
import Network
import SystemConfiguration

private struct SavedPolicy: Codable {
    var profile: Profile
    var addresses: [String: Set<IPAddress>]
}

private struct Route: Hashable {
    let interface: String
    let source: IPAddress

    var label: String { "\(interface) · IPv\(source.isIPv4 ? 4 : 6) · \(source.presentation)" }
}

private struct Check {
    var lastSeen: TimeInterval
    var nextAttempt: TimeInterval = 0
    var expires: TimeInterval = 0
    var token: UUID?
    var info: IPInfo?
    var message = "Ожидает проверки"
}

struct IPInfoProbeBudget {
    private var starts: [TimeInterval] = []
    private var retryAfter: TimeInterval = 0

    mutating func nextAllowed(at now: TimeInterval) -> TimeInterval {
        starts.removeAll { now - $0 >= 900 }
        let nextSlot = starts.count >= 16 ? starts[0] + 900 : now
        let spaced = starts.last.map { $0 + 2 } ?? now
        return max(nextSlot, spaced, retryAfter)
    }

    mutating func recordStart(at now: TimeInterval) { starts.append(now) }
    mutating func rateLimited(at now: TimeInterval) { retryAfter = now + 60 }
}

final class FilterEngine {
    static let shared = FilterEngine()
    enum Decision { case allow, drop, wait }

    private let lock = NSLock()
    private let dnsQueue = DispatchQueue(label: "com.posiflora.DomainGuard.dns")
    private let probeQueue = DispatchQueue(label: "com.posiflora.DomainGuard.probe")
    private let monitor = NWPathMonitor()
    private var networkChanges: SCDynamicStore?
    private var timer: DispatchSourceTimer?
    private var probes = [UUID: ExitProbe]() // Accessed only on probeQueue.
    private var running = false
    private var policy: SavedPolicy?
    private var destinations = Set<IPAddress>()
    private var checks = [Route: Check]()
    private var lastCheck: IPInfoCheck?
    private var routeIssue: String?
    private var inferredRoutes: [IPAddress: (route: Route?, time: TimeInterval)] = [:]
    private var lastDNSRefresh: TimeInterval = 0
    private var didStartMonitoring = false
    private var networkSettlesAt: TimeInterval = 0
    private var networkRevision: UInt64 = 0
    private var probeBudget = IPInfoProbeBudget()

    private let policyURL = URL(fileURLWithPath: "/Library/Application Support/com.posiflora.DomainGuard", isDirectory: true)
        .appendingPathComponent("policy.json")

    private var lastCheckURL: URL {
        policyURL.deletingLastPathComponent().appendingPathComponent("last-ipinfo-check.json")
    }

    private init() {
        if let data = try? Data(contentsOf: policyURL),
           let stored = try? JSONDecoder().decode(SavedPolicy.self, from: data),
           (try? stored.profile.validated()) == stored.profile {
            policy = stored
            destinations = Set(stored.addresses.values.flatMap { $0 })
        }
        if let data = try? Data(contentsOf: lastCheckURL) {
            lastCheck = try? JSONDecoder().decode(IPInfoCheck.self, from: data)
        }
    }

    func start() {
        lock.withLock { running = true }
        probeQueue.async { [self] in
            if !self.didStartMonitoring {
                self.didStartMonitoring = true
                self.monitor.pathUpdateHandler = { [weak self] _ in self?.pathChanged() }
                self.monitor.start(queue: self.probeQueue)
                self.watchNetworkServices()
            }
            guard self.timer == nil else { return }
            let timer = DispatchSource.makeTimerSource(queue: self.probeQueue)
            timer.schedule(deadline: .now() + 5, repeating: .seconds(5), leeway: .seconds(1))
            timer.setEventHandler { [weak self] in self?.refresh() }
            self.timer = timer
            timer.resume()
        }
    }

    func stop() {
        lock.withLock {
            running = false
            checks.removeAll()
            routeIssue = nil
            inferredRoutes.removeAll()
        }
        probeQueue.async {
            self.timer?.cancel()
            self.timer = nil
            self.cancelProbes()
        }
    }

    func shouldInspect(host: String?, destination: IPAddress?) -> Bool {
        lock.withLock { matches(host: host, destination: destination) }
    }

    private func matches(host: String?, destination: IPAddress?) -> Bool {
        guard let policy else { return false }
        if let host {
            let name = host.lowercased()
            let normalized = name.hasSuffix(".") ? String(name.dropLast()) : name
            guard normalized != "ipinfo.io", normalized != "v6.ipinfo.io" else { return false }
            return policy.profile.domains.contains(normalized)
        }
        return destination.map(destinations.contains) ?? false
    }

    func decision(host: String?, destination: IPAddress?, source: IPAddress?) -> Decision {
        guard let revision = lock.withLock({ running && matches(host: host, destination: destination) ? networkRevision : nil })
        else { return .allow }
        let route: Route?
        if let source, !source.isUnspecified {
            route = source.localInterface.map { Route(interface: $0, source: source) }
        } else {
            route = destination.flatMap { routeForDestination($0, revision: revision) }
        }
        return lock.withLock {
            guard running, let policy, matches(host: host, destination: destination) else { return .allow }
            guard networkRevision == revision else { return .wait }
            let now = ProcessInfo.processInfo.systemUptime
            guard now >= networkSettlesAt else { return .wait }
            guard let route else {
                routeIssue = "Целевое соединение обнаружено, но macOS не сообщила однозначный локальный интерфейс."
                return .drop
            }
            routeIssue = nil
            if checks[route] == nil, checks.count >= 32 {
                guard let oldest = checks.min(by: { $0.value.lastSeen < $1.value.lastSeen })?.key,
                      checks[oldest]?.token == nil else { return .drop }
                checks.removeValue(forKey: oldest)
            }
            var check = checks[route] ?? Check(lastSeen: now)
            check.lastSeen = now
            let waiting = scheduleProbe(route, check: &check, now: now)
            checks[route] = check
            if check.expires > now {
                return check.info?.country == policy.profile.country ? .allow : .drop
            }
            return waiting ? .wait : .drop
        }
    }

    private func routeForDestination(_ destination: IPAddress, revision: UInt64) -> Route? {
        let now = ProcessInfo.processInfo.systemUptime
        if let cached = lock.withLock({ inferredRoutes[destination] }), now - cached.time < 2 {
            return cached.route
        }
        let route = destination.routeInterface.flatMap { interface -> Route? in
            guard interface != "lo0", let source = destination.sourceAddress(on: interface) else { return nil }
            return Route(interface: interface, source: source)
        }
        lock.withLock {
            guard networkRevision == revision else { return }
            if inferredRoutes.count >= 128 { inferredRoutes.removeAll() }
            inferredRoutes[destination] = (route, now)
        }
        return route
    }

    func apply(_ data: Data, reply: @escaping (Data?, String?) -> Void) {
        dnsQueue.async {
            do {
                guard data.count <= 24_576 else { throw GuardError("Профиль слишком большой.") }
                let profile = try JSONDecoder().decode(Profile.self, from: data).validated()
                let previous = self.lock.withLock { self.policy?.addresses ?? [:] }
                var resolved = [String: Set<IPAddress>]()
                for domain in profile.domains {
                    let cached = previous[domain] ?? []
                    resolved[domain] = cached.isEmpty ? IPAddress.resolve(domain) : cached
                }
                guard resolved.values.contains(where: { !$0.isEmpty }) else {
                    throw GuardError("DNS не вернул адреса ни для одного домена. Активный профиль сохранён.")
                }
                let updated = SavedPolicy(profile: profile, addresses: resolved)
                try self.persist(updated)
                self.lock.withLock {
                    self.policy = updated
                    self.destinations = Set(resolved.values.flatMap { $0 })
                    self.checks.removeAll()
                    self.lastDNSRefresh = 0
                    self.routeIssue = nil
                }
                self.encodeStatus(reply)
            } catch {
                reply(nil, error.localizedDescription)
            }
        }
    }

    func clearProfile(reply: @escaping (Data?, String?) -> Void) {
        dnsQueue.async {
            do {
                do {
                    try FileManager.default.removeItem(at: self.policyURL)
                } catch let error as CocoaError where error.code == .fileNoSuchFile {
                    // The profile is already cleared on disk.
                }
                self.lock.withLock {
                    self.policy = nil
                    self.destinations.removeAll()
                    self.checks.removeAll()
                    self.lastDNSRefresh = 0
                    self.routeIssue = nil
                }
                self.encodeStatus(reply)
            } catch {
                reply(nil, error.localizedDescription)
            }
        }
    }

    func encodeStatus(_ reply: (Data?, String?) -> Void) {
        let status = lock.withLock {
            let now = ProcessInfo.processInfo.systemUptime
            return FilterStatus(
                running: running, profile: policy?.profile, addressCount: destinations.count,
                unresolved: policy?.profile.domains.filter { policy?.addresses[$0]?.isEmpty ?? true } ?? [],
                checks: checks.map { route, check in
                    ExitStatus(path: route.label, country: check.info?.country, ip: check.info?.ip,
                               message: check.expires > 0 && check.expires <= now ? "Проверка устарела" : check.message)
                }.sorted { $0.path < $1.path },
                lastCheck: lastCheck, protocolVersion: FilterStatus.currentProtocol, routeIssue: routeIssue
            )
        }
        do { reply(try JSONEncoder().encode(status), nil) }
        catch { reply(nil, error.localizedDescription) }
    }

    private func persist(_ policy: SavedPolicy) throws {
        try FileManager.default.createDirectory(at: policyURL.deletingLastPathComponent(), withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
        try JSONEncoder().encode(policy).write(to: policyURL, options: .atomic)
    }

    @discardableResult
    private func scheduleProbe(_ route: Route, check: inout Check, now: TimeInterval) -> Bool {
        if check.token != nil { return true }
        guard now >= check.nextAttempt, now + 15 >= check.expires else { return false }
        let next = max(networkSettlesAt, probeBudget.nextAllowed(at: now))
        if now < next {
            if check.expires <= now { check.message = "Ожидание лимита запросов IPinfo" }
            return next - now <= 2.5
        }
        probeBudget.recordStart(at: now)
        let token = UUID()
        check.token = token
        if check.expires <= now { check.message = "Проверяется" }
        probeQueue.async { [self] in
            guard self.lock.withLock({ self.running && self.checks[route]?.token == token }) else { return }
            let probe = ExitProbe(interface: route.interface, source: route.source, queue: self.probeQueue)
            self.probes[token] = probe
            probe.start { [weak self] result in
                guard let self else { return }
                self.probes.removeValue(forKey: token)
                let record: IPInfoCheck? = self.lock.withLock {
                    guard var current = self.checks[route], current.token == token,
                          let profile = self.policy?.profile else { return nil }
                    let now = ProcessInfo.processInfo.systemUptime
                    current.token = nil
                    switch result {
                    case .success(let info):
                        current.info = info
                        current.expires = now + 150
                        current.message = info.country == profile.country ? "Разрешено" : "Страна не совпадает"
                    case .failure(let error):
                        current.info = nil
                        current.expires = 0
                        current.nextAttempt = now + 30
                        current.message = error.localizedDescription
                        if (error as? IPInfoHTTPError)?.status == 429 { self.probeBudget.rateLimited(at: now) }
                    }
                    self.checks[route] = current
                    let record = IPInfoCheck(time: Date(), path: route.label, profile: profile.name,
                                             expectedCountry: profile.country, country: current.info?.country,
                                             ip: current.info?.ip, message: current.message)
                    self.lastCheck = record
                    return record
                }
                if let record, let data = try? JSONEncoder().encode(record) {
                    try? data.write(to: self.lastCheckURL, options: .atomic)
                }
            }
        }
        return true
    }

    private func watchNetworkServices() {
        var context = SCDynamicStoreContext(version: 0, info: Unmanaged.passUnretained(self).toOpaque(),
                                            retain: nil, release: nil, copyDescription: nil)
        guard let store = SCDynamicStoreCreate(nil, "DomainGuard" as CFString, { _, _, info in
            guard let info else { return }
            Unmanaged<FilterEngine>.fromOpaque(info).takeUnretainedValue().pathChanged()
        }, &context) else { return }
        let patterns = [
            "State:/Network/Global/(IPv4|IPv6)",
            "State:/Network/Service/[^/]+/(IPv4|IPv6|PPP|IPSec|VPN)",
            "State:/Network/Interface/[^/]+/(IPv4|IPv6|Link)"
        ]
        guard SCDynamicStoreSetNotificationKeys(store, nil, patterns as CFArray),
              SCDynamicStoreSetDispatchQueue(store, probeQueue) else { return }
        networkChanges = store
    }

    private func pathChanged() {
        lock.withLock {
            networkRevision &+= 1
            networkSettlesAt = ProcessInfo.processInfo.systemUptime + 1
            checks.removeAll()
            lastDNSRefresh = 0
            routeIssue = nil
            inferredRoutes.removeAll()
        }
        cancelProbes()
    }

    private func cancelProbes() {
        for probe in probes.values { probe.cancel() }
        probes.removeAll()
    }

    private func refresh() {
        let profile = lock.withLock { () -> Profile? in
            guard running else { return nil }
            let now = ProcessInfo.processInfo.systemUptime
            for route in Array(checks.keys) {
                guard var check = checks[route] else { continue }
                if now - check.lastSeen > 180, check.token == nil {
                    checks.removeValue(forKey: route)
                } else if now - check.lastSeen < 150 {
                    scheduleProbe(route, check: &check, now: now)
                    checks[route] = check
                }
            }
            guard now - lastDNSRefresh >= 60 || lastDNSRefresh == 0 else { return nil }
            lastDNSRefresh = now
            return policy?.profile
        }
        guard let profile else { return }
        dnsQueue.async {
            guard let old = self.lock.withLock({ self.policy }), old.profile == profile else { return }
            var updated = old
            for domain in profile.domains {
                let fresh = IPAddress.resolve(domain)
                // Retain previously seen addresses for cached DNS answers and open connections.
                let combined = (old.addresses[domain] ?? []).union(fresh)
                if combined.count <= 512 { updated.addresses[domain] = combined }
            }
            guard updated.addresses != old.addresses else { return }
            self.lock.withLock {
                self.policy = updated
                self.destinations = Set(updated.addresses.values.flatMap { $0 })
            }
            try? self.persist(updated)
        }
    }
}
