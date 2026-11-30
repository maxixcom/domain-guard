import Foundation
import Combine
import NetworkExtension
import SystemExtensions

@MainActor
final class ProfilesModel: NSObject, ObservableObject, OSSystemExtensionRequestDelegate {
    @Published private(set) var catalog: Catalog
    @Published private(set) var status: FilterStatus?
    @Published private(set) var filterHistory: [IPInfoCheck]
    @Published private(set) var manualHistory: [IPInfoCheck]
    @Published private(set) var historyClearPending: Date?
    var lastFilterCheck: IPInfoCheck? { filterHistory.last }
    var lastManualCheck: IPInfoCheck? { manualHistory.last }

    @Published private(set) var checkingExit = false
    @Published private(set) var enabled = false
    @Published private(set) var busy = false
    @Published private(set) var message = ""

    private let manager = NEFilterManager.shared()
    private var activation: CheckedContinuation<Void, Error>?
    private var activationRequest: OSSystemExtensionRequest?
    private var propertiesRequest: OSSystemExtensionRequest?
    private var activationMonitor: Task<Void, Never>?
    private var deactivating = false
    private var removalNeedsRestart = false
    private var operationRevision = UUID()
    private static let catalogKey = "DomainGuard.catalog"
    private static let filterHistoryKey = "DomainGuard.filterHistory"
    private static let manualHistoryKey = "DomainGuard.manualHistory"
    private static let historyPendingKey = "DomainGuard.historyClearPending"

    override init() {
        if let stored: Catalog = Self.load(Self.catalogKey) {
            catalog = stored
        } else {
            let starters = ["KZ", "DE"].map {
                Profile(name: "anthropic-" + $0.lowercased(), countries: [$0], domains: Profile.starterDomains)
            }
            let previous: [Profile] = Self.load("DomainGuard.profiles") ?? starters
            let migrated = Catalog.migrate(previous)
            catalog = migrated
            Self.store(migrated, key: Self.catalogKey)
        }
        let pending: Date? = Self.load(Self.historyPendingKey)
        historyClearPending = pending
        filterHistory = Self.loadHistory(Self.filterHistoryKey, legacyKey: "DomainGuard.lastFilterCheck")
            .filter { check in pending.map { check.time > $0 } ?? true }
        manualHistory = Self.loadHistory(Self.manualHistoryKey, legacyKey: "DomainGuard.lastManualCheck")
        super.init()
        Task { [weak self] in
            while self != nil {
                await self?.refresh()
                do { try await Task.sleep(for: .seconds(2)) }
                catch { return }
            }
        }
    }

    private static func loadHistory(_ key: String, legacyKey: String) -> [IPInfoCheck] {
        if let records: [IPInfoCheck] = load(key) { return records }
        if let legacy: IPInfoCheck = load(legacyKey) { return [legacy] }
        return []
    }

    private static func load<Value: Decodable>(_ key: String) -> Value? {
        guard let data = UserDefaults.standard.data(forKey: key) else { return nil }
        return try? JSONDecoder().decode(Value.self, from: data)
    }

    private static func store<Value: Encodable>(_ value: Value, key: String) {
        if let data = try? JSONEncoder().encode(value) { UserDefaults.standard.set(data, forKey: key) }
    }

    func saveApplication(_ draft: Application) -> Application? {
        do {
            let application = try draft.validated()
            if let index = catalog.applications.firstIndex(where: { $0.id == application.id }) {
                catalog.applications[index] = application
            } else {
                catalog.applications.append(application)
            }
            Self.store(catalog, key: Self.catalogKey)
            message = "Приложение сохранено."
            return application
        } catch {
            message = error.localizedDescription
            return nil
        }
    }

    func saveProfile(_ draft: ProfileEntry) -> ProfileEntry? {
        do {
            let snapshot = try catalog.snapshot(for: draft)
            var profile = draft
            profile.name = snapshot.name
            profile.countries = snapshot.countries
            if let index = catalog.profiles.firstIndex(where: { $0.id == profile.id }) {
                catalog.profiles[index] = profile
            } else {
                catalog.profiles.append(profile)
            }
            Self.store(catalog, key: Self.catalogKey)
            message = "Профиль сохранён."
            return profile
        } catch {
            message = error.localizedDescription
            return nil
        }
    }

    func duplicate(_ profile: ProfileEntry) -> ProfileEntry? {
        var copy = profile
        copy.id = UUID()
        let suffix = " (копия)"
        copy.name = String(copy.name.prefix(80 - suffix.count)) + suffix
        return saveProfile(copy)
    }

    func deleteProfile(_ id: UUID) async -> Bool {
        await perform {
            try await self.removeActiveProfile(matching: id)
            self.catalog.profiles.removeAll { $0.id == id }
            Self.store(self.catalog, key: Self.catalogKey)
            self.message = "Профиль удалён."
        }
    }

    func deleteApplication(_ id: UUID) async -> Bool {
        await perform {
            guard let application = self.catalog.applications.first(where: { $0.id == id }) else { return }
            if let active = try await self.readFilterStatus()?.profile,
               self.catalog.uses(application, in: active) {
                throw GuardError("Приложение используется в активном профиле «\(active.name)». Отключите профиль или примените его без этого приложения.")
            }
            self.catalog.removeApplication(id)
            Self.store(self.catalog, key: Self.catalogKey)
            self.message = "Приложение удалено."
        }
    }

    func addCountry(_ input: String) -> String? {
        guard let code = CountryCode.normalized(input) else {
            message = "Введите двухбуквенный код страны."
            return nil
        }
        if !catalog.countries.contains(code) {
            catalog.customCountries.append(code)
            Self.store(catalog, key: Self.catalogKey)
        }
        message = "Код \(code) доступен для выбора в профилях."
        return code
    }

    func apply(_ id: UUID) async {
        await perform {
            guard let entry = self.catalog.profiles.first(where: { $0.id == id }) else {
                throw GuardError("Профиль не найден.")
            }
            let profile = try self.catalog.snapshot(for: entry)
            try await self.manager.loadFromPreferences()
            guard self.manager.providerConfiguration == nil || self.ownsConfiguration else {
                throw GuardError("Обнаружена другая конфигурация фильтра. Она сохранена.")
            }
            let needsEnable = !self.manager.isEnabled || !self.usesFlowFilter
            if needsEnable {
                _ = try ServiceIdentity.team()
                try await self.activateExtension()
                try await self.manager.loadFromPreferences()
                guard self.manager.providerConfiguration == nil || self.ownsConfiguration else {
                    throw GuardError("Обнаружена другая конфигурация фильтра. Она сохранена.")
                }
                let config = NEFilterProviderConfiguration()
                config.filterPackets = false
                config.filterSockets = true
                config.filterDataProviderBundleIdentifier = ServiceIdentity.provider
                self.manager.localizedDescription = "DomainGuard"
                self.manager.providerConfiguration = config
                self.manager.isEnabled = true
                try await self.manager.saveToPreferences()
                self.enabled = true
            }

            try await self.waitForCurrentExtension(activateIfNeeded: !needsEnable)
            let updated = try await FilterClient.request(.apply(profile))
            self.updateStatus(updated)
            guard updated.running else {
                try await self.manager.loadFromPreferences()
                self.enabled = self.ownsConfiguration && self.manager.isEnabled
                throw GuardError("Профиль сохранён. Системный фильтр пока не запущен.")
            }
            self.message = "Применён профиль \(profile.name)."
        }
    }

    func clearProfile() async {
        await perform {
            try await self.removeActiveProfile()
            self.message = "Все профили отключены."
        }
    }

    func prepareToQuit() async -> Bool {
        await perform {
            self.message = "Отключение активного профиля…"
            try await self.removeActiveProfile()
        }
    }

    func prepareToUninstall() async -> Bool? {
        removalNeedsRestart = false
        let prepared = await perform {
            self.message = "Удаление сетевого фильтра…"
            try await self.removeActiveProfile()
            if self.ownsConfiguration {
                try await self.manager.removeFromPreferences()
                self.enabled = false
                self.updateStatus(nil)
            }
            let request = OSSystemExtensionRequest.deactivationRequest(
                forExtensionWithIdentifier: ServiceIdentity.provider, queue: .main
            )
            try await self.submitExtensionRequest(request, deactivating: true)
        }
        return prepared ? removalNeedsRestart : nil
    }

    private func removeActiveProfile(matching id: UUID? = nil) async throws {
        guard let active = try await readFilterStatus()?.profile, id == nil || active.id == id else { return }
        let updated = try await FilterClient.request(.clearProfile)
        updateStatus(updated)
        guard updated.profile == nil else { throw GuardError("Фильтр не подтвердил отключение профиля.") }
    }

    private func readFilterStatus() async throws -> FilterStatus? {
        try await manager.loadFromPreferences()
        enabled = ownsConfiguration && manager.isEnabled
        guard enabled else {
            updateStatus(nil)
            return nil
        }
        let current = try await FilterClient.request()
        updateStatus(current)
        return current
    }

    func checkExit() async {
        guard !checkingExit else { return }
        checkingExit = true
        defer { checkingExit = false }
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 8
        config.timeoutIntervalForResource = 12
        let session = URLSession(configuration: config)
        defer { session.finishTasksAndInvalidate() }
        let result: IPInfoCheck
        let url = URL(string: "https://ipinfo.io/json")!
        do {
            let (data, response) = try await session.data(from: url)
            guard let response = response as? HTTPURLResponse, response.statusCode == 200 else {
                let code = (response as? HTTPURLResponse)?.statusCode ?? 0
                throw GuardError("IPinfo вернул HTTP \(code).")
            }
            let info = try JSONDecoder().decode(IPInfo.self, from: data)
            guard let country = CountryCode.normalized(info.country) else {
                throw GuardError("IPinfo не определил страну.")
            }
            result = IPInfoCheck(time: Date(), path: "Маршрут приложения", profile: nil,
                                 country: country, ip: info.ip, message: "Ответ получен")
        } catch {
            result = IPInfoCheck(time: Date(), path: "Маршрут приложения", profile: nil,
                                 expectedCountry: nil, country: nil, ip: nil, message: error.localizedDescription)
        }
        manualHistory.append(result)
        manualHistory = Array(manualHistory.suffix(IPInfoCheck.historyLimit))
        Self.store(manualHistory, key: Self.manualHistoryKey)
    }

    func disable() async {
        await perform {
            try await self.manager.loadFromPreferences()
            guard self.ownsConfiguration else { return }
            self.manager.isEnabled = false
            try await self.manager.saveToPreferences()
            self.enabled = false
            self.status = nil
            self.message = "Фильтр выключен."
        }
    }

    func refresh() async {
        guard !busy else { return }
        let revision = operationRevision
        do {
            try await manager.loadFromPreferences()
            guard operationRevision == revision else { return }
            enabled = ownsConfiguration && manager.isEnabled
            var current = enabled || (historyClearPending != nil && ownsConfiguration) ? try? await FilterClient.request() : nil
            guard operationRevision == revision else { return }
            if let pending = historyClearPending, current?.protocolVersion == FilterStatus.currentProtocol,
               let cleared = try? await FilterClient.request(.clearHistory(through: pending)),
               operationRevision == revision, historyClearPending == pending {
                historyClearPending = nil
                UserDefaults.standard.removeObject(forKey: Self.historyPendingKey)
                current = cleared
            }
            guard operationRevision == revision else { return }
            updateStatus(current)
        } catch {
            if operationRevision == revision { status = nil }
        }
    }

    private func waitForCurrentExtension(activateIfNeeded: Bool) async throws {
        if activateIfNeeded {
            if let current = try? await FilterClient.request(), current.protocolVersion == FilterStatus.currentProtocol {
                return
            }
            try await activateExtension()
        }
        for attempt in 0..<5 {
            if let current = try? await FilterClient.request(), current.protocolVersion == FilterStatus.currentProtocol {
                return
            }
            if attempt < 4 { try await Task.sleep(for: .seconds(1)) }
        }
        throw GuardError("Обновлённое расширение пока недоступно. Проверьте Сетевые расширения в настройках macOS.")
    }

    func clearHistory() async {
        await perform {
            let cutoff = Date()
            let needsFilterClear = self.ownsConfiguration || !self.filterHistory.isEmpty || self.historyClearPending != nil
            if needsFilterClear {
                self.historyClearPending = cutoff
                Self.store(cutoff, key: Self.historyPendingKey)
            }
            self.filterHistory.removeAll()
            self.manualHistory.removeAll()
            Self.store(self.filterHistory, key: Self.filterHistoryKey)
            Self.store(self.manualHistory, key: Self.manualHistoryKey)
            UserDefaults.standard.removeObject(forKey: "DomainGuard.lastFilterCheck")
            UserDefaults.standard.removeObject(forKey: "DomainGuard.lastManualCheck")
            if needsFilterClear, let current = try? await FilterClient.request(),
               current.protocolVersion == FilterStatus.currentProtocol,
               let cleared = try? await FilterClient.request(.clearHistory(through: cutoff)) {
                self.historyClearPending = nil
                UserDefaults.standard.removeObject(forKey: Self.historyPendingKey)
                self.updateStatus(cleared)
            }
            self.message = self.historyClearPending == nil
                ? "Журнал очищен." : "Журнал в приложении очищен. Записи фильтра будут удалены, когда расширение ответит."
        }
    }

    private func updateStatus(_ current: FilterStatus?) {
        status = current
        let records: [IPInfoCheck]
        if let history = current?.history {
            records = history
        } else if let check = current?.lastCheck, filterHistory.last.map({ $0.time < check.time }) ?? true {
            records = filterHistory + [check]
        } else {
            return
        }
        let visible = records.filter { check in historyClearPending.map { check.time > $0 } ?? true }
        let latest = Array(visible.suffix(IPInfoCheck.historyLimit))
        if latest != filterHistory {
            filterHistory = latest
            Self.store(latest, key: Self.filterHistoryKey)
        }
    }

    private var ownsConfiguration: Bool {
        usesFlowFilter || manager.providerConfiguration?.filterPacketProviderBundleIdentifier == ServiceIdentity.provider
    }

    private var usesFlowFilter: Bool {
        manager.providerConfiguration?.filterDataProviderBundleIdentifier == ServiceIdentity.provider
    }

    @discardableResult
    private func perform(_ operation: () async throws -> Void) async -> Bool {
        guard !busy else { return false }
        operationRevision = UUID()
        busy = true
        defer { busy = false }
        message = ""
        do {
            try await operation()
            return true
        } catch {
            message = error.localizedDescription
            return false
        }
    }

    private func activateExtension() async throws {
        let request = OSSystemExtensionRequest.activationRequest(
            forExtensionWithIdentifier: ServiceIdentity.provider, queue: .main
        )
        try await submitExtensionRequest(request, deactivating: false)
    }

    private func submitExtensionRequest(_ request: OSSystemExtensionRequest, deactivating: Bool) async throws {
        try await withCheckedThrowingContinuation { continuation in
            activation = continuation
            self.deactivating = deactivating
            activationRequest = request
            request.delegate = self
            OSSystemExtensionManager.shared.submitRequest(request)
            activationMonitor = Task { [weak self] in
                let deadline = ContinuousClock.now + .seconds(120)
                while ContinuousClock.now < deadline {
                    do { try await Task.sleep(for: .seconds(2)) }
                    catch { return }
                    guard let self, self.activationRequest === request else { return }
                    guard !deactivating, self.propertiesRequest == nil else { continue }
                    let query = OSSystemExtensionRequest.propertiesRequest(forExtensionWithIdentifier: ServiceIdentity.provider, queue: .main)
                    self.propertiesRequest = query
                    query.delegate = self
                    OSSystemExtensionManager.shared.submitRequest(query)
                }
                let message = deactivating
                    ? "macOS не подтвердила удаление расширения. Повторите удаление."
                    : "macOS не подтвердила активацию вовремя. Проверьте Сетевые расширения и ещё раз нажмите «Применить профиль»."
                self?.finishActivation(.failure(GuardError(message)))
            }
        }
    }

    private func finishActivation(_ result: Result<Void, Error>) {
        let pending = activation
        activation = nil
        activationRequest = nil
        propertiesRequest = nil
        activationMonitor?.cancel()
        activationMonitor = nil
        pending?.resume(with: result)
    }

    nonisolated func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        Task { @MainActor in
            guard self.activationRequest === request else { return }
            self.message = "Подтвердите системное расширение DomainGuard в настройках macOS."
        }
    }

    nonisolated func request(_ request: OSSystemExtensionRequest, foundProperties properties: [OSSystemExtensionProperties]) {
        Task { @MainActor in
            guard self.propertiesRequest === request else { return }
            self.propertiesRequest = nil
            guard let build = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String,
                  properties.contains(where: {
                      $0.bundleVersion == build && $0.isEnabled && !$0.isAwaitingUserApproval && !$0.isUninstalling
                  }) else { return }
            self.finishActivation(.success(()))
        }
    }

    nonisolated func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        Task { @MainActor in
            guard self.activationRequest === request else { return }
            if self.deactivating {
                self.removalNeedsRestart = result != .completed
                self.finishActivation(.success(()))
            } else if result == .completed {
                self.finishActivation(.success(()))
            } else {
                self.finishActivation(.failure(GuardError("macOS запланировала активацию расширения после перезагрузки.")))
            }
        }
    }

    nonisolated func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        Task { @MainActor in
            if self.propertiesRequest === request {
                self.propertiesRequest = nil
            } else if self.activationRequest === request {
                let reported = error as NSError
                if self.deactivating, reported.domain == OSSystemExtensionErrorDomain,
                   reported.code == OSSystemExtensionError.Code.extensionNotFound.rawValue {
                    self.finishActivation(.success(()))
                } else {
                    self.finishActivation(.failure(error))
                }
            }
        }
    }

    nonisolated func request(_ request: OSSystemExtensionRequest,
                             actionForReplacingExtension existing: OSSystemExtensionProperties,
                             withExtension ext: OSSystemExtensionProperties) -> OSSystemExtensionRequest.ReplacementAction {
        .replace
    }
}
