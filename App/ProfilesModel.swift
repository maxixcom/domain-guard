import Foundation
import Combine
import NetworkExtension
import SystemExtensions

@MainActor
final class ProfilesModel: NSObject, ObservableObject, OSSystemExtensionRequestDelegate {
    @Published private(set) var profiles: [Profile]
    @Published var selectedID: UUID?
    @Published var name = ""
    @Published var country = ""
    @Published var domains = ""
    @Published private(set) var status: FilterStatus?
    @Published private(set) var lastFilterCheck: IPInfoCheck?
    @Published private(set) var lastManualCheck: IPInfoCheck?
    @Published private(set) var checkingExit = false
    @Published private(set) var enabled = false
    @Published private(set) var busy = false
    @Published private(set) var message = ""

    private let manager = NEFilterManager.shared()
    private var activation: CheckedContinuation<Void, Error>?
    private let profilesKey = "DomainGuard.profiles"
    private let filterCheckKey = "DomainGuard.lastFilterCheck"
    private let manualCheckKey = "DomainGuard.lastManualCheck"

    override init() {
        if let data = UserDefaults.standard.data(forKey: profilesKey),
           let stored = try? JSONDecoder().decode([Profile].self, from: data), !stored.isEmpty {
            profiles = stored
        } else {
            profiles = Profile.starters
        }
        super.init()
        lastFilterCheck = savedCheck(filterCheckKey)
        lastManualCheck = savedCheck(manualCheckKey)
        selectedID = profiles.first?.id
        select()
    }

    func select() {
        guard let profile = profiles.first(where: { $0.id == selectedID }) else { return }
        name = profile.name
        country = profile.country
        domains = profile.domains.joined(separator: "\n")
    }

    func create() {
        let profile = Profile(name: "Новый профиль", country: "KZ", domains: Profile.starterDomains)
        profiles.append(profile)
        selectedID = profile.id
        select()
    }

    func save() {
        do {
            _ = try saveDraft()
            message = "Профиль сохранён."
        } catch {
            message = error.localizedDescription
        }
    }

    func apply() async {
        await perform {
            let profile = try self.saveDraft()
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
            try await self.manager.loadFromPreferences()
            guard self.ownsConfiguration, self.manager.isEnabled else {
                self.enabled = false
                self.updateStatus(nil)
                return
            }
            try await self.waitForCurrentExtension(activateIfNeeded: true)
            self.updateStatus(try await FilterClient.request(.clearProfile))
            self.message = "Все профили отключены."
        }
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
            result = IPInfoCheck(time: Date(), path: "Маршрут приложения", profile: nil,
                                 expectedCountry: nil, country: info.country, ip: info.ip, message: "Ответ получен")
        } catch {
            result = IPInfoCheck(time: Date(), path: "Маршрут приложения", profile: nil,
                                 expectedCountry: nil, country: nil, ip: nil, message: error.localizedDescription)
        }
        lastManualCheck = result
        saveCheck(result, key: manualCheckKey)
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
        do {
            try await manager.loadFromPreferences()
            guard !busy else { return }
            enabled = ownsConfiguration && manager.isEnabled
            let current = enabled ? try? await FilterClient.request() : nil
            guard !busy else { return }
            updateStatus(current)
        } catch {
            status = nil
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

    private func updateStatus(_ current: FilterStatus?) {
        status = current
        if let check = current?.lastCheck,
           lastFilterCheck.map({ $0.time < check.time }) ?? true {
            lastFilterCheck = check
            saveCheck(check, key: filterCheckKey)
        }
    }

    private func savedCheck(_ key: String) -> IPInfoCheck? {
        guard let data = UserDefaults.standard.data(forKey: key) else { return nil }
        return try? JSONDecoder().decode(IPInfoCheck.self, from: data)
    }

    private func saveCheck(_ check: IPInfoCheck, key: String) {
        if let data = try? JSONEncoder().encode(check) {
            UserDefaults.standard.set(data, forKey: key)
        }
    }

    private var ownsConfiguration: Bool {
        usesFlowFilter || manager.providerConfiguration?.filterPacketProviderBundleIdentifier == ServiceIdentity.provider
    }

    private var usesFlowFilter: Bool {
        manager.providerConfiguration?.filterDataProviderBundleIdentifier == ServiceIdentity.provider
    }

    private func saveDraft() throws -> Profile {
        guard let index = profiles.firstIndex(where: { $0.id == selectedID }) else {
            throw GuardError("Выберите профиль.")
        }
        let profile = try Profile(id: profiles[index].id, name: name, country: country,
                                  domains: domains.components(separatedBy: .newlines)).validated()
        profiles[index] = profile
        UserDefaults.standard.set(try JSONEncoder().encode(profiles), forKey: profilesKey)
        select()
        return profile
    }

    private func perform(_ operation: () async throws -> Void) async {
        guard !busy else { return }
        busy = true
        defer { busy = false }
        message = ""
        do { try await operation() }
        catch { message = error.localizedDescription }
    }

    private func activateExtension() async throws {
        try await withCheckedThrowingContinuation { continuation in
            activation = continuation
            let request = OSSystemExtensionRequest.activationRequest(forExtensionWithIdentifier: ServiceIdentity.provider, queue: .main)
            request.delegate = self
            OSSystemExtensionManager.shared.submitRequest(request)
        }
    }

    nonisolated func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        Task { @MainActor in
            self.message = "Подтвердите системное расширение DomainGuard в настройках macOS."
        }
    }

    nonisolated func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        Task { @MainActor in
            if result == .completed {
                self.activation?.resume()
            } else {
                self.activation?.resume(throwing: GuardError("macOS запланировала активацию расширения после перезагрузки."))
            }
            self.activation = nil
        }
    }

    nonisolated func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        Task { @MainActor in
            self.activation?.resume(throwing: error)
            self.activation = nil
        }
    }

    nonisolated func request(_ request: OSSystemExtensionRequest,
                             actionForReplacingExtension existing: OSSystemExtensionProperties,
                             withExtension ext: OSSystemExtensionProperties) -> OSSystemExtensionRequest.ReplacementAction {
        .replace
    }
}
