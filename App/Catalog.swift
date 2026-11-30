import Foundation

struct Application: Codable, Identifiable {
    var id = UUID()
    var name = ""
    var domains: [String] = []

    func validated() throws -> Application {
        let title = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !title.isEmpty, title.count <= 80 else {
            throw GuardError("Введите название приложения длиной до 80 символов.")
        }
        return Application(id: id, name: title, domains: try DomainRules.validated(domains, limit: 64))
    }
}

struct ProfileEntry: Codable, Identifiable {
    var id = UUID()
    var name = ""
    var applicationIDs: [UUID] = []
    var countries: [String] = []
}

struct Catalog: Codable {
    var applications: [Application] = []
    var profiles: [ProfileEntry] = []
    var customCountries: [String] = []

    static func migrate(_ previous: [Profile]) -> Catalog {
        var catalog = Catalog()
        var known: [[String]: UUID] = [:]
        for profile in previous {
            let key = Array(Set(profile.domains)).sorted()
            let applicationID: UUID
            if let existing = known[key] {
                applicationID = existing
            } else {
                let name = key == Profile.starterDomains.sorted() ? "Anthropic" : profile.name
                let application = Application(name: name, domains: profile.domains)
                applicationID = application.id
                known[key] = applicationID
                catalog.applications.append(application)
            }
            catalog.profiles.append(ProfileEntry(id: profile.id, name: profile.name,
                                                 applicationIDs: [applicationID], countries: profile.countries))
        }
        return catalog
    }

    func snapshot(for profile: ProfileEntry) throws -> Profile {
        let references = Set(profile.applicationIDs)
        let selected = applications.filter { references.contains($0.id) }
        guard !selected.isEmpty, selected.count == references.count else {
            throw GuardError("Выберите хотя бы одно приложение.")
        }
        return try Profile(id: profile.id, name: profile.name, countries: profile.countries,
                           domains: selected.flatMap(\.domains), applicationIDs: selected.map(\.id)).validated()
    }

    var countries: [String] { Array(Set(CountryCode.standard + customCountries)).sorted() }

    func profiles(using applicationID: UUID) -> [ProfileEntry] {
        profiles.filter { $0.applicationIDs.contains(applicationID) }
    }

    func uses(_ application: Application, in active: Profile) -> Bool {
        if let ids = active.applicationIDs { return ids.contains(application.id) }
        // Older extensions saved a flat list of rules. Prefer the saved profile
        // when it still reproduces the applied rules.
        if let saved = profiles.first(where: { $0.id == active.id }),
           let reconstructed = try? snapshot(for: saved),
           Set(reconstructed.domains) == Set(active.domains) {
            return saved.applicationIDs.contains(application.id)
        }
        return !Set(active.domains).isDisjoint(with: application.domains)
    }

    mutating func removeApplication(_ id: UUID) {
        applications.removeAll { $0.id == id }
        for index in profiles.indices {
            profiles[index].applicationIDs.removeAll { $0 == id }
        }
    }
}
