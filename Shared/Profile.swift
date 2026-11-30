import Foundation
import Security

enum CountryCode {
    static let standard = Locale.Region.isoRegions.map(\.identifier).filter { normalized($0) != nil }.sorted()

    static func normalized(_ value: String) -> String? {
        let code = value.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        guard code.utf8.count == 2, code.utf8.allSatisfy({ (65...90).contains($0) }),
              code != "XX", code != "ZZ" else { return nil }
        return code
    }

    static func flag(_ code: String) -> String {
        guard standard.contains(code) else { return "" }
        return String(code.unicodeScalars.compactMap { UnicodeScalar($0.value + 127397) }.map(Character.init))
    }
}

enum DomainRules {
    static func normalized(_ name: String) -> String {
        let host = name.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return host.hasSuffix(".") ? String(host.dropLast()) : host
    }

    static func matches(host: String, rule: String) -> Bool {
        if rule.hasPrefix("*.") {
            return host.count > rule.count - 1 && host.hasSuffix(rule.dropFirst())
        }
        return host == rule
    }

    static func isExact(_ rule: String) -> Bool { !rule.hasPrefix("*.") }

    static func validated(_ domains: [String], limit: Int) throws -> [String] {
        var hosts = [String]()
        var seen = Set<String>()
        for entry in domains {
            let rule = normalized(entry)
            if rule.isEmpty { continue }
            guard !["ipinfo.io", "v6.ipinfo.io"].contains(where: { matches(host: $0, rule: rule) }) else {
                throw GuardError("Домен \(rule) используется для проверки страны выхода.")
            }
            let host = isExact(rule) ? rule : String(rule.dropFirst(2))
            let labels = host.split(separator: ".", omittingEmptySubsequences: false)
            guard host.utf8.count <= 253, labels.count >= 2,
                  labels.last?.utf8.contains(where: { (97...122).contains($0) }) == true,
                  labels.allSatisfy({ label in
                      !label.isEmpty && label.utf8.count <= 63 && label.first != "-" && label.last != "-" &&
                      label.utf8.allSatisfy { (97...122).contains($0) || (48...57).contains($0) || $0 == 45 }
                  }) else {
                throw GuardError("Некорректный домен или шаблон: \(entry)")
            }
            if seen.insert(rule).inserted { hosts.append(rule) }
        }
        guard (1...limit).contains(hosts.count) else {
            throw GuardError("Укажите от 1 до \(limit) доменов и шаблонов.")
        }
        return hosts
    }
}

// The extension receives a snapshot, independent of the editable application catalog.
struct Profile: Codable, Equatable, Identifiable {
    var id = UUID()
    var name: String
    var countries: [String]
    var domains: [String]
    var applicationIDs: [UUID]?

    static let starterDomains = [
        "anthropic.com", "api.anthropic.com", "a-api.anthropic.com", "a-cdn.anthropic.com",
        "s-cdn.anthropic.com", "assets-proxy.anthropic.com", "claude.ai", "a.claude.ai",
        "assets.claude.ai", "downloads.claude.ai", "claude.com", "platform.claude.com",
        "sso.claude.com", "claude.app", "claudeusercontent.com", "bridge.claudeusercontent.com",
        "claudemcpcontent.com"
    ]

    init(id: UUID = UUID(), name: String, countries: [String], domains: [String], applicationIDs: [UUID]? = nil) {
        self.id = id
        self.name = name
        self.countries = countries
        self.domains = domains
        self.applicationIDs = applicationIDs
    }

    private enum CodingKeys: String, CodingKey { case id, name, countries, domains, applicationIDs }
    private enum LegacyKeys: String, CodingKey { case country }

    init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        id = try values.decode(UUID.self, forKey: .id)
        name = try values.decode(String.self, forKey: .name)
        domains = try values.decode([String].self, forKey: .domains)
        applicationIDs = try values.decodeIfPresent([UUID].self, forKey: .applicationIDs)
        if let stored = try values.decodeIfPresent([String].self, forKey: .countries) {
            countries = stored
        } else {
            let legacy = try decoder.container(keyedBy: LegacyKeys.self)
            countries = [try legacy.decode(String.self, forKey: .country)]
        }
    }

    func validated() throws -> Profile {
        let cleanName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanName.isEmpty, cleanName.count <= 80 else {
            throw GuardError("Введите название профиля длиной до 80 символов.")
        }
        let codes = countries.compactMap(CountryCode.normalized)
        guard !codes.isEmpty, codes.count == countries.count else {
            throw GuardError("Выберите хотя бы одну страну и проверьте её код.")
        }
        return Profile(id: id, name: cleanName, countries: Array(Set(codes)).sorted(),
                       domains: try DomainRules.validated(domains, limit: 256), applicationIDs: applicationIDs)
    }
}

struct GuardError: LocalizedError {
    let message: String
    init(_ message: String) { self.message = message }
    var errorDescription: String? { message }
}

struct FilterStatus: Codable {
    static let currentProtocol = 13

    var running: Bool
    var profile: Profile?
    var addressCount: Int
    var unresolved: [String]
    var checks: [ExitStatus]
    var lastCheck: IPInfoCheck?
    var protocolVersion: Int?
    var routeIssue: String?
    var history: [IPInfoCheck]?
}

struct IPInfoCheck: Codable, Equatable {
    static let historyLimit = 200

    var expected: [String] { expectedCountries ?? expectedCountry.map { [$0] } ?? [] }
    let time: Date
    let path: String
    let profile: String?
    var expectedCountry: String? = nil
    var expectedCountries: [String]? = nil
    let country: String?
    let ip: String?
    let message: String
}

struct IPInfo: Decodable {
    let country: String
    let ip: String
}

struct ExitStatus: Codable {
    var path: String
    var country: String?
    var ip: String?
    var message: String
}

@objc protocol FilterControl {
    func apply(_ profile: Data, reply: @escaping (Data?, String?) -> Void)
    func clearProfile(reply: @escaping (Data?, String?) -> Void)
    func clearHistory(through timestamp: Double, reply: @escaping (Data?, String?) -> Void)
    func status(reply: @escaping (Data?, String?) -> Void)
}

enum ServiceIdentity {
    static let app = "com.posiflora.DomainGuard"
    static let provider = "com.posiflora.DomainGuard.Filter"

    static func team() throws -> String {
        var code: SecCode?
        guard SecCodeCopySelf([], &code) == errSecSuccess, let code else {
            throw GuardError("Не удалось прочитать подпись приложения.")
        }
        var staticCode: SecStaticCode?
        var info: CFDictionary?
        let signingInformation = SecCSFlags(rawValue: kSecCSSigningInformation)
        guard SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode,
              SecCodeCopySigningInformation(staticCode, signingInformation, &info) == errSecSuccess,
              let team = (info as? [String: Any])?[kSecCodeInfoTeamIdentifier as String] as? String,
              team.utf8.count == 10, team.utf8.allSatisfy({ (65...90).contains($0) || (48...57).contains($0) }) else {
            throw GuardError("Для работы фильтра нужна сборка с подписью Apple Developer.")
        }
        return team
    }

    static func service(team: String) -> String { "\(team).\(app).control" }

    static func requirement(for bundle: String, team: String) -> String {
        "anchor apple generic and identifier \"\(bundle)\" and certificate leaf[subject.OU] = \"\(team)\""
    }
}
