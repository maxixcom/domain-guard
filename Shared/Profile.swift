import Foundation
import Security

struct Profile: Codable, Equatable, Identifiable {
    var id = UUID()
    var name: String
    var country: String
    var domains: [String]

    static let starterDomains = [
        "anthropic.com", "api.anthropic.com", "a-api.anthropic.com", "a-cdn.anthropic.com",
        "s-cdn.anthropic.com", "assets-proxy.anthropic.com", "claude.ai", "a.claude.ai",
        "assets.claude.ai", "downloads.claude.ai", "claude.com", "platform.claude.com",
        "sso.claude.com", "claude.app", "claudeusercontent.com", "bridge.claudeusercontent.com",
        "claudemcpcontent.com"
    ]

    static let starters = [
        Profile(name: "anthropic-kz", country: "KZ", domains: starterDomains),
        Profile(name: "anthropic-de", country: "DE", domains: starterDomains)
    ]

    func validated() throws -> Profile {
        let cleanName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanCountry = country.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        guard !cleanName.isEmpty, cleanName.count <= 80 else {
            throw GuardError("Введите название профиля длиной до 80 символов.")
        }
        guard cleanCountry.utf8.count == 2, cleanCountry.utf8.allSatisfy({ (65...90).contains($0) }),
              Locale.Region.isoRegions.contains(Locale.Region(cleanCountry)) else {
            throw GuardError("Укажите двухбуквенный код страны, например KZ или DE.")
        }
        var hosts = [String]()
        var seen = Set<String>()
        for entry in domains {
            var host = entry.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if host.hasSuffix(".") { host.removeLast() }
            if host.isEmpty { continue }
            guard host != "ipinfo.io", host != "v6.ipinfo.io" else {
                throw GuardError("Домен \(host) используется для проверки страны выхода.")
            }
            let labels = host.split(separator: ".", omittingEmptySubsequences: false)
            guard host.utf8.count <= 253, labels.count >= 2,
                  labels.last?.utf8.contains(where: { (97...122).contains($0) }) == true,
                  labels.allSatisfy({ label in
                      !label.isEmpty && label.utf8.count <= 63 && label.first != "-" && label.last != "-" &&
                      label.utf8.allSatisfy { (97...122).contains($0) || (48...57).contains($0) || $0 == 45 }
                  }) else {
                throw GuardError("Некорректное имя хоста: \(entry)")
            }
            if seen.insert(host).inserted { hosts.append(host) }
        }
        guard (1...64).contains(hosts.count) else {
            throw GuardError("Укажите от 1 до 64 доменов.")
        }
        return Profile(id: id, name: cleanName, country: cleanCountry, domains: hosts)
    }
}

struct GuardError: LocalizedError {
    let message: String
    init(_ message: String) { self.message = message }
    var errorDescription: String? { message }
}

struct FilterStatus: Codable {
    static let currentProtocol = 7

    var running: Bool
    var profile: Profile?
    var addressCount: Int
    var unresolved: [String]
    var checks: [ExitStatus]
    var lastCheck: IPInfoCheck?
    var protocolVersion: Int?
    var routeIssue: String?
}

struct IPInfoCheck: Codable {
    let time: Date
    let path: String
    let profile: String?
    let expectedCountry: String?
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
