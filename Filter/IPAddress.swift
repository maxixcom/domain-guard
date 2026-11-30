import Darwin
import Foundation
import Network

struct IPAddress: Hashable, Codable {
    var bytes: [UInt8]
    var isIPv4: Bool { bytes.count == 4 }
    var isUnspecified: Bool { bytes.allSatisfy { $0 == 0 } }

    private var isIPv6LinkLocal: Bool {
        bytes.count == 16 && bytes[0] == 0xfe && bytes[1] & 0xc0 == 0x80
    }

    var presentation: String {
        var output = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        _ = bytes.withUnsafeBytes { inet_ntop(isIPv4 ? AF_INET : AF_INET6, $0.baseAddress, &output, socklen_t(output.count)) }
        return String(cString: output)
    }

    init(_ bytes: UnsafeRawBufferPointer.SubSequence) {
        let address = Array(bytes)
        if address.count == 16, address.prefix(10).allSatisfy({ $0 == 0 }),
           address[10] == 0xff, address[11] == 0xff {
            self.bytes = Array(address.suffix(4))
        } else {
            self.bytes = address
        }
    }

    init?(_ endpoint: Network.NWEndpoint?) {
        guard case let .hostPort(host, _) = endpoint else { return nil }
        self.init(host)
    }

    init?(_ host: NWEndpoint.Host) {
        switch host {
        case .ipv4(let address): self = address.rawValue.withUnsafeBytes { IPAddress($0[...]) }
        case .ipv6(let address): self = address.rawValue.withUnsafeBytes { IPAddress($0[...]) }
        default: return nil
        }
    }

    private init?(_ address: UnsafePointer<sockaddr>) {
        switch Int32(address.pointee.sa_family) {
        case AF_INET:
            let ip = UnsafeRawPointer(address).assumingMemoryBound(to: sockaddr_in.self).pointee.sin_addr
            self = withUnsafeBytes(of: ip) { IPAddress($0[...]) }
        case AF_INET6:
            let ip = UnsafeRawPointer(address).assumingMemoryBound(to: sockaddr_in6.self).pointee.sin6_addr
            self = withUnsafeBytes(of: ip) { IPAddress($0[...]) }
        default: return nil
        }
    }

    var localInterface: String? {
        guard !isUnspecified else { return nil }
        let names = Set(Self.interfaceAddresses().filter { $0.address == self }.map(\.name))
        return names.count == 1 ? names.first : nil
    }

    func sourceAddress(on interface: String) -> IPAddress? {
        let addresses = Set(Self.interfaceAddresses().compactMap { item -> IPAddress? in
            guard item.name == interface, item.address.isIPv4 == isIPv4,
                  !item.address.isUnspecified, !item.address.isIPv6LinkLocal else { return nil }
            return item.address
        })
        return addresses.count == 1 ? addresses.first : nil
    }

    private static func interfaceAddresses() -> [(name: String, address: IPAddress)] {
        var first: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&first) == 0, let first else { return [] }
        defer { freeifaddrs(first) }
        var result: [(String, IPAddress)] = []
        var next: UnsafeMutablePointer<ifaddrs>? = first
        while let node = next {
            let entry = node.pointee
            next = entry.ifa_next
            guard entry.ifa_flags & UInt32(IFF_UP) != 0, let address = entry.ifa_addr,
                  let ip = IPAddress(UnsafePointer(address)) else { continue }
            result.append((String(cString: entry.ifa_name), ip))
        }
        return result
    }

    var routeInterface: String? {
        let process = Process()
        let output = Pipe()
        process.executableURL = URL(fileURLWithPath: "/sbin/route")
        process.arguments = ["-n", "get", isIPv4 ? "-inet" : "-inet6", presentation]
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice
        do { try process.run() } catch { return nil }
        let data = output.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        guard process.terminationStatus == 0 else { return nil }
        return String(decoding: data, as: UTF8.self).split(separator: "\n").compactMap { line -> String? in
            let fields = line.split(whereSeparator: \.isWhitespace)
            guard fields.count == 2, fields[0] == "interface:" else { return nil }
            return String(fields[1])
        }.first
    }

    static func resolve(_ domain: String) -> Set<IPAddress> {
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_STREAM
        hints.ai_protocol = IPPROTO_TCP
        var first: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(domain + ".", nil, &hints, &first) == 0, let first else { return [] }
        defer { freeaddrinfo(first) }
        var addresses = Set<IPAddress>()
        var next: UnsafeMutablePointer<addrinfo>? = first
        while let node = next {
            let entry = node.pointee
            next = entry.ai_next
            guard let address = entry.ai_addr else { continue }
            if let ip = IPAddress(UnsafePointer(address)) { addresses.insert(ip) }
        }
        return addresses
    }
}
