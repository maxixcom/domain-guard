import Foundation
import NetworkExtension
import OSLog

final class ControlServer: NSObject, NSXPCListenerDelegate, FilterControl {
    let listener: NSXPCListener
    let requirement: String

    init(team: String) {
        listener = NSXPCListener(machServiceName: ServiceIdentity.service(team: team))
        requirement = ServiceIdentity.requirement(for: ServiceIdentity.app, team: team)
        super.init()
        listener.delegate = self
    }

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        connection.setCodeSigningRequirement(requirement)
        connection.exportedInterface = NSXPCInterface(with: FilterControl.self)
        connection.exportedObject = self
        connection.resume()
        return true
    }

    func apply(_ profile: Data, reply: @escaping (Data?, String?) -> Void) {
        FilterEngine.shared.apply(profile, reply: reply)
    }

    func status(reply: @escaping (Data?, String?) -> Void) {
        FilterEngine.shared.encodeStatus(reply)
    }

    func clearProfile(reply: @escaping (Data?, String?) -> Void) {
        FilterEngine.shared.clearProfile(reply: reply)
    }

    func clearHistory(through timestamp: Double, reply: @escaping (Data?, String?) -> Void) {
        FilterEngine.shared.clearHistory(through: timestamp, reply: reply)
    }
}

let controlServer: ControlServer?
do {
    controlServer = try ControlServer(team: ServiceIdentity.team())
} catch {
    Logger(subsystem: ServiceIdentity.app, category: "control").error("Control service unavailable: \(error.localizedDescription)")
    controlServer = nil
}
NEProvider.startSystemExtensionMode()
controlServer?.listener.resume()
dispatchMain()
