import Foundation
import Network
import NetworkExtension

final class FlowFilterProvider: NEFilterDataProvider {
    private let verdictQueue = DispatchQueue(label: "com.posiflora.DomainGuard.flow-verdict")

    override func startFilter(completionHandler: @escaping (Error?) -> Void) {
        let settings = NEFilterSettings(rules: [], defaultAction: .filterData)
        apply(settings) { error in
            if error == nil { FilterEngine.shared.start() }
            completionHandler(error)
        }
    }

    override func stopFilter(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        FilterEngine.shared.stop()
        completionHandler()
    }

    override func handleNewFlow(_ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
        guard let flow = flow as? NEFilterSocketFlow, flow.direction == .outbound,
              flow.socketFamily == AF_INET || flow.socketFamily == AF_INET6,
              flow.socketType == SOCK_STREAM || flow.socketType == SOCK_DGRAM,
              !isDNS(flow),
              FilterEngine.shared.shouldInspect(host: hostname(flow), destination: IPAddress(flow.remoteFlowEndpoint)) else {
            return .allow()
        }
        // The local endpoint may be unavailable until the socket sends data.
        return .filterDataVerdict(withFilterInbound: false, peekInboundBytes: 0,
                                  filterOutbound: true, peekOutboundBytes: 1)
    }

    override func handleOutboundData(from flow: NEFilterFlow, readBytesStartOffset offset: Int,
                                     readBytes: Data) -> NEFilterDataVerdict {
        guard let flow = flow as? NEFilterSocketFlow, !isDNS(flow),
              FilterEngine.shared.shouldInspect(host: hostname(flow), destination: IPAddress(flow.remoteFlowEndpoint)) else {
            return .allow()
        }
        let pass = NEFilterDataVerdict(passBytes: readBytes.count, peekBytes: 1)
        switch decision(for: flow) {
        case .allow: return pass
        case .drop: return .drop()
        case .wait:
            complete(flow, passing: pass, deadline: .now() + 7)
            return .pause()
        }
    }

    private func decision(for flow: NEFilterSocketFlow) -> FilterEngine.Decision {
        FilterEngine.shared.decision(host: hostname(flow), destination: IPAddress(flow.remoteFlowEndpoint),
                                     source: IPAddress(flow.localFlowEndpoint))
    }

    private func complete(_ flow: NEFilterSocketFlow, passing verdict: NEFilterDataVerdict, deadline: DispatchTime) {
        verdictQueue.asyncAfter(deadline: .now() + .milliseconds(150)) { [weak self] in
            guard let self else { return }
            switch self.decision(for: flow) {
            case .allow: self.resumeFlow(flow, with: verdict)
            case .drop: self.resumeFlow(flow, with: NEFilterDataVerdict.drop())
            case .wait:
                if DispatchTime.now() < deadline {
                    self.complete(flow, passing: verdict, deadline: deadline)
                } else {
                    self.resumeFlow(flow, with: NEFilterDataVerdict.drop())
                }
            }
        }
    }

    private func hostname(_ flow: NEFilterSocketFlow) -> String? {
        if let host = flow.remoteHostname, case .name = Network.NWEndpoint.Host(host) { return host }
        if case let .hostPort(.name(host, _), _) = flow.remoteFlowEndpoint { return host }
        return nil
    }

    private func isDNS(_ flow: NEFilterSocketFlow) -> Bool {
        guard case let .hostPort(_, port) = flow.remoteFlowEndpoint else { return false }
        return port.rawValue == 53 || port.rawValue == 5353
    }
}
