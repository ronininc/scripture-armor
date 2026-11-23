import Foundation
import NetworkExtension
import Network
import Darwin

// Deliberately unprovisioned. No test key is embedded in release code.
// Missing key/binding fails startup, not silently permits traffic.
enum ReleaseProvisioning {
    static let policySigningPublicKey: Data? = nil
    static let secureDeviceBinding: String? = nil
    static let protectedPolicyDirectory: String? = nil
}
final class ArmorFilterDataProvider: NEFilterDataProvider {
    private let runtime=PolicyRuntime()
    private var policyStore:PolicyStore?
    override func startFilter(completionHandler: @escaping (Error?) -> Void) {
        guard let key = ReleaseProvisioning.policySigningPublicKey,
              let binding = ReleaseProvisioning.secureDeviceBinding,
              let directory = ReleaseProvisioning.protectedPolicyDirectory else {
            completionHandler(PolicyError.unprovisioned); return
        }
        do {
            let store = try PolicyStore(path: directory, key: key, binding: binding)
            policyStore=store
            reloadProtectedPolicy {ok,_,_ in completionHandler(ok ? nil : PolicyError.invalid)}
        } catch { completionHandler(error) }
    }
    override func stopFilter(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        runtime.stop();policyStore=nil; completionHandler()
    }
    // Callable only through a properly authenticated control adapter, not web input.
    func reloadProtectedPolicy(reply:@escaping(Bool,Int?,String)->Void) {
        guard let store=policyStore else {reply(false,nil,"unprovisioned");return}
        runtime.reload(load:{try store.load(now:Int(Date().timeIntervalSince1970))},apply:{done in
            // Default does not cover loopback. No all-traffic claim; explicit rules still needed.
            self.apply(NEFilterSettings(rules:[],defaultAction:.filterData),completionHandler:done)
        },reply:reply)
    }
    override func handleNewFlow(_ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
        // Only this provider's outbound socket scope is implemented. Other flow types are
        // not evidence of device-wide coverage and inbound policy belongs elsewhere.
        guard flow.direction == .outbound else { return .allow() }
        guard let policy = runtime.snapshot(), let socket = flow as? NEFilterSocketFlow,
              let remote = socket.remoteEndpoint as? NWHostEndpoint,
              let port = Int(remote.port) else { return .drop() }
        let transport = socket.socketProtocol == IPPROTO_TCP ? "tcp" : socket.socketProtocol == IPPROTO_UDP ? "udp" : "other"
        let identity = flow.sourceAppAuditToken.flatMap { signedFlowIdentity(auditToken: $0) }
        // An unresolved process cannot evade an app-specific deny by becoming "unknown".
        if policy.rules.contains(where: { $0.appID != nil }) && identity == nil { return .drop() }
        return policy.allows(address: remote.hostname, port: port, transport: transport,
                             appID: identity) ? .allow() : .drop()
    }
}
