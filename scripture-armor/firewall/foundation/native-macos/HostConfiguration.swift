import Foundation
import NetworkExtension
// Pure preparation only. Caller cannot save/enable a filter through this API.
// App UI must separately request action-specific owner and OS authorization.
struct FirewallInstallProposal {
    let title: String
    let coverage: String
    let config: NEFilterProviderConfiguration
}
func prepareFirewallProposal(signedPolicy: Data, publicKey: Data, deviceBinding: String, previousRevision: Int, now: Int) throws -> FirewallInstallProposal {
    let policy = try verifyPolicy(signedPolicy, publicKey: publicKey, deviceBinding: deviceBinding,
                                  minimumRevision: previousRevision, now: now)
    _ = policy // Policy persistence precedes filter activation; this proposal does not persist.
    let config = NEFilterProviderConfiguration()
    config.filterSockets = true
    config.filterPackets = false // Packet provider NOT implemented; do not claim complete coverage.
    config.vendorConfiguration = ["signedPolicy": signedPolicy]
    return FirewallInstallProposal(title:"Enable Scripture Armor outbound connection filtering",
         coverage:"Candidate socket-flow filter only. Not verified for all traffic. No TLS interception.",config:config)
}
