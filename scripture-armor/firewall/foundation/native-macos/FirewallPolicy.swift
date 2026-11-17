import Foundation
import CryptoKit
import Network

struct FirewallRule: Codable {
    let id: String
    let action: String
    let transport: String?
    var family: Int? = nil
    enum CodingKeys: String, CodingKey { case id, action, transport = "protocol", family, address, port, appID = "appId" }
    let address: String?
    let port: Int?
    let appID: String?
}
struct FirewallPolicy: Codable {
    let version: Int
    let revision: Int
    let defaultAction: String
    let rules: [FirewallRule]
    func validated() throws -> FirewallPolicy {
        guard version == 1, revision > 0, ["allow", "block"].contains(defaultAction), rules.count <= 4096 else { throw PolicyError.invalid }
        var seen = Set<String>()
        for r in rules {
            guard !r.id.isEmpty, r.id.count <= 128, seen.insert(r.id).inserted,
                  ["allow", "block"].contains(r.action) else { throw PolicyError.invalid }
            if let p = r.transport { guard ["tcp", "udp", "other"].contains(p) else { throw PolicyError.invalid } }
            if let f = r.family { guard [4,6].contains(f) else { throw PolicyError.invalid } }
            if let a = r.address { guard canonicalAddress(a) != nil else { throw PolicyError.invalid } }
            if let p = r.port { guard (1...65535).contains(p), ["tcp", "udp"].contains(r.transport ?? "") else { throw PolicyError.invalid } }
            if let a = r.appID { guard !a.isEmpty, a.count <= 256 else { throw PolicyError.invalid } }
        }
        return self
    }
    func allows(address: String, port: Int, transport: String, appID: String?) -> Bool {
        guard let normalized = canonicalAddress(address), (1...65535).contains(port) else { return false }
        let matches = rules.filter { r in
            (r.transport == nil || r.transport == transport) &&
            (r.family == nil || r.family == Int(normalized.first!)) &&
            (r.address == nil || canonicalAddress(r.address!) == normalized) &&
            (r.port == nil || r.port == port) &&
            (r.appID == nil || r.appID == appID)
        }
        if matches.contains(where: { $0.action == "block" }) { return false }
        if matches.contains(where: { $0.action == "allow" }) { return true }
        return defaultAction == "allow"
    }
}
func canonicalAddress(_ s: String) -> Data? {
    if let v4 = IPv4Address(s) { return Data([4]) + v4.rawValue }
    if let v6 = IPv6Address(s) { return Data([6]) + v6.rawValue }
    return nil
}
enum PolicyError: Error { case invalid, unprovisioned, unauthorized, replay }
struct PolicyEnvelope: Codable {
    let payload: Data
    let signature: Data
}
struct AuthorizedPolicy: Codable {
    let product: String
    let audience: String
    let deviceBinding: String
    let issuedAt: Int
    let entitlementEndsAt: Int
    let policy: FirewallPolicy
}
// Wire payload bytes are verified before decoding; no JSON reserialization ambiguity.
// Authorization is for accepting new policy. Existing protection expiry behavior is separate.
func verifyPolicy(_ bytes: Data, publicKey: Data, deviceBinding: String, minimumRevision: Int, now: Int, requireCurrentGrant: Bool = true) throws -> FirewallPolicy {
    guard bytes.count <= 1024 * 1024, publicKey.count == 32, !deviceBinding.isEmpty else { throw PolicyError.unprovisioned }
    let envelope = try JSONDecoder().decode(PolicyEnvelope.self, from: bytes)
    guard envelope.payload.count <= 512 * 1024, envelope.signature.count == 64 else { throw PolicyError.invalid }
    let key = try Curve25519.Signing.PublicKey(rawRepresentation: publicKey)
    guard key.isValidSignature(envelope.signature, for: envelope.payload) else { throw PolicyError.unauthorized }
    guard let object = try JSONSerialization.jsonObject(with: envelope.payload) as? [String:Any],
          Set(object.keys).isSubset(of: ["product","audience","deviceBinding","issuedAt","entitlementEndsAt","policy"]),
          let policyObject = object["policy"] as? [String:Any],
          Set(policyObject.keys).isSubset(of: ["version","revision","defaultAction","rules"]),
          let ruleObjects = policyObject["rules"] as? [[String:Any]],
          ruleObjects.allSatisfy({ Set($0.keys).isSubset(of: ["id","action","protocol","family","address","port","appId"]) }) else { throw PolicyError.invalid }
    let grant = try JSONDecoder().decode(AuthorizedPolicy.self, from: envelope.payload)
    guard grant.product == "scripture-armor", grant.audience == "armor-outbound-policy/v1",
          grant.deviceBinding == deviceBinding, grant.issuedAt <= now + 300,
          (!requireCurrentGrant || (grant.issuedAt >= now - 86400 && grant.entitlementEndsAt > now)) else { throw PolicyError.unauthorized }
    guard grant.policy.revision > minimumRevision else { throw PolicyError.replay }
    return try grant.policy.validated()
}
