// Executed through Swift interpreter in an isolated process; no provider activation.
func check(_ value: @autoclosure () throws -> Bool, _ label: String) { if !(try! value()) { fatalError(label) }; print("PASS: \(label)") }
func rejects(_ label: String, _ f: () throws -> Void) { do { try f(); fatalError(label) } catch { print("PASS: \(label)") } }
let privateKey = Curve25519.Signing.PrivateKey() // Ephemeral test-only, never written.
let publicKey = privateKey.publicKey.rawRepresentation
let p = FirewallPolicy(version:1, revision:2, defaultAction:"allow", rules:[
 FirewallRule(id:"deny", action:"block", transport:"udp", address:"2001:db8::1", port:443, appID:nil)
])
let checked = try p.validated()
check(!checked.allows(address:"2001:0db8:0:0:0:0:0:1",port:443,transport:"udp",appID:nil),"canonical IPv6 deny")
check(checked.allows(address:"192.0.2.2",port:443,transport:"tcp",appID:nil),"default allow")
check(!checked.allows(address:"example.com",port:443,transport:"tcp",appID:nil),"unresolved hostname refused")
let grant = AuthorizedPolicy(product:"scripture-armor",audience:"armor-outbound-policy/v1",deviceBinding:"test-device",issuedAt:1000,entitlementEndsAt:1100,policy:p)
let payload = try JSONEncoder().encode(grant)
let envelope = PolicyEnvelope(payload:payload,signature:try privateKey.signature(for:payload))
let bytes = try JSONEncoder().encode(envelope)
let accepted = try verifyPolicy(bytes,publicKey:publicKey,deviceBinding:"test-device",minimumRevision:1,now:1000)
check(accepted.revision==2,"valid signed current membership policy")
rejects("expired membership") { _ = try verifyPolicy(bytes,publicKey:publicKey,deviceBinding:"test-device",minimumRevision:1,now:1100) }
rejects("wrong device binding") { _ = try verifyPolicy(bytes,publicKey:publicKey,deviceBinding:"other",minimumRevision:1,now:1000) }
rejects("replayed revision") { _ = try verifyPolicy(bytes,publicKey:publicKey,deviceBinding:"test-device",minimumRevision:2,now:1000) }
rejects("wrong signer") { _ = try verifyPolicy(bytes,publicKey:Curve25519.Signing.PrivateKey().publicKey.rawRepresentation,deviceBinding:"test-device",minimumRevision:1,now:1000) }
var modified=payload; modified.append(32)
let bad=try JSONEncoder().encode(PolicyEnvelope(payload:modified,signature:envelope.signature))
rejects("tampered payload") { _ = try verifyPolicy(bad,publicKey:publicKey,deviceBinding:"test-device",minimumRevision:1,now:1000) }
rejects("unprovisioned key") { _ = try verifyPolicy(bytes,publicKey:Data(),deviceBinding:"test-device",minimumRevision:1,now:1000) }
rejects("duplicate rules") { _ = try FirewallPolicy(version:1,revision:1,defaultAction:"allow",rules:[p.rules[0],p.rules[0]]).validated() }
print("11/11 policy checks passed. No native attachment tested.")
