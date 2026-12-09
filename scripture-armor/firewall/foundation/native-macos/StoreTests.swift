let dir=FileManager.default.temporaryDirectory.appendingPathComponent("armor-policy-tests-"+UUID().uuidString)
try FileManager.default.createDirectory(at:dir,withIntermediateDirectories:false,attributes:[.posixPermissions:0o700])
defer {try? FileManager.default.removeItem(at:dir)}
func makeEnvelope(_ revision:Int,_ end:Int=1100) throws -> Data {
 let policy=FirewallPolicy(version:1,revision:revision,defaultAction:"block",rules:[])
 let grant=AuthorizedPolicy(product:"scripture-armor",audience:"armor-outbound-policy/v1",deviceBinding:"test-device",issuedAt:1000,entitlementEndsAt:end,policy:policy)
 let payload=try JSONEncoder().encode(grant)
 return try JSONEncoder().encode(PolicyEnvelope(payload:payload,signature:try privateKey.signature(for:payload)))
}
let file=dir.appendingPathComponent("policy.json")
try makeEnvelope(1).write(to:file)
try FileManager.default.setAttributes([.posixPermissions:0o600],ofItemAtPath:file.path)
let store=try PolicyStore(path:dir.path,key:publicKey,binding:"test-device",expectedOwner:getuid())
check(try store.load(now:1000).revision==1,"stored signature verified")
check(try store.replace(makeEnvelope(2),now:1000).revision==2,"atomic policy replacement")
rejects("rollback refused") { _ = try store.replace(makeEnvelope(1),now:1000) }
check(try store.load(now:1200).revision==2,"expiry retains signed protective policy")
check(try store.replace(makeEnvelope(3,1300),now:1200).revision==3,"renewal after expiry")
try FileManager.default.removeItem(at:file)
rejects("deleted state cannot reset revision") { _ = try store.replace(makeEnvelope(1),now:1000) }
try FileManager.default.createSymbolicLink(at:file,withDestinationURL:dir.appendingPathComponent("elsewhere"))
rejects("symlink policy refused") { _ = try store.load(now:1000) }
check(try controllerRequirement(teamID:"TESTTEAM01",bundleID:"org.ronininc.scripture-armor").contains("anchor apple generic"),"control requires signed team and app")
rejects("requirement injection refused") { _ = try controllerRequirement(teamID:"x\" or true",bundleID:"any") }
check(signedFlowIdentity(auditToken:Data())==nil,"missing OS audit token refused")
print("10/10 persistence/control checks passed; live IPC/signing not tested")
