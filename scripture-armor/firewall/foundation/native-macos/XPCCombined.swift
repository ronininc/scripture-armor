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

import Foundation
import Darwin

// Root/controller-owned store; operate relative to a pinned no-follow directory FD.
// No directory creation, permissions changes, symlink traversal or OS settings here.
final class PolicyStore {
    private let directory: Int32
    private let owner: uid_t
    private let key: Data
    private let binding: String
    private let lock = NSLock()
    init(path: String, key: Data, binding: String, expectedOwner: uid_t = 0) throws {
        self.owner = expectedOwner; self.key = key; self.binding = binding
        directory = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard directory >= 0 else { throw PolicyError.invalid }
        var info = stat()
        guard fstat(directory,&info)==0, info.st_uid==owner, (info.st_mode & 0o022)==0 else {
            close(directory); throw PolicyError.unauthorized
        }
    }
    deinit { close(directory) }
    private func read() throws -> Data {
        let fd = openat(directory,"policy.json",O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { throw PolicyError.invalid }
        defer { close(fd) }
        var st=stat()
        guard fstat(fd,&st)==0, (st.st_mode & S_IFMT)==S_IFREG, st.st_uid==owner,
              st.st_nlink==1, (st.st_mode & 0o077)==0, st.st_size>0, st.st_size<=1024*1024 else { throw PolicyError.invalid }
        let count=Int(st.st_size)
        var bytes=[UInt8](repeating:0,count:count), done=0
        while done<bytes.count {
            let n=bytes.withUnsafeMutableBytes { Darwin.read(fd,$0.baseAddress!.advanced(by:done),count-done) }
            guard n>0 else { throw PolicyError.invalid }; done+=n
        }
        return Data(bytes)
    }
    // Installer-only bootstrap; intentionally not exposed on XPC. Existing state is never overwritten.
    func bootstrap(_ bytes:Data, now:Int) throws {
        lock.lock(); defer {lock.unlock()}
        _ = try verifyPolicy(bytes,publicKey:key,deviceBinding:binding,minimumRevision:0,now:now)
        let fd=openat(directory,"policy.json",O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,0o600)
        guard fd>=0 else { throw PolicyError.invalid }
        defer {close(fd)}
        var done=0
        while done<bytes.count {
            let n=bytes.withUnsafeBytes {Darwin.write(fd,$0.baseAddress!.advanced(by:done),bytes.count-done)}
            guard n>0 else {throw PolicyError.invalid};done+=n
        }
        guard fsync(fd)==0,fsync(directory)==0 else {throw PolicyError.invalid}
        // Interrupted bootstrap leaves invalid state which fails closed; repair is installer-only.
    }
    // Existing file is mandatory. Deletion fails closed instead of resetting revision to zero.
    func replace(_ bytes:Data, now:Int) throws -> FirewallPolicy {
        lock.lock(); defer {lock.unlock()}
        guard flock(directory,LOCK_EX)==0 else { throw PolicyError.invalid }
        defer {_ = flock(directory,LOCK_UN)}
        let prior=try read()
        let old=try verifyPolicy(prior,publicKey:key,deviceBinding:binding,minimumRevision:0,now:now,requireCurrentGrant:false)
        let next=try verifyPolicy(bytes,publicKey:key,deviceBinding:binding,minimumRevision:old.revision,now:now)
        let name=".policy-"+UUID().uuidString
        let fd=openat(directory,name,O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,0o600)
        guard fd>=0 else { throw PolicyError.invalid }
        defer {close(fd); _ = unlinkat(directory,name,0)}
        var done=0
        while done<bytes.count {
            let n=bytes.withUnsafeBytes { Darwin.write(fd,$0.baseAddress!.advanced(by:done),bytes.count-done) }
            guard n>0 else { throw PolicyError.invalid }; done+=n
        }
        guard fsync(fd)==0,renameat(directory,name,directory,"policy.json")==0,fsync(directory)==0 else { throw PolicyError.invalid }
        return next
    }
    func load(now:Int) throws -> FirewallPolicy {
        lock.lock(); defer {lock.unlock()}
        return try verifyPolicy(read(),publicKey:key,deviceBinding:binding,minimumRevision:0,now:now,requireCurrentGrant:false)
    }
}

import Foundation
import Security

final class PolicyControlService: NSObject, ArmorPolicyControl {
    let store: PolicyStore
    init(store:PolicyStore) {self.store=store}
    func replacePolicy(_ envelope:Data,reply:@escaping(Bool,String)->Void) {
        guard envelope.count<=1024*1024 else {reply(false,"invalid-policy");return}
        do {_ = try store.replace(envelope,now:Int(Date().timeIntervalSince1970));reply(true,"persisted-not-yet-activated")}
        catch {reply(false,"policy-rejected")}
    }
}
func controllerRequirement(teamID:String,bundleID:String) throws -> String {
    guard teamID.range(of:"^[A-Z0-9]{10}$",options:.regularExpression) != nil,
          bundleID.range(of:"^[A-Za-z0-9.-]{1,200}$",options:.regularExpression) != nil else {throw PolicyError.invalid}
    return "anchor apple generic and identifier \"\(bundleID)\" and certificate leaf[subject.OU] = \"\(teamID)\""
}
// No listener instantiated or activated by importing this file.
final class PolicyControlListener: NSObject, NSXPCListenerDelegate {
    let requirement:String
    let allowedUser:uid_t
    let service:PolicyControlService
    init(teamID:String,bundleID:String,allowedUser:uid_t,store:PolicyStore) throws {
        requirement=try controllerRequirement(teamID:teamID,bundleID:bundleID)
        self.allowedUser=allowedUser;service=PolicyControlService(store:store)
    }
    func listener(_ listener:NSXPCListener,shouldAcceptNewConnection connection:NSXPCConnection)->Bool {
        guard connection.effectiveUserIdentifier==allowedUser else {return false}
        // OS checks each incoming message's code requirement, avoiding PID-reuse checks.
        connection.setCodeSigningRequirement(requirement)
        connection.exportedInterface=NSXPCInterface(with:ArmorPolicyControl.self)
        connection.exportedObject=service
        connection.resume()
        return true
    }
}
// Called only with audit token delivered by OS flow callback, never payload-provided tokens.
func signedFlowIdentity(auditToken:Data)->String? {
    guard auditToken.count==32 else {return nil}
    var code:SecCode?
    let attributes=[kSecGuestAttributeAudit as String:auditToken] as CFDictionary
    guard SecCodeCopyGuestWithAttributes(nil,attributes,[],&code)==errSecSuccess,let code=code,
          SecCodeCheckValidity(code,[],nil)==errSecSuccess else {return nil}
    var staticCode:SecStaticCode?
    guard SecCodeCopyStaticCode(code,[],&staticCode)==errSecSuccess,let staticCode=staticCode else {return nil}
    var info:CFDictionary?
    guard SecCodeCopySigningInformation(staticCode,SecCSFlags(rawValue:kSecCSSigningInformation),&info)==errSecSuccess,
          let dict=info as? [String:Any],let team=dict[kSecCodeInfoTeamIdentifier as String] as? String,
          let identifier=dict[kSecCodeInfoIdentifier as String] as? String else {return nil}
    return team+":"+identifier
}

import Foundation
// Transactional in-process snapshot. Ack means settings applied for NEW flows only.
// Existing-flow revocation and packet coverage must never be implied by this acknowledgment.
final class PolicyRuntime {
    private let lock=NSLock()
    private var active:FirewallPolicy?
    private var pending=false
    private var generation=0
    func snapshot()->FirewallPolicy? {lock.lock();defer{lock.unlock()};return active}
    func reload(load:()throws->FirewallPolicy,apply:@escaping(@escaping(Error?)->Void)->Void,
                reply:@escaping(Bool,Int?,String)->Void) {
        lock.lock()
        if pending {lock.unlock();reply(false,nil,"reload-busy");return}
        pending=true;generation+=1;let ticket=generation;lock.unlock()
        let candidate:FirewallPolicy
        do {candidate=try load()} catch {lock.lock();pending=false;lock.unlock();reply(false,nil,"load-rejected");return}
        lock.lock()
        if let old=active,candidate.revision<=old.revision {pending=false;lock.unlock();reply(false,old.revision,"stale-revision");return}
        lock.unlock()
        // OS apply callback is trusted; process it at most once even if adapter is defective.
        var completed=false
        apply {error in
            self.lock.lock()
            guard !completed else {self.lock.unlock();return}
            completed=true
            guard ticket==self.generation else {self.lock.unlock();reply(false,nil,"reload-cancelled");return}
            self.pending=false
            if error==nil {self.active=candidate}
            let revision=self.active?.revision
            self.lock.unlock()
            reply(error==nil,revision,error==nil ? "new-flows-applied-existing-flows-unverified" : "apply-failed-kept-prior")
        }
    }
    func stop(){lock.lock();generation+=1;pending=false;active=nil;lock.unlock()}
}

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

let runtime=PolicyRuntime()
func policyAt(_ n:Int)->FirewallPolicy {FirewallPolicy(version:1,revision:n,defaultAction:"block",rules:[])}
var callbacks=0
runtime.reload(load:{policyAt(1)},apply:{$0(nil)},reply:{ok,revision,msg in check(ok && revision==1,"reload acknowledges installed snapshot");callbacks+=1})
runtime.reload(load:{policyAt(2)},apply:{$0(PolicyError.invalid)},reply:{ok,revision,msg in check(!ok && revision==1,"apply failure retains prior snapshot")})
runtime.reload(load:{policyAt(1)},apply:{$0(nil)},reply:{ok,revision,msg in check(!ok && msg=="stale-revision","replayed reload refused")})
var delayed:((Error?)->Void)?
runtime.reload(load:{policyAt(2)},apply:{delayed=$0},reply:{ok,revision,msg in check(!ok && msg=="reload-cancelled","stop prevents pending snapshot resurrection")})
runtime.reload(load:{policyAt(3)},apply:{$0(nil)},reply:{ok,revision,msg in check(!ok && msg=="reload-busy","concurrent reload rejected")})
runtime.stop();delayed?(nil)
check(runtime.snapshot()==nil,"stopped provider has no snapshot")
let bootDir=dir.appendingPathComponent("bootstrap")
try FileManager.default.createDirectory(at:bootDir,withIntermediateDirectories:false,attributes:[.posixPermissions:0o700])
let boot=try PolicyStore(path:bootDir.path,key:publicKey,binding:"test-device",expectedOwner:getuid())
try boot.bootstrap(makeEnvelope(1),now:1000)
check(try boot.load(now:1000).revision==1,"exclusive initial bootstrap")
rejects("bootstrap cannot overwrite") {try boot.bootstrap(makeEnvelope(2),now:1000)}
print("8/8 bootstrap/reload checks passed")

// Anonymous, process-local test endpoint only. No Mach service/OS registration.
let delegate=try PolicyControlListener(teamID:"TESTTEAM01",bundleID:"org.ronininc.scripture-armor",allowedUser:getuid(),store:boot)
let listener=NSXPCListener.anonymous();listener.delegate=delegate;listener.resume()
let connection=NSXPCConnection(listenerEndpoint:listener.endpoint)
connection.remoteObjectInterface=NSXPCInterface(with:ArmorPolicyControl.self)
var rejected=false
connection.invalidationHandler={rejected=true}
connection.resume()
let proxy=connection.remoteObjectProxyWithErrorHandler({_ in rejected=true}) as! ArmorPolicyControl
proxy.replacePolicy(try makeEnvelope(2),reply:{_,_ in fatalError("unsigned/unmatched peer was accepted")})
let limit=Date().addingTimeInterval(4)
while !rejected && Date()<limit {_ = RunLoop.current.run(mode:.default,before:Date().addingTimeInterval(0.05))}
connection.invalidate();listener.invalidate()
check(rejected,"real anonymous XPC rejects unmatched signing identity")
check(try boot.load(now:1000).revision==1,"rejected XPC caller changes no policy")
print("2/2 negative XPC checks passed. Positive release-signed peer not tested.")
