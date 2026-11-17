// sa-vault-pin-helper — the vault identity PIN for one Armor identity, held in the macOS Keychain where
// only this helper's code identity may read, change or delete it (security review F-4 / C2, 2026-11-17).
//
// The pin is {identity signFp, vaultId, owner public keys + fp, recovery public keys + fp, approval
// provider, epoch}. vaultd and the owner's CLI ask this helper for it; they cannot write it. The helper
// itself refuses to change or remove a pin unless it verifies, with its own code, an approval by the
// CURRENTLY pinned keys:
//   init      no pin yet (trust on first use): self-signature by the pin's own owner keys + helper nonce
//   repin     owner signature by the pinned owner keys over {current pin, new pin, helper nonce}, or a
//             recovery signature by the pinned RECOVERY keys (derived from the recovery words) over the same
//   rotate    an owner-key rotation statement signed by the pinned (old) owner keys inside the vault
//   remove    owner signature by the pinned owner keys (decommission)
// Every signature is HYBRID and verified natively with CryptoKit: Ed25519 AND ML-DSA-65 (macOS 26 CryptoKit
// MLDSA65), the same construction as vault/vault.mjs ownerSign/verifyOwnerSignature.
//
// Protocol: one JSON request on stdin, one JSON response on stdout, exit 0 (also for refusals: ok:false).
// Backends (argv):
//   --backend data-protection [--access-group <TEAMID.group>]   PRODUCTION TARGET. Needs a keychain-access-groups
//        entitlement (Developer ID + provisioning profile). Ad-hoc signed it fails with errSecMissingEntitlement
//        (-34018): that is the external boundary.
//   --backend keychain-file --keychain <path>   a legacy FILE keychain passed explicitly to every call (never on
//        the search list). The item ACL trusts only this helper (cdhash for an ad-hoc signature). Keychain
//        password from SA_PIN_KEYCHAIN_PASSWORD (tests use a throwaway keychain).
// User interaction is disabled for the whole process: the helper NEVER shows a prompt; anything that would
// prompt fails (errSecInteractionNotAllowed -25308).
import CryptoKit
import Foundation
import Security

// ------------------------------------------------------------------ output
func emit(_ o: [String: Any]) -> Never {
    let d = (try? JSONSerialization.data(withJSONObject: o, options: [.sortedKeys])) ?? Data("{\"ok\":false,\"error\":\"encode\"}".utf8)
    FileHandle.standardOutput.write(d); FileHandle.standardOutput.write(Data("\n".utf8))
    exit(0)
}
func refuse(_ code: String, _ detail: String = "", status: OSStatus? = nil) -> Never {
    var o: [String: Any] = ["ok": false, "error": code]
    if !detail.isEmpty { o["detail"] = detail }
    if let s = status { o["osstatus"] = Int(s); o["osstatus_text"] = (SecCopyErrorMessageString(s, nil) as String?) ?? "" }
    emit(o)
}

// ------------------------------------------------------------------ transcript (= vault/primitives.mjs transcript)
struct U64 { let n: UInt64 }
enum TField { case s(String), b(Data), u(UInt64) }
func transcript(_ label: String, _ fields: [TField]) -> Data {
    var out = Data()
    func push(_ t: UInt8, _ buf: Data) {
        out.append(t); var l = UInt32(buf.count).bigEndian; out.append(Data(bytes: &l, count: 4)); out.append(buf)
    }
    push(0x02, Data(label.utf8))
    for f in fields {
        switch f {
        case .s(let x): push(0x02, Data(x.utf8))
        case .b(let x): push(0x01, x)
        case .u(let x): var v = x.bigEndian; push(0x03, Data(bytes: &v, count: 8))
        }
    }
    return out
}
func sha256(_ d: Data) -> Data { Data(SHA256.hash(data: d)) }
func hex(_ d: Data) -> String { d.map { String(format: "%02x", $0) }.joined() }
func unhex(_ s: String) -> Data? {
    guard s.count % 2 == 0 else { return nil }
    var d = Data(); var i = s.startIndex
    while i < s.endIndex { let j = s.index(i, offsetBy: 2); guard let b = UInt8(s[i..<j], radix: 16) else { return nil }; d.append(b); i = j }
    return d
}
func isHex(_ s: String, _ n: Int) -> Bool { s.count == n && s.allSatisfy { "0123456789abcdef".contains($0) } }

// ------------------------------------------------------------------ hybrid keys and signatures
let ED_SPKI = unhex("302a300506032b6570032100")!
let ML_SPKI = unhex("308207b2300b0609608648016503040312038207a100")!
struct HybridKeys { let edSpki: Data; let mlSpki: Data; let ed: Curve25519.Signing.PublicKey; let ml: MLDSA65.PublicKey }
func parseKeys(_ o: Any?) -> HybridKeys? {
    guard let k = o as? [String: Any], let e = k["ed25519"] as? String, let m = k["mldsa65"] as? String,
          let ed = Data(base64Encoded: e), let ml = Data(base64Encoded: m),
          ed.count == ED_SPKI.count + 32, ed.prefix(ED_SPKI.count) == ED_SPKI,
          ml.count == ML_SPKI.count + 1952, ml.prefix(ML_SPKI.count) == ML_SPKI,
          let edk = try? Curve25519.Signing.PublicKey(rawRepresentation: ed.suffix(32)),
          let mlk = try? MLDSA65.PublicKey(rawRepresentation: ml.suffix(1952)) else { return nil }
    return HybridKeys(edSpki: ed, mlSpki: ml, ed: edk, ml: mlk)
}
func keysFp(_ label: String, _ k: HybridKeys) -> String { hex(sha256(transcript(label, [.b(k.edSpki), .b(k.mlSpki)]))) }
let OWNER_FP_LABEL = "scripture-armor/vault/owner-keys/v1"
let RECOVERY_FP_LABEL = "scripture-armor/vault/recovery-keys/v1"
/// = vault.mjs verifyOwnerSignature: M = T("scripture-armor/vault/owner-sig/v1", context, payload); BOTH must verify.
func verifyHybrid(_ k: HybridKeys, context: String, payload: Data, sig: Any?) -> Bool {
    guard let s = sig as? [String: Any], let e = s["ed25519"] as? String, let m = s["mldsa65"] as? String,
          let es = Data(base64Encoded: e), let ms = Data(base64Encoded: m) else { return false }
    let msg = transcript("scripture-armor/vault/owner-sig/v1", [.s(context), .b(payload)])
    return k.ed.isValidSignature(es, for: msg) && k.ml.isValidSignature(ms, for: msg)
}

// ------------------------------------------------------------------ the pin
let PIN_SCHEMA = "scripture-armor.vault-pin/1"
let PROVIDERS: Set<String> = ["owner-signature", "macos-user-presence", "peer-codesign"]
struct Pin {
    let raw: [String: Any]; let identity: String; let vaultId: String; let ownerFp: String; let owner: HybridKeys
    let recoveryFp: String; let recovery: HybridKeys?; let provider: String; let epoch: UInt64
    var digest: Data {
        sha256(transcript("scripture-armor/vault-pin/v1", [
            .s(identity), .s(vaultId), .s(ownerFp), .b(owner.edSpki), .b(owner.mlSpki),
            .s(recoveryFp), .b(recovery?.edSpki ?? Data()), .b(recovery?.mlSpki ?? Data()), .s(provider), .u(epoch)]))
    }
}
/// Parse AND self-check a pin: owner keys hash to ownerFp, recovery keys (if any) hash to recoveryFp.
func parsePin(_ o: Any?) -> Pin? {
    guard let p = o as? [String: Any], p["schema"] as? String == PIN_SCHEMA,
          let identity = p["identitySignFp"] as? String, !identity.isEmpty, identity.count <= 256,
          let vaultId = p["vaultId"] as? String, isHex(vaultId, 32),
          let ownerFp = p["ownerFp"] as? String, isHex(ownerFp, 64),
          let owner = parseKeys(p["ownerKeys"]), keysFp(OWNER_FP_LABEL, owner) == ownerFp,
          let provider = p["provider"] as? String, PROVIDERS.contains(provider),
          let epochN = p["epoch"] as? NSNumber, epochN.int64Value >= 1 else { return nil }
    let recoveryFp = (p["recoveryFp"] as? String) ?? ""
    var recovery: HybridKeys? = nil
    if recoveryFp.isEmpty { if !(p["recoveryKeys"] == nil || p["recoveryKeys"] is NSNull) { return nil } }
    else {
        guard isHex(recoveryFp, 64), let r = parseKeys(p["recoveryKeys"]), keysFp(RECOVERY_FP_LABEL, r) == recoveryFp else { return nil }
        recovery = r
    }
    return Pin(raw: p, identity: identity, vaultId: vaultId, ownerFp: ownerFp, owner: owner, recoveryFp: recoveryFp,
               recovery: recovery, provider: provider, epoch: UInt64(epochN.int64Value))
}
func pinJson(_ p: Pin) -> [String: Any] {
    var o: [String: Any] = ["schema": PIN_SCHEMA, "identitySignFp": p.identity, "vaultId": p.vaultId, "ownerFp": p.ownerFp,
        "ownerKeys": ["ed25519": p.owner.edSpki.base64EncodedString(), "mldsa65": p.owner.mlSpki.base64EncodedString()],
        "recoveryFp": p.recoveryFp, "provider": p.provider, "epoch": NSNumber(value: p.epoch)]
    o["recoveryKeys"] = p.recovery.map { ["ed25519": $0.edSpki.base64EncodedString(), "mldsa65": $0.mlSpki.base64EncodedString()] } ?? NSNull()
    return o
}

// ------------------------------------------------------------------ arguments
var args: [String: String] = [:]
do {
    var i = 1; let a = CommandLine.arguments
    while i < a.count { if a[i].hasPrefix("--"), i + 1 < a.count { args[String(a[i].dropFirst(2))] = a[i + 1]; i += 2 } else { i += 1 } }
}
let backend = args["backend"] ?? "data-protection"
let SERVICE = "com.scripture-armor.vault-pin"
SecKeychainSetUserInteractionAllowed(false) // never prompt, in every path

// ------------------------------------------------------------------ code identity of this process
func selfIdentity() -> [String: Any] {
    var code: SecCode?; var info: CFDictionary?
    guard SecCodeCopySelf([], &code) == errSecSuccess, let c = code else { return ["error": "SecCodeCopySelf"] }
    var st: SecStaticCode?; SecCodeCopyStaticCode(c, [], &st)
    guard let s = st, SecCodeCopySigningInformation(s, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
          let d = info as? [String: Any] else { return ["error": "signing-info"] }
    var o: [String: Any] = [:]
    if let u = d[kSecCodeInfoUnique as String] as? Data { o["cdhash"] = hex(u) }
    o["identifier"] = d[kSecCodeInfoIdentifier as String] as? String ?? NSNull()
    o["team"] = d[kSecCodeInfoTeamIdentifier as String] as? String ?? NSNull()
    if let f = d[kSecCodeInfoFlags as String] as? NSNumber { o["flags"] = f.uint32Value; o["hardened_runtime"] = (f.uint32Value & 0x10000) != 0; o["adhoc"] = (f.uint32Value & 0x2) != 0 }
    return o
}

// ------------------------------------------------------------------ storage backends
protocol Store {
    func read(_ account: String) -> (Data?, OSStatus)
    func add(_ account: String, _ data: Data) -> OSStatus
    func update(_ account: String, _ data: Data) -> OSStatus
    func delete(_ account: String) -> OSStatus
    var describe: [String: Any] { get }
}

final class FileKeychainStore: Store {
    let path: String; var kc: SecKeychain?
    init(path: String) { self.path = path }
    func open(create: Bool) -> OSStatus {
        let pw = ProcessInfo.processInfo.environment["SA_PIN_KEYCHAIN_PASSWORD"] ?? ""
        if pw.isEmpty { return errSecParam }
        if create {
            if FileManager.default.fileExists(atPath: path) { return errSecDuplicateKeychain }
            return SecKeychainCreate(path, UInt32(pw.utf8.count), pw, false, nil, &kc)
        }
        if !FileManager.default.fileExists(atPath: path) { return errSecNoSuchKeychain }
        var st = SecKeychainOpen(path, &kc); if st != errSecSuccess { return st }
        st = SecKeychainUnlock(kc, UInt32(pw.utf8.count), pw, true)
        return st
    }
    func base(_ account: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: SERVICE, kSecAttrAccount as String: account,
         kSecMatchSearchList as String: [kc!] as CFArray]
    }
    func read(_ account: String) -> (Data?, OSStatus) {
        var q = base(account); q[kSecReturnData as String] = true; q[kSecMatchLimit as String] = kSecMatchLimitOne
        var r: CFTypeRef?; let st = SecItemCopyMatching(q as CFDictionary, &r)
        return (r as? Data, st)
    }
    /// ACL: only THIS helper (its designated requirement; the cdhash for an ad-hoc signature) may decrypt, change
    /// the ACL or delete. Built explicitly so no default "any application" entry keeps delete/change rights.
    func makeAccess() -> (SecAccess?, OSStatus) {
        var me: SecTrustedApplication?
        var st = SecTrustedApplicationCreateFromPath(nil, &me); if st != errSecSuccess { return (nil, st) }
        var access: SecAccess?
        st = SecAccessCreate("Scripture Armor vault pin" as CFString, [me!] as CFArray, &access); if st != errSecSuccess { return (nil, st) }
        // tighten: every ACL entry that trusts ANY application keeps only 'encrypt' (needed to add items); every
        // other authorization (decrypt, delete, change_acl, export, ...) lives in entries that trust only this helper.
        guard let acc = access else { return (nil, errSecParam) }
        if (args["acl"] ?? "strict") == "default" { return (acc, errSecSuccess) } // measurement only: the SecAccessCreate defaults
        for acl in copyACLs(acc) {
            var apps: CFArray?; var desc: CFString?; var sel = SecKeychainPromptSelector()
            if SecACLCopyContents(acl, &apps, &desc, &sel) != errSecSuccess { continue }
            if apps == nil { // nil list = any application
                let auths = SecACLCopyAuthorizations(acl) as? [String] ?? []
                if auths.contains(where: { $0 != (kSecACLAuthorizationEncrypt as String) }) {
                    _ = SecACLUpdateAuthorizations(acl, [kSecACLAuthorizationEncrypt] as CFArray)
                }
            }
        }
        var del: SecACL?
        st = SecACLCreateWithSimpleContents(acc, [me!] as CFArray, "Scripture Armor vault pin" as CFString, SecKeychainPromptSelector(), &del)
        if st == errSecSuccess, let d = del {
            _ = SecACLUpdateAuthorizations(d, [kSecACLAuthorizationDelete, kSecACLAuthorizationChangeACL, kSecACLAuthorizationChangeOwner,
                                              kSecACLAuthorizationDecrypt, kSecACLAuthorizationExportClear, kSecACLAuthorizationExportWrapped] as CFArray)
        }
        return (acc, errSecSuccess)
    }
    func copyACLs(_ a: SecAccess) -> [SecACL] { var l: CFArray?; SecAccessCopyACLList(a, &l); return (l as? [SecACL]) ?? [] }
    func add(_ account: String, _ data: Data) -> OSStatus {
        let (access, st) = makeAccess(); if st != errSecSuccess { return st }
        let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: SERVICE, kSecAttrAccount as String: account,
            kSecValueData as String: data, kSecUseKeychain as String: kc!, kSecAttrAccess as String: access!, kSecAttrLabel as String: "Scripture Armor vault pin"]
        return SecItemAdd(q as CFDictionary, nil)
    }
    func update(_ account: String, _ data: Data) -> OSStatus { SecItemUpdate(base(account) as CFDictionary, [kSecValueData as String: data] as CFDictionary) }
    func delete(_ account: String) -> OSStatus { SecItemDelete(base(account) as CFDictionary) }
    var describe: [String: Any] { ["backend": "keychain-file", "keychain": path] }
}

final class DataProtectionStore: Store {
    let group: String?
    init(group: String?) { self.group = group }
    func base(_ account: String) -> [String: Any] {
        var q: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: SERVICE, kSecAttrAccount as String: account,
                                kSecUseDataProtectionKeychain as String: true]
        if let g = group { q[kSecAttrAccessGroup as String] = g }
        return q
    }
    func read(_ account: String) -> (Data?, OSStatus) {
        var q = base(account); q[kSecReturnData as String] = true; q[kSecMatchLimit as String] = kSecMatchLimitOne
        var r: CFTypeRef?; let st = SecItemCopyMatching(q as CFDictionary, &r); return (r as? Data, st)
    }
    func add(_ account: String, _ data: Data) -> OSStatus {
        var q = base(account); q[kSecValueData as String] = data
        q[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        return SecItemAdd(q as CFDictionary, nil)
    }
    func update(_ account: String, _ data: Data) -> OSStatus { SecItemUpdate(base(account) as CFDictionary, [kSecValueData as String: data] as CFDictionary) }
    func delete(_ account: String) -> OSStatus { SecItemDelete(base(account) as CFDictionary) }
    var describe: [String: Any] { ["backend": "data-protection", "access_group": group ?? NSNull()] }
}

// ------------------------------------------------------------------ request
let inData = FileHandle.standardInput.readDataToEndOfFile()
guard inData.count <= 256 * 1024, let req = (try? JSONSerialization.jsonObject(with: inData)) as? [String: Any], let cmd = req["cmd"] as? String else { refuse("bad-request") }

let store: Store
switch backend {
case "keychain-file":
    guard let p = args["keychain"], p.hasPrefix("/") else { refuse("bad-config", "--keychain <absolute path> required") }
    // TEST backend: owner hold (2026-11-17) -- only in an owner-approved session with no graphic access, so no
    // SecurityAgent prompt can ever reach the owner's screen.
    do {
        var sid = SecuritySessionId(); var attrs = SessionAttributeBits()
        let gs = SessionGetInfo(callerSecuritySession, &sid, &attrs)
        if ProcessInfo.processInfo.environment["SA_KEYCHAIN_TEST_HEADLESS_APPROVED"] != "1" { refuse("owner-approval-required", "keychain-file is a test backend; owner-approved headless runs only") }
        if gs != errSecSuccess || attrs.contains(.sessionHasGraphicAccess) { refuse("graphic-session", "keychain-file refuses sessions that can show keychain prompts") }
    }
    let s = FileKeychainStore(path: p)
    let st = s.open(create: cmd == "create-keychain")
    if cmd == "create-keychain" {
        if st != errSecSuccess { refuse("create-keychain-failed", status: st) }
        emit(["ok": true, "created": p, "self": selfIdentity()])
    }
    if st == errSecNoSuchKeychain { refuse("pin-keychain-missing", "the pin keychain file \(p) does not exist", status: st) }
    if st != errSecSuccess { refuse("pin-keychain-unavailable", status: st) }
    store = s
case "data-protection":
    store = DataProtectionStore(group: args["access-group"])
default: refuse("bad-config", "unknown backend")
}

if cmd == "probe" { emit(["ok": true, "self": selfIdentity(), "store": store.describe]) }

guard let identity = req["identity"] as? String, !identity.isEmpty, identity.count <= 256 else { refuse("bad-request", "identity required") }
let ACCOUNT = "pin:" + identity
let NONCE_ACCOUNT = "nonce:" + identity

func currentPin() -> Pin? {
    let (d, st) = store.read(ACCOUNT)
    if st == errSecItemNotFound { return nil }
    if st != errSecSuccess { refuse("pin-read-failed", status: st) }
    guard let data = d, let o = try? JSONSerialization.jsonObject(with: data), let p = parsePin(o) else { refuse("pin-corrupt", "stored pin does not parse or self-check") }
    if p.identity != identity { refuse("pin-corrupt", "stored pin names another identity") }
    return p
}
func write(_ p: Pin, existing: Bool) {
    let data = try! JSONSerialization.data(withJSONObject: pinJson(p), options: [.sortedKeys])
    let st = existing ? store.update(ACCOUNT, data) : store.add(ACCOUNT, data)
    if st != errSecSuccess { refuse(existing ? "pin-update-failed" : "pin-add-failed", status: st) }
}
/// The helper nonce: stored in the same ACL-protected keychain (only this helper writes it); single use, 5 minutes.
func consumeNonce() -> Data {
    let (d, st) = store.read(NONCE_ACCOUNT)
    if st == errSecItemNotFound { refuse("nonce-missing", "ask the helper for a challenge first") }
    if st != errSecSuccess { refuse("nonce-read-failed", status: st) }
    let dst = store.delete(NONCE_ACCOUNT)
    if dst != errSecSuccess { refuse("nonce-consume-failed", status: dst) }
    guard let data = d, let o = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any], let n = o["nonce"] as? String, isHex(n, 32),
          let exp = o["expiresAtMs"] as? NSNumber else { refuse("nonce-corrupt") }
    guard let given = req["nonce"] as? String, given == n else { refuse("nonce-mismatch") }
    if Date().timeIntervalSince1970 * 1000 > exp.doubleValue { refuse("nonce-expired") }
    return unhex(n)!
}

switch cmd {
case "get":
    if let p = currentPin() { emit(["ok": true, "state": "present", "pin": pinJson(p), "digest": hex(p.digest), "store": store.describe]) }
    emit(["ok": true, "state": "absent", "store": store.describe])
case "challenge":
    var b = [UInt8](repeating: 0, count: 16); _ = SecRandomCopyBytes(kSecRandomDefault, 16, &b)
    let n = hex(Data(b))
    let rec = try! JSONSerialization.data(withJSONObject: ["nonce": n, "expiresAtMs": NSNumber(value: Date().timeIntervalSince1970 * 1000 + 300_000)])
    let (_, rst) = store.read(NONCE_ACCOUNT)
    let st = rst == errSecSuccess ? store.update(NONCE_ACCOUNT, rec) : store.add(NONCE_ACCOUNT, rec)
    if st != errSecSuccess { refuse("nonce-write-failed", status: st) }
    let cur = currentPin()
    emit(["ok": true, "nonce": n, "state": cur == nil ? "absent" : "present", "digest": cur.map { hex($0.digest) } ?? NSNull(), "epoch": cur.map { NSNumber(value: $0.epoch) } ?? NSNull()])
case "init":
    if currentPin() != nil { refuse("pin-exists", "a pin is already set for this identity; changing it needs an approval by the pinned keys (repin)") }
    let nonce = consumeNonce()
    guard let np = parsePin(req["pin"]), np.identity == identity, np.epoch == 1 else { refuse("pin-invalid") }
    let payload = transcript("scripture-armor/vault-pin/init/v1", [.b(np.digest), .b(nonce)])
    guard verifyHybrid(np.owner, context: "keychain-pin-init/v1", payload: payload, sig: req["sig"]) else { refuse("approval-bad-signature", "init needs a self-signature by the pinned owner keys") }
    write(np, existing: false)
    emit(["ok": true, "pinned": "new", "digest": hex(np.digest), "epoch": NSNumber(value: np.epoch)])
case "repin", "remove":
    guard let cur = currentPin() else { refuse("pin-absent") }
    let nonce = consumeNonce()
    guard let kind = req["kind"] as? String, kind == "owner" || kind == "recovery" else { refuse("approval-kind-invalid") }
    var newDigest = Data(count: 32); var np: Pin? = nil
    if cmd == "repin" {
        guard let p = parsePin(req["pin"]), p.identity == identity else { refuse("pin-invalid") }
        if p.epoch != cur.epoch + 1 { refuse("pin-epoch-invalid", "new epoch must be \(cur.epoch + 1)") }
        newDigest = p.digest; np = p
    }
    let payload = transcript("scripture-armor/vault-pin/repin/v1", [.s(cmd), .s(kind), .b(cur.digest), .b(newDigest), .b(nonce)])
    if kind == "owner" {
        guard verifyHybrid(cur.owner, context: "keychain-pin-repin/v1", payload: payload, sig: req["sig"]) else { refuse("approval-bad-signature", "not signed by the pinned owner keys") }
    } else {
        guard let rk = cur.recovery else { refuse("recovery-not-pinned", "this pin carries no recovery keys") }
        guard verifyHybrid(rk, context: "keychain-pin-recovery/v1", payload: payload, sig: req["sig"]) else { refuse("approval-bad-signature", "not signed by the pinned recovery keys") }
    }
    if let p = np { write(p, existing: true); emit(["ok": true, "pinned": "replaced", "approval": kind, "digest": hex(p.digest), "epoch": NSNumber(value: p.epoch)]) }
    let st = store.delete(ACCOUNT); if st != errSecSuccess { refuse("pin-delete-failed", status: st) }
    emit(["ok": true, "removed": true, "approval": kind])
case "rotate":
    guard let cur = currentPin() else { refuse("pin-absent") }
    guard let r = req["rotation"] as? [String: Any], let vid = r["vaultId"] as? String, let from = r["fromFp"] as? String, let to = r["toFp"] as? String,
          let toKeys = parseKeys(r["toKeys"]), keysFp(OWNER_FP_LABEL, toKeys) == to else { refuse("rotation-invalid") }
    if vid != cur.vaultId || from != cur.ownerFp { refuse("rotation-not-from-pinned-keys") }
    let payload = transcript("scripture-armor/vault/owner-rotation/v1", [.s(vid), .s(from), .s(to)])
    guard verifyHybrid(cur.owner, context: "vault-owner-rotation/v1", payload: payload, sig: r["sig"]) else { refuse("approval-bad-signature", "rotation not signed by the pinned owner keys") }
    var o = pinJson(cur); o["ownerFp"] = to; o["ownerKeys"] = ["ed25519": toKeys.edSpki.base64EncodedString(), "mldsa65": toKeys.mlSpki.base64EncodedString()]
    o["epoch"] = NSNumber(value: cur.epoch + 1)
    guard let np = parsePin(o) else { refuse("rotation-invalid") }
    write(np, existing: true)
    emit(["ok": true, "pinned": "rotated", "digest": hex(np.digest), "epoch": NSNumber(value: np.epoch)])
default:
    refuse("unknown-command")
}
