// TEST-ONLY attacker client for the vault pin (security review F-4 / C2). A DIFFERENT code identity from
// sa-vault-pin-helper, running as the same user. User interaction is disabled before anything else, so it can
// never show a prompt: anything that would need one fails with errSecInteractionNotAllowed (-25308).
// It only ever touches the throwaway keychain FILE named on its command line (never the search list).
//   pin-attacker <keychain-path> <account> [password-or-empty]
// Prints one JSON object: the OSStatus of every attempt.
import Foundation
import Security

// Non-interactive guard (owner hold, 2026-11-17): refuse BEFORE any keychain call unless (1) the owner explicitly
// approved a headless run and (2) this security session has no graphic access (no SecurityAgent window can appear:
// a separate user over local SSH, or a disposable VM console-less session). A Terminal/GUI session is refused.
do {
    guard ProcessInfo.processInfo.environment["SA_KEYCHAIN_TEST_HEADLESS_APPROVED"] == "1" else {
        print("{\"refused\":\"owner-approval-required\",\"detail\":\"set SA_KEYCHAIN_TEST_HEADLESS_APPROVED=1 only in an owner-approved headless session\"}"); exit(3) }
    var sid = SecuritySessionId(); var attrs = SessionAttributeBits()
    let st = SessionGetInfo(callerSecuritySession, &sid, &attrs)
    guard st == errSecSuccess, !attrs.contains(.sessionHasGraphicAccess) else {
        print("{\"refused\":\"graphic-session\",\"detail\":\"this session can show keychain prompts; run only in a headless session\"}"); exit(3) }
}
SecKeychainSetUserInteractionAllowed(false)
let a = CommandLine.arguments
guard a.count >= 3 else { print("{\"error\":\"usage\"}"); exit(2) }
let path = a[1], account = a[2], pw = a.count > 3 ? a[3] : ""
let SERVICE = "com.scripture-armor.vault-pin"
var out: [String: Any] = [:]
func rec(_ k: String, _ st: OSStatus) { out[k] = ["osstatus": Int(st), "text": (SecCopyErrorMessageString(st, nil) as String?) ?? ""] }

var kc: SecKeychain?
rec("open", SecKeychainOpen(path, &kc))
if !pw.isEmpty { rec("unlock_with_password", SecKeychainUnlock(kc, UInt32(pw.utf8.count), pw, true)) }
let base: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: SERVICE, kSecAttrAccount as String: account,
                           kSecMatchSearchList as String: [kc!] as CFArray]

// 1. metadata (attributes, no secret)
do { var q = base; q[kSecReturnAttributes as String] = true; var r: CFTypeRef?; rec("read_attributes", SecItemCopyMatching(q as CFDictionary, &r)) }
// 2. read the pin bytes
do {
    var q = base; q[kSecReturnData as String] = true; var r: CFTypeRef?
    let st = SecItemCopyMatching(q as CFDictionary, &r); rec("read_data", st)
    if st == errSecSuccess { out["read_data_bytes"] = (r as? Data)?.count ?? 0 }
}
// 3. modify the pin bytes
rec("update_data", SecItemUpdate(base as CFDictionary, [kSecValueData as String: Data("{\"forged\":true}".utf8)] as CFDictionary))
// 4. delete the pin item
rec("delete_item", SecItemDelete(base as CFDictionary))
// 5. (REMOVED 2026-11-17) Rewriting the item ACL (SecKeychainItemSetAccess / ...WithPassword) made securityd show a
//    SecurityAgent prompt even with user interaction disabled: ACL-change authorization ignores that flag. No step in
//    this client may call an ACL-changing API again. ACL strength is measured by read/update/delete outcomes only.
// 6. plant a look-alike item (same service/account) next to the real one
do {
    let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: SERVICE, kSecAttrAccount as String: account,
                            kSecValueData as String: Data("{}".utf8), kSecUseKeychain as String: kc!]
    rec("add_lookalike_item", SecItemAdd(q as CFDictionary, nil))
}
let d = try! JSONSerialization.data(withJSONObject: out, options: [.sortedKeys])
print(String(data: d, encoding: .utf8)!)
