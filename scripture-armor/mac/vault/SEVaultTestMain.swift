// se-vault-test: exercises se-hybrid-v1 against REAL Secure Enclave keys on this Mac.
//
// SAFETY (owner rules): keys are created in-test with access control [.privateKeyUsage] ONLY
// (no .userPresence / .biometry -> no prompt). Key blobs (dataRepresentation) are written only to
// the temp directory given on the command line and are deleted by `cleanup`. Nothing is written
// to any Keychain (no SecItemAdd/Update/Delete anywhere in this file). Unsigned build: swiftc's
// automatic linker ad-hoc signature only.
//
//   se-vault-test phase1 <tmpdir> <evidence-dir>   create keys, persist blobs, wrap VK, KAT vector
//   se-vault-test phase2 <tmpdir> <evidence-dir>   NEW PROCESS: reload blobs, unwrap, negative tests,
//                                                   open a wrap made by Node (if present)
//   se-vault-test cleanup <tmpdir>                  delete the key blobs and the temp dir
import Foundation
import CryptoKit
import Security
import LocalAuthentication

@main
struct SEVaultTest {
    static var failures = 0
    static func line(_ s: String) { print(s); fflush(stdout) }
    static func check(_ name: String, _ ok: Bool, _ detail: String = "") {
        if !ok { failures += 1 }
        line("\(ok ? "PASS" : "FAIL")  \(name)\(detail.isEmpty ? "" : " — \(detail)")")
    }
    static func expectThrow(_ name: String, _ match: String, _ body: () throws -> Void) {
        do { try body(); check(name, false, "did not throw") }
        catch { let d = "\(error)"; check(name, match.isEmpty || d.contains(match), d) } // "" = any refusal (Swift: "x".contains("") is false)
    }
    static func write(_ url: URL, _ data: Data) throws { try data.write(to: url, options: [.atomic]); try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path) }
    static func json<T: Encodable>(_ v: T) throws -> Data { let e = JSONEncoder(); e.outputFormatting = [.sortedKeys, .prettyPrinted]; return try e.encode(v) }

    /// Compiled (proves the API exists in SDK 27.2) but NEVER called: it would create a key whose use
    /// prompts for user presence, which the owner rules forbid while unattended.
    @available(macOS 26.0, *)
    static func neverCalledUserPresenceVariant() throws -> SecureEnclave.MLKEM768.PrivateKey {
        var err: Unmanaged<CFError>?
        let ac = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .userPresence], &err)!
        return try SecureEnclave.MLKEM768.PrivateKey(accessControl: ac, authenticationContext: LAContext())
    }

    @available(macOS 26.0, *)
    static func noPromptAccessControl() -> SecAccessControl {
        var err: Unmanaged<CFError>?
        return SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage], &err)!
    }

    static func main() {
        let args = CommandLine.arguments
        guard args.count >= 3 else { line("usage: se-vault-test phase1|phase2|cleanup <tmpdir> [evidence-dir]"); exit(2) }
        let dir = URL(fileURLWithPath: args[2])
        guard dir.path.hasPrefix(NSTemporaryDirectory()) || dir.path.hasPrefix("/private/tmp/") || dir.path.hasPrefix("/tmp/") || dir.path.hasPrefix("/private/var/folders/") else {
            line("refusing: key blobs may only be written under a temp directory"); exit(2)
        }
        let evidence = args.count > 3 ? URL(fileURLWithPath: args[3]) : dir
        guard #available(macOS 26.0, *) else { line("macOS 26 required"); exit(3) }
        line("pid=\(ProcessInfo.processInfo.processIdentifier) SecureEnclave.isAvailable=\(SecureEnclave.isAvailable) os=\(ProcessInfo.processInfo.operatingSystemVersionString)")
        do {
            switch args[1] {
            case "phase1": try phase1(dir, evidence)
            case "phase2": try phase2(dir, evidence)
            case "cleanup":
                for f in ["se-mlkem768.blob", "se-p256.blob"] { try? FileManager.default.removeItem(at: dir.appendingPathComponent(f)) }
                try? FileManager.default.removeItem(at: dir)
                check("cleanup: key blobs and temp dir removed", !FileManager.default.fileExists(atPath: dir.path))
            default: line("unknown phase"); exit(2)
            }
        } catch { check("unexpected error", false, "\(error)") }
        line("RESULT \(args[1]): \(failures == 0 ? "all checks passed" : "\(failures) FAILED")")
        exit(failures == 0 ? 0 : 1)
    }

    @available(macOS 26.0, *)
    static func phase1(_ dir: URL, _ evidence: URL) throws {
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        // M4 (access control): construct the SE ML-KEM key WITH an access-control object (no prompt flags)
        let mlkem: SecureEnclave.MLKEM768.PrivateKey
        do {
            mlkem = try SecureEnclave.MLKEM768.PrivateKey(accessControl: noPromptAccessControl())
            check("SE ML-KEM-768 key created via init(accessControl: [.privateKeyUsage], WhenUnlockedThisDeviceOnly)", true)
        } catch {
            check("SE ML-KEM-768 key created via init(accessControl:)", false, "\(error)")
            throw error
        }
        let p256 = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: noPromptAccessControl())
        check("SE P-256 KeyAgreement key created with [.privateKeyUsage] (no presence prompt)", true)
        let keys = SEHybridKeys(mlkem: mlkem, p256: p256)
        check("ML-KEM-768 public key is 1184 bytes", keys.pkMlkem.count == 1184, "\(keys.pkMlkem.count)")
        check("P-256 public key is 65-byte SEC1 uncompressed", keys.pkP256.count == 65 && keys.pkP256.first == 0x04)
        try write(dir.appendingPathComponent("se-mlkem768.blob"), mlkem.dataRepresentation)
        try write(dir.appendingPathComponent("se-p256.blob"), p256.dataRepresentation)
        line("INFO  blob sizes: mlkem=\(mlkem.dataRepresentation.count) p256=\(p256.dataRepresentation.count) (opaque SE-wrapped blobs, temp dir only)")
        // public keys exported only for the Node interop step (production never reads pks from disk: H2)
        try write(dir.appendingPathComponent("pk-mlkem768.raw"), keys.pkMlkem)
        try write(dir.appendingPathComponent("pk-p256.x963"), keys.pkP256)

        var vaultIdBytes = Data(count: 16); _ = vaultIdBytes.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 16, $0.baseAddress!) }
        var vk = Data(count: 32); _ = vk.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 32, $0.baseAddress!) }
        let vaultId = hex(vaultIdBytes)
        let (wrap, dbg) = try wrapSEHybrid(vk: vk, keys: keys, vaultId: vaultId, epoch: 1)
        let pinned = Pinned(pkMlkemSha256: wrap.pkMlkemSha256!, pkP256Sha256: wrap.pkP256Sha256!, vkCommit: vkCommit(vk: vk, vaultId: vaultId, epoch: 1), vaultId: vaultId, epoch: 1)
        try write(dir.appendingPathComponent("wrap-se.json"), try json(wrap))
        try write(dir.appendingPathComponent("pinned.json"), try json(pinned))
        try write(dir.appendingPathComponent("vk-sha256.txt"), Data(hex(sha256(vk)).utf8))
        let same = try unwrapSEHybrid(wrap, keys: keys, pinned: pinned)
        check("phase1: in-process SE unwrap returns VK", same == vk)
        // KAT vector for the Node reference (TEST keys: deleted after this run; VK is random test data)
        struct KAT: Encodable { let label: String; let vaultId: String; let role: String; let epoch: UInt64; let ssMlkem: String; let ssEcdh: String; let pkMlkem: String; let pkP256: String; let transcriptSha256: String; let kek: String; let vk: String; let vkCommit: String; let wrap: SEHybridWrapFile }
        let kat = KAT(label: "TEST-ONLY: throwaway Secure Enclave keys created in-test, deleted after the run", vaultId: vaultId, role: "wrap-1", epoch: 1,
                      ssMlkem: dbg.ssMlkem.base64EncodedString(), ssEcdh: dbg.ssEcdh.base64EncodedString(), pkMlkem: keys.pkMlkem.base64EncodedString(), pkP256: keys.pkP256.base64EncodedString(),
                      transcriptSha256: dbg.transcriptSha256, kek: dbg.kek.base64EncodedString(), vk: vk.base64EncodedString(), vkCommit: pinned.vkCommit, wrap: wrap)
        try FileManager.default.createDirectory(at: evidence, withIntermediateDirectories: true)
        try json(kat).write(to: evidence.appendingPathComponent("se-kat-vector.json"))
        check("phase1: KAT vector written for the Node cross-check", true)

        // C3 design input: is an SE-resident ML-DSA-65 signing key usable here? (in memory, never persisted)
        do {
            let sk = try SecureEnclave.MLDSA65.PrivateKey(accessControl: noPromptAccessControl())
            let msg = Data("scripture-armor/vault/se-mldsa65-probe/v1".utf8)
            let sig = try sk.signature(for: msg)
            check("SE ML-DSA-65: generate (accessControl [.privateKeyUsage]) + sign + verify", sk.publicKey.isValidSignature(sig, for: msg), "sig=\(sig.count) B pk=\(sk.publicKey.rawRepresentation.count) B")
            struct MLDSAProbe: Encodable { let label: String; let message: String; let publicKey: String; let signature: String }
            try json(MLDSAProbe(label: "TEST-ONLY: throwaway SE ML-DSA-65 key, never persisted", message: msg.base64EncodedString(), publicKey: sk.publicKey.rawRepresentation.base64EncodedString(), signature: sig.base64EncodedString()))
                .write(to: evidence.appendingPathComponent("se-mldsa65-probe.json"))
        } catch { check("SE ML-DSA-65: generate + sign", false, "\(error)") }
    }

    @available(macOS 26.0, *)
    static func phase2(_ dir: URL, _ evidence: URL) throws {
        // PROCESS RESTART PERSISTENCE: reload both SE keys from their blobs in a new process
        let mlkem = try SecureEnclave.MLKEM768.PrivateKey(dataRepresentation: Data(contentsOf: dir.appendingPathComponent("se-mlkem768.blob")))
        let p256 = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: Data(contentsOf: dir.appendingPathComponent("se-p256.blob")))
        let keys = SEHybridKeys(mlkem: mlkem, p256: p256)
        check("phase2 (new process): SE ML-KEM-768 + P-256 keys reloaded from dataRepresentation blobs", true)
        let pinned = try JSONDecoder().decode(Pinned.self, from: Data(contentsOf: dir.appendingPathComponent("pinned.json")))
        let wrap = try JSONDecoder().decode(SEHybridWrapFile.self, from: Data(contentsOf: dir.appendingPathComponent("wrap-se.json")))
        let wantVk = try String(contentsOf: dir.appendingPathComponent("vk-sha256.txt"), encoding: .utf8)
        let vk = try unwrapSEHybrid(wrap, keys: keys, pinned: pinned)
        check("phase2: unwrap after process restart returns the same VK (sha256 match)", hex(sha256(vk)) == wantVk)

        func mutated(_ f: (inout SEHybridWrapFile) -> Void) -> SEHybridWrapFile { var w = wrap; f(&w); return w }
        func flipB64(_ s: String, at i: Int) -> String { var d = Data(base64Encoded: s)!; d[i] ^= 0x01; return d.base64EncodedString() }
        expectThrow("tamper: ML-KEM ciphertext bit flip refused", "aead-open-failed") { _ = try unwrapSEHybrid(mutated { $0.ctMlkem = flipB64($0.ctMlkem!, at: 100) }, keys: keys, pinned: pinned) }
        expectThrow("tamper: ephemeral P-256 point changed refused", "") { _ = try unwrapSEHybrid(mutated { $0.ephPub = flipB64($0.ephPub!, at: 40) }, keys: keys, pinned: pinned) }
        expectThrow("tamper: AEAD ciphertext bit flip refused", "aead-open-failed") { _ = try unwrapSEHybrid(mutated { $0.box.ct = flipB64($0.box.ct, at: 0) }, keys: keys, pinned: pinned) }
        expectThrow("tamper: commitment tag changed refused", "aead-open-failed") { _ = try unwrapSEHybrid(mutated { $0.box.com = flipB64($0.box.com, at: 3) }, keys: keys, pinned: pinned) }
        expectThrow("binding: epoch changed refused", "wrap-binding") { _ = try unwrapSEHybrid(mutated { $0.epoch = 2 }, keys: keys, pinned: pinned) }
        expectThrow("binding: role changed refused (transcript)", "aead-open-failed") { _ = try unwrapSEHybrid(mutated { $0.role = "wrap-2" }, keys: keys, pinned: pinned) }
        // downgrade: a P-256-only wrap (KEK from ECDH alone) must be refused before any crypto
        expectThrow("downgrade: P-256-only wrap (alg se-p256-v1, no ML-KEM) refused", "wrap-downgrade-refused") {
            _ = try unwrapSEHybrid(mutated { $0.alg = "se-p256-v1"; $0.kem = nil; $0.ctMlkem = nil }, keys: keys, pinned: pinned)
        }
        expectThrow("downgrade: kem field removed refused", "wrap-downgrade-refused") { _ = try unwrapSEHybrid(mutated { $0.kem = nil }, keys: keys, pinned: pinned) }
        // wrong keys: fresh SE keys (in memory only, never persisted)
        let other = SEHybridKeys(mlkem: try SecureEnclave.MLKEM768.PrivateKey(accessControl: noPromptAccessControl()), p256: try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: noPromptAccessControl()))
        let otherPinned = Pinned(pkMlkemSha256: hex(sha256(other.pkMlkem)), pkP256Sha256: hex(sha256(other.pkP256)), vkCommit: pinned.vkCommit, vaultId: pinned.vaultId, epoch: 1)
        expectThrow("wrong key: other SE keys (blobs swapped) refused by the pinned key hashes", "wrap-key-substitution") { _ = try unwrapSEHybrid(wrap, keys: other, pinned: pinned) }
        expectThrow("wrong key: other SE keys even with a matching pin cannot decrypt", "wrap-key-substitution") {
            _ = try unwrapSEHybrid(wrap, keys: other, pinned: otherPinned) // wrap names the original keys
        }
        expectThrow("wrong key: other SE keys, wrap re-labelled to them, cannot decrypt", "aead-open-failed") {
            _ = try unwrapSEHybrid(mutated { $0.pkMlkemSha256 = otherPinned.pkMlkemSha256; $0.pkP256Sha256 = otherPinned.pkP256Sha256 }, keys: other, pinned: otherPinned)
        }
        // H2 key substitution: attacker wraps ITS OWN VK' to OUR public keys (anyone can encapsulate)
        var evilVk = Data(count: 32); _ = evilVk.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 32, $0.baseAddress!) }
        let (evilWrap, _) = try wrapSEHybrid(vk: evilVk, keys: keys, vaultId: pinned.vaultId, epoch: 1)
        expectThrow("H2: attacker-chosen VK' wrapped to our SE public keys is refused by the pinned VK commitment", "vk-commitment-mismatch") { _ = try unwrapSEHybrid(evilWrap, keys: keys, pinned: pinned) }
        // H2: attacker swaps pinned public-key hashes in a file it controls -> handles still mismatch
        let forgedPin = Pinned(pkMlkemSha256: String(repeating: "0", count: 64), pkP256Sha256: pinned.pkP256Sha256, vkCommit: pinned.vkCommit, vaultId: pinned.vaultId, epoch: 1)
        expectThrow("H2: a pin that does not match the SE key handles is refused", "wrap-key-substitution") { _ = try unwrapSEHybrid(wrap, keys: keys, pinned: forgedPin) }

        // Node -> SE interop (wrap produced by vault/combiner.mjs to these SE public keys)
        let nodeWrapURL = dir.appendingPathComponent("node-wrap.json")
        struct NodeWrap: Decodable { let wrap: SEHybridWrapFile; let vkSha256: String; let vkCommit: String }
        struct InteropResult: Encodable { let ok: Bool; let vkSha256Matches: Bool; let detail: String; let label: String }
        if FileManager.default.fileExists(atPath: nodeWrapURL.path) {
            let nw = try JSONDecoder().decode(NodeWrap.self, from: Data(contentsOf: nodeWrapURL))
            let np = Pinned(pkMlkemSha256: pinned.pkMlkemSha256, pkP256Sha256: pinned.pkP256Sha256, vkCommit: nw.vkCommit, vaultId: nw.wrap.vaultId, epoch: nw.wrap.epoch)
            var result = InteropResult(ok: false, vkSha256Matches: false, detail: "", label: "TEST-ONLY throwaway keys")
            do {
                let got = try unwrapSEHybrid(nw.wrap, keys: keys, pinned: np)
                result = InteropResult(ok: true, vkSha256Matches: hex(sha256(got)) == nw.vkSha256, detail: "Node-made se-hybrid-v1 wrap opened by the Secure Enclave helper", label: "TEST-ONLY throwaway keys")
            } catch { result = InteropResult(ok: false, vkSha256Matches: false, detail: "\(error)", label: "TEST-ONLY throwaway keys") }
            check("interop: wrap created by Node (vault/combiner.mjs) opens with the SE keys", result.ok && result.vkSha256Matches, result.detail)
            try json(result).write(to: evidence.appendingPathComponent("se-node-interop-result.json"))
        } else {
            line("SKIP  interop: no node-wrap.json in \(dir.path)")
        }
        // timing (informational)
        let t0 = Date(); for _ in 0..<20 { _ = try unwrapSEHybrid(wrap, keys: keys, pinned: pinned) }
        line(String(format: "INFO  20 SE unwraps (ML-KEM decap + P-256 ECDH in SE) took %.1f ms (%.2f ms each)", Date().timeIntervalSince(t0) * 1000, Date().timeIntervalSince(t0) * 50))
    }
}
