// Scripture Armor vault — se-hybrid-v1 Wrap-1 (macOS native tier), helper library.
//
// Mirrors vault/combiner.mjs + vault/primitives.mjs byte for byte (cross-checked by the KAT in
// vault/test/combiner.test.mjs). Hybrid KEM to TWO Secure Enclave keys:
//   SecureEnclave.MLKEM768 (FIPS 203) decapsulation key + SecureEnclave.P256.KeyAgreement key
//   T   = transcript("scripture-armor/vault/wrap/se-hybrid/v1", vaultId, role, u64(1), u64(epoch),
//                    "ML-KEM-768", "P-256", ct_mlkem, eph_pub(x963), pk_mlkem(raw), pk_p256(x963))
//   KEK = HKDF-SHA256(ss_mlkem || ss_ecdh_x, salt "scripture-armor/vault/kem-combiner/v1", info SHA-256(T))
//   VK sealed with the committing AEAD (AES-256-GCM + HMAC-SHA256 commitment), AAD = SHA-256(T).
//
// H2: public keys are ALWAYS taken from the SE key handles and compared with pinned hashes; a wrap
// file never supplies them. Only "se-hybrid-v1" is accepted (no P-256-only downgrade).
// H1 (design): in production this runs inside a signed, hardened-runtime helper; VK should not
// leave that process. This file is the crypto core only; the IPC/helper boundary is NOT built.
// STATUS: UNREVIEWED by a human cryptographer. Not production.
import Foundation
import CryptoKit

enum SEVaultError: Error, CustomStringConvertible {
    case format(String), downgrade(String), binding(String), substitution(String), aead, commitment
    var description: String {
        switch self {
        case .format(let s): return "se-hybrid-format: \(s)"
        case .downgrade(let s): return "wrap-downgrade-refused: \(s)"
        case .binding(let s): return "wrap-binding: \(s)"
        case .substitution(let s): return "wrap-key-substitution: \(s)"
        case .aead: return "aead-open-failed"
        case .commitment: return "vk-commitment-mismatch"
        }
    }
}

// MARK: transcript (typed, length-prefixed) — identical to primitives.mjs transcript()
enum TField { case str(String), bytes(Data), u64(UInt64) }
func transcript(_ label: String, _ fields: [TField]) -> Data {
    var out = Data()
    func push(_ type: UInt8, _ d: Data) {
        out.append(type)
        var len = UInt32(d.count).bigEndian
        out.append(Data(bytes: &len, count: 4))
        out.append(d)
    }
    push(0x02, Data(label.utf8))
    for f in fields {
        switch f {
        case .str(let s): push(0x02, Data(s.utf8))
        case .bytes(let b): push(0x01, b)
        case .u64(let n): var be = n.bigEndian; push(0x03, Data(bytes: &be, count: 8))
        }
    }
    return out
}
func sha256(_ d: Data) -> Data { Data(SHA256.hash(data: d)) }
func hex(_ d: Data) -> String { d.map { String(format: "%02x", $0) }.joined() }
func bytes(_ k: SymmetricKey) -> Data { k.withUnsafeBytes { Data($0) } }
func ctEqual(_ a: Data, _ b: Data) -> Bool {
    guard a.count == b.count else { return false }
    var acc: UInt8 = 0
    for i in 0..<a.count { acc |= a[a.startIndex + i] ^ b[b.startIndex + i] }
    return acc == 0
}

// MARK: committing AEAD — identical to primitives.mjs sealCommitted/openCommitted (aes-256-gcm)
struct Box: Codable { var alg: String; var nonce: String; var ct: String; var tag: String; var com: String }
private func splitKeys(_ key: Data, alg: String) -> (SymmetricKey, SymmetricKey) {
    let info = sha256(transcript("scripture-armor/vault/aead-split/v1", [.str(alg)]))
    let k = bytes(HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: key), salt: Data(), info: info, outputByteCount: 64))
    return (SymmetricKey(data: k.prefix(32)), SymmetricKey(data: k.suffix(32)))
}
private func commitTag(_ comKey: SymmetricKey, alg: String, nonce: Data, aad: Data, tag: Data) -> Data {
    Data(HMAC<SHA256>.authenticationCode(for: transcript("scripture-armor/vault/aead-commit/v1", [.str(alg), .bytes(nonce), .bytes(sha256(aad)), .bytes(tag)]), using: comKey))
}
func sealCommitted(key: Data, aad: Data, plaintext: Data) throws -> Box {
    let alg = "aes-256-gcm"
    let (enc, com) = splitKeys(key, alg: alg)
    let nonce = AES.GCM.Nonce()
    let sealed = try AES.GCM.seal(plaintext, using: enc, nonce: nonce, authenticating: aad)
    let n = Data(nonce)
    return Box(alg: alg, nonce: n.base64EncodedString(), ct: sealed.ciphertext.base64EncodedString(), tag: sealed.tag.base64EncodedString(),
               com: commitTag(com, alg: alg, nonce: n, aad: aad, tag: sealed.tag).base64EncodedString())
}
func openCommitted(key: Data, aad: Data, box: Box) throws -> Data {
    guard box.alg == "aes-256-gcm", let n = Data(base64Encoded: box.nonce), let ct = Data(base64Encoded: box.ct),
          let tag = Data(base64Encoded: box.tag), let c = Data(base64Encoded: box.com), n.count == 12, tag.count == 16 else { throw SEVaultError.aead }
    let (enc, com) = splitKeys(key, alg: box.alg)
    guard ctEqual(commitTag(com, alg: box.alg, nonce: n, aad: aad, tag: tag), c) else { throw SEVaultError.aead }
    do { return try AES.GCM.open(AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: n), ciphertext: ct, tag: tag), using: enc, authenticating: aad) }
    catch { throw SEVaultError.aead }
}

// MARK: se-hybrid-v1
struct SEHybridWrapFile: Codable {
    var format: String; var alg: String; var role: String; var vaultId: String; var epoch: UInt64
    var kem: String?; var curve: String?; var ctMlkem: String?; var ephPub: String?
    var pkMlkemSha256: String?; var pkP256Sha256: String?; var box: Box
}
struct Pinned: Codable { var pkMlkemSha256: String; var pkP256Sha256: String; var vkCommit: String; var vaultId: String; var epoch: UInt64 }

func seHybridTranscript(vaultId: String, role: String, epoch: UInt64, ctMlkem: Data, ephPub: Data, pkMlkem: Data, pkP256: Data) throws -> Data {
    guard vaultId.count == 32, vaultId.allSatisfy({ "0123456789abcdef".contains($0) }) else { throw SEVaultError.format("vaultId") }
    guard ctMlkem.count == 1088 else { throw SEVaultError.format("ct_mlkem must be 1088 bytes") }
    guard pkMlkem.count == 1184 else { throw SEVaultError.format("pk_mlkem must be 1184 bytes") }
    for (name, p) in [("eph_pub", ephPub), ("pk_p256", pkP256)] where p.count != 65 || p.first != 0x04 { throw SEVaultError.format("\(name) must be SEC1 uncompressed (65 bytes)") }
    return transcript("scripture-armor/vault/wrap/se-hybrid/v1", [.str(vaultId), .str(role), .u64(1), .u64(epoch), .str("ML-KEM-768"), .str("P-256"),
                                                                   .bytes(ctMlkem), .bytes(ephPub), .bytes(pkMlkem), .bytes(pkP256)])
}
func seHybridKek(ssMlkem: Data, ssEcdh: Data, t: Data) -> Data {
    bytes(HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: ssMlkem + ssEcdh), salt: Data("scripture-armor/vault/kem-combiner/v1".utf8), info: sha256(t), outputByteCount: 32))
}
func vkCommit(vk: Data, vaultId: String, epoch: UInt64) -> String {
    hex(Data(HMAC<SHA256>.authenticationCode(for: transcript("scripture-armor/vault/vk-commit/v1", [.str(vaultId), .u64(epoch)]), using: SymmetricKey(data: vk))))
}

/// The two SE keys behind Wrap-1. Public keys come from the handles only.
@available(macOS 26.0, *)
struct SEHybridKeys {
    let mlkem: SecureEnclave.MLKEM768.PrivateKey
    let p256: SecureEnclave.P256.KeyAgreement.PrivateKey
    var pkMlkem: Data { mlkem.publicKey.rawRepresentation }
    var pkP256: Data { p256.publicKey.x963Representation }
}

struct WrapDebug { var ssMlkem: Data; var ssEcdh: Data; var kek: Data; var transcriptSha256: String }

/// Encapsulation side: wrap VK to the SE keys' PUBLIC halves (no SE operation needed).
@available(macOS 26.0, *)
func wrapSEHybrid(vk: Data, keys: SEHybridKeys, vaultId: String, epoch: UInt64, role: String = "wrap-1") throws -> (SEHybridWrapFile, WrapDebug) {
    let enc = try keys.mlkem.publicKey.encapsulate()
    let eph = P256.KeyAgreement.PrivateKey()
    let ss = try eph.sharedSecretFromKeyAgreement(with: keys.p256.publicKey)
    let ssEcdh = ss.withUnsafeBytes { Data($0) }
    let ssMlkem = bytes(enc.sharedSecret)
    let ephPub = eph.publicKey.x963Representation
    let t = try seHybridTranscript(vaultId: vaultId, role: role, epoch: epoch, ctMlkem: enc.encapsulated, ephPub: ephPub, pkMlkem: keys.pkMlkem, pkP256: keys.pkP256)
    let kek = seHybridKek(ssMlkem: ssMlkem, ssEcdh: ssEcdh, t: t)
    let box = try sealCommitted(key: kek, aad: sha256(t), plaintext: vk)
    let w = SEHybridWrapFile(format: "scripture-armor.vault-wrap/1", alg: "se-hybrid-v1", role: role, vaultId: vaultId, epoch: epoch, kem: "ML-KEM-768", curve: "P-256",
                             ctMlkem: enc.encapsulated.base64EncodedString(), ephPub: ephPub.base64EncodedString(),
                             pkMlkemSha256: hex(sha256(keys.pkMlkem)), pkP256Sha256: hex(sha256(keys.pkP256)), box: box)
    return (w, WrapDebug(ssMlkem: ssMlkem, ssEcdh: ssEcdh, kek: kek, transcriptSha256: hex(sha256(t))))
}

/// Decapsulation side: requires the SE (both keys), pinned key hashes and the pinned VK commitment.
@available(macOS 26.0, *)
func unwrapSEHybrid(_ w: SEHybridWrapFile, keys: SEHybridKeys, pinned: Pinned) throws -> Data {
    guard w.format == "scripture-armor.vault-wrap/1" else { throw SEVaultError.format("format") }
    guard w.alg == "se-hybrid-v1", w.kem == "ML-KEM-768", w.curve == "P-256", let ctB = w.ctMlkem, let ephB = w.ephPub else {
        throw SEVaultError.downgrade("only se-hybrid-v1 (ML-KEM-768 + P-256) is accepted; got \(w.alg)")
    }
    guard w.vaultId == pinned.vaultId, w.epoch == pinned.epoch else { throw SEVaultError.binding("vault id / epoch") }
    guard hex(sha256(keys.pkMlkem)) == pinned.pkMlkemSha256, hex(sha256(keys.pkP256)) == pinned.pkP256Sha256 else {
        throw SEVaultError.substitution("SE key handles do not match the pinned public-key hashes")
    }
    guard w.pkMlkemSha256 == pinned.pkMlkemSha256, w.pkP256Sha256 == pinned.pkP256Sha256 else { throw SEVaultError.substitution("wrap names different keys") }
    guard let ct = Data(base64Encoded: ctB), let eph = Data(base64Encoded: ephB) else { throw SEVaultError.format("base64") }
    let t = try seHybridTranscript(vaultId: w.vaultId, role: w.role, epoch: w.epoch, ctMlkem: ct, ephPub: eph, pkMlkem: keys.pkMlkem, pkP256: keys.pkP256)
    let ssMlkem = bytes(try keys.mlkem.decapsulate(ct))
    let ephKey: P256.KeyAgreement.PublicKey
    do { ephKey = try P256.KeyAgreement.PublicKey(x963Representation: eph) } catch { throw SEVaultError.format("eph_pub not a valid P-256 point") }
    let ssEcdh = try keys.p256.sharedSecretFromKeyAgreement(with: ephKey).withUnsafeBytes { Data($0) }
    let vk = try openCommitted(key: seHybridKek(ssMlkem: ssMlkem, ssEcdh: ssEcdh, t: t), aad: sha256(t), box: w.box)
    guard vkCommit(vk: vk, vaultId: w.vaultId, epoch: w.epoch) == pinned.vkCommit else { throw SEVaultError.commitment }
    return vk
}
