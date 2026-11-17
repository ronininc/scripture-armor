// Security review 2026-11-17: cross-implementation interop, node:crypto (OpenSSL 3.6) <-> Apple CryptoKit.
// Build (unsigned, local only):  swiftc -O -o <out>/ck-interop test/security/cryptokit-interop.swift
// Run:  ck-interop <node-cases.json> <swift-out.json>
// Reads cases produced by cryptokit-interop.mjs (Node side), checks them with CryptoKit, and writes
// CryptoKit-produced cases for Node to check. Software keys only; no Keychain, no Secure Enclave.
import CryptoKit
import Foundation

struct Fail: Error { let m: String }
func d(_ s: String) throws -> Data { guard let x = Data(base64Encoded: s) else { throw Fail(m: "b64") }; return x }
func b(_ x: Data) -> String { x.base64EncodedString() }
func raw(_ k: SymmetricKey) -> Data { k.withUnsafeBytes { Data($0) } }

var pass = 0, fail = 0
var lines: [String] = []
func check(_ name: String, _ ok: Bool, _ detail: String = "") {
    if ok { pass += 1 } else { fail += 1 }
    let l = "\(ok ? "PASS" : "FAIL")  \(name)\(detail.isEmpty ? "" : " — \(detail)")"
    lines.append(l); print(l)
}

let args = CommandLine.arguments
let input = try JSONSerialization.jsonObject(with: Data(contentsOf: URL(fileURLWithPath: args[1]))) as! [String: Any]
var out: [String: Any] = [:]

// ---- X25519: node priv/pub pairs -> CryptoKit computes the same shared secret
for (i, c) in (input["x25519"] as! [[String: String]]).enumerated() {
    let a = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: d(c["aPriv"]!))
    let bp = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: d(c["bPub"]!))
    let s = try a.sharedSecretFromKeyAgreement(with: bp).withUnsafeBytes { Data($0) }
    check("x25519 node-shared == cryptokit-shared #\(i)", s == (try d(c["shared"]!)))
}
// ---- Ed25519: node signature -> CryptoKit verifies; tampered message refused
for (i, c) in (input["ed25519"] as! [[String: String]]).enumerated() {
    let pk = try Curve25519.Signing.PublicKey(rawRepresentation: d(c["pub"]!))
    let m = try d(c["msg"]!), sig = try d(c["sig"]!)
    var mt = m; mt.append(0x00)
    check("ed25519 node-sig verifies in CryptoKit #\(i)", pk.isValidSignature(sig, for: m))
    check("ed25519 node-sig refused on altered msg #\(i)", !pk.isValidSignature(sig, for: mt))
}
// ---- ChaCha20-Poly1305: node seal -> CryptoKit open; tamper refused
for (i, c) in (input["chacha"] as! [[String: String]]).enumerated() {
    let key = SymmetricKey(data: try d(c["key"]!))
    let box = try ChaChaPoly.SealedBox(nonce: ChaChaPoly.Nonce(data: d(c["nonce"]!)), ciphertext: d(c["ct"]!), tag: d(c["tag"]!))
    let aad = try d(c["aad"]!)
    let pt = try? ChaChaPoly.open(box, using: key, authenticating: aad)
    check("chacha20-poly1305 node-seal opens in CryptoKit #\(i)", pt == (try d(c["pt"]!)))
    var ct = try d(c["ct"]!); if !ct.isEmpty { ct[0] ^= 1 }
    let bad = try ChaChaPoly.SealedBox(nonce: ChaChaPoly.Nonce(data: d(c["nonce"]!)), ciphertext: ct, tag: d(c["tag"]!))
    check("chacha20-poly1305 tampered ct refused by CryptoKit #\(i)", (try? ChaChaPoly.open(bad, using: key, authenticating: aad)) == nil)
}
// ---- HKDF-SHA256
for (i, c) in (input["hkdf"] as! [[String: Any]]).enumerated() {
    let k = HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: try d(c["ikm"] as! String)), salt: try d(c["salt"] as! String), info: try d(c["info"] as! String), outputByteCount: c["len"] as! Int)
    check("hkdf-sha256 node == cryptokit #\(i)", raw(k) == (try d(c["okm"] as! String)))
}
// ---- ML-KEM-768: node ek -> CryptoKit encapsulates (node decapsulates later); node (ct,K) -> CryptoKit decap from seed
var kemOut: [[String: String]] = []
for (i, c) in (input["mlkem"] as! [[String: String]]).enumerated() {
    let pk = try MLKEM768.PublicKey(rawRepresentation: d(c["ek"]!))
    let enc = try pk.encapsulate()
    kemOut.append(["ct": b(enc.encapsulated), "K": b(raw(enc.sharedSecret)), "ref": c["ref"]!])
    // decapsulate a node-made ct using a key reconstructed from the node seed (d||z)
    let sk = try MLKEM768.PrivateKey(seedRepresentation: d(c["seed"]!), publicKey: pk)
    let K = try raw(sk.decapsulate(d(c["nodeCt"]!)))
    check("ml-kem-768 node-encap decapsulates in CryptoKit (seed import) #\(i)", K == (try d(c["nodeK"]!)))
    var ct = try d(c["nodeCt"]!); ct[5] ^= 0x10
    let Kbad = try raw(sk.decapsulate(ct))
    check("ml-kem-768 modified ct -> implicit rejection (different K, no error) #\(i)", Kbad != (try d(c["nodeK"]!)) && Kbad.count == 32)
}
out["mlkem"] = kemOut
// CryptoKit-generated ML-KEM key: node encapsulates to it (round 2 handled by node side reading ckKem)
var ckKem: [[String: String]] = []
for _ in 0..<3 {
    let sk = try MLKEM768.PrivateKey()
    ckKem.append(["ek": b(sk.publicKey.rawRepresentation), "seed": b(sk.seedRepresentation)])
}
out["ckKem"] = ckKem
// ---- ML-DSA-65: node signature (empty context, as Armor) -> CryptoKit verifies; CryptoKit signs -> node verifies
for (i, c) in (input["mldsa"] as! [[String: String]]).enumerated() {
    let pk = try MLDSA65.PublicKey(rawRepresentation: d(c["pub"]!))
    let m = try d(c["msg"]!)
    check("ml-dsa-65 node-sig verifies in CryptoKit #\(i)", pk.isValidSignature(try d(c["sig"]!), for: m))
    var sig = try d(c["sig"]!); sig[100] ^= 1
    check("ml-dsa-65 altered node-sig refused by CryptoKit #\(i)", !pk.isValidSignature(sig, for: m))
}
var dsaOut: [[String: String]] = []
for i in 0..<3 {
    let sk = try MLDSA65.PrivateKey()
    let m = Data("cryptokit-mldsa-\(i)".utf8)
    dsaOut.append(["pub": b(sk.publicKey.rawRepresentation), "msg": b(m), "sig": b(try sk.signature(for: m)), "seed": b(sk.seedRepresentation)])
}
out["mldsa"] = dsaOut
// ---- Armor v4 file-key unseal re-implemented independently in CryptoKit (armor.mjs unsealFileKey):
//   wrapKey = HKDF-SHA256(ikm = X25519(sealPriv, eph) || ML-KEM.Decap(kemPriv, kem_ct), salt = eph_pub || kem_ct,
//                         info = "scripture-wrap/file-key/v2", 32); fileKey = ChaCha20-Poly1305.open(wrapKey, key_nonce, key_ct)
//   payload  = ChaCha20-Poly1305.open(fileKey, file_nonce, body)  (no AAD)
for (i, c) in (input["armorV4"] as! [[String: String]]).enumerated() {
    let seal = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: d(c["sealPriv"]!))
    let kemPk = try MLKEM768.PublicKey(rawRepresentation: d(c["kemPub"]!))
    let kem = try MLKEM768.PrivateKey(seedRepresentation: d(c["kemSeed"]!), publicKey: kemPk)
    let ephPub = try d(c["ephPub"]!), kemCt = try d(c["kemCt"]!)
    let x = try seal.sharedSecretFromKeyAgreement(with: Curve25519.KeyAgreement.PublicKey(rawRepresentation: ephPub)).withUnsafeBytes { Data($0) }
    let k = try raw(kem.decapsulate(kemCt))
    let wrapKey = HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: x + k), salt: ephPub + kemCt, info: Data("scripture-wrap/file-key/v2".utf8), outputByteCount: 32)
    let keyBlob = try d(c["keyCt"]!)
    let fileKey = try ChaChaPoly.open(ChaChaPoly.SealedBox(nonce: ChaChaPoly.Nonce(data: d(c["keyNonce"]!)), ciphertext: keyBlob.prefix(keyBlob.count - 16), tag: keyBlob.suffix(16)), using: wrapKey)
    let payload = try d(c["payload"]!)
    let pt = try ChaChaPoly.open(ChaChaPoly.SealedBox(nonce: ChaChaPoly.Nonce(data: d(c["fileNonce"]!)), ciphertext: payload.prefix(payload.count - 16), tag: payload.suffix(16)), using: SymmetricKey(data: fileKey))
    check("armor v4 package (sealPlaintext) opened by an independent CryptoKit implementation #\(i)", pt == (try d(c["plaintext"]!)))
}
out["summary"] = ["pass": pass, "fail": fail, "os": ProcessInfo.processInfo.operatingSystemVersionString]
out["lines"] = lines
try JSONSerialization.data(withJSONObject: out, options: [.prettyPrinted, .sortedKeys]).write(to: URL(fileURLWithPath: args[2]))
print("CRYPTOKIT pass=\(pass) fail=\(fail)")
exit(fail == 0 ? 0 : 1)
