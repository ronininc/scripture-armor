// se-foreign-reader: a SEPARATE binary (different code hash, same user, also ad-hoc signed) that is
// handed the SE key blobs written by se-vault-test. Measures review M4 / threat (D): does holding
// a Secure Enclave dataRepresentation blob let another program use the key when the key carries
// no user-presence access control? Prints MEASURED lines; never writes anything.
import Foundation
import CryptoKit

@main
struct SEForeignReader {
    static func main() {
        let dir = URL(fileURLWithPath: CommandLine.arguments[1])
        guard #available(macOS 26.0, *) else { print("macOS 26 required"); exit(3) }
        do {
            let mlkem = try SecureEnclave.MLKEM768.PrivateKey(dataRepresentation: Data(contentsOf: dir.appendingPathComponent("se-mlkem768.blob")))
            let p256 = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: Data(contentsOf: dir.appendingPathComponent("se-p256.blob")))
            let pinned = try JSONDecoder().decode(Pinned.self, from: Data(contentsOf: dir.appendingPathComponent("pinned.json")))
            let wrap = try JSONDecoder().decode(SEHybridWrapFile.self, from: Data(contentsOf: dir.appendingPathComponent("wrap-se.json")))
            let vk = try unwrapSEHybrid(wrap, keys: SEHybridKeys(mlkem: mlkem, p256: p256), pinned: pinned)
            let want = try String(contentsOf: dir.appendingPathComponent("vk-sha256.txt"), encoding: .utf8)
            print("MEASURED foreign-binary-can-use-SE-blobs=\(hex(sha256(vk)) == want) (keys created with [.privateKeyUsage] only, no presence) — a same-user process holding the blobs CAN unwrap VK")
        } catch {
            print("MEASURED foreign-binary-can-use-SE-blobs=false error=\(error)")
        }
    }
}
