# Local hybrid possession proof

`dock-proof` is a read-only owner-token command on the owner socket, audience `kingmaker.dock/1`. It never creates/loads/migrates an identity, returns private keys, or grants paid/fleet authority. It uses the daemon's already loaded identity. Absent/mistyped private KeyObjects fail closed.

Request fields: `cmd`, `owner_token`, `audience`, `challenge` (64 lowercase hex), `ephemeralX25519` (canonical base64 DER SPKI X25519), `kemCiphertext` (canonical base64 1088-byte ML-KEM-768 ciphertext).

Exact challenge transcript JSON order:
`{schema:'scripture-armor.dock-challenge/1',audience,challenge,ephemeralX25519,kemCiphertext}`.
`challengeHash=SHA256(transcript)`.
`proofKey=HKDF-SHA256(X25519Shared||MLKEMShared, challengeHash bytes, 'scripture-armor.dock-possession/1',32)`.
`possessionCommitment=HMAC-SHA256(proofKey,transcript)` as lowercase hex.

Response `{ok:true,doc,signatures:{ed25519,mldsa65}}`. Exact doc JSON order:
`schema,audience,challenge,issuedAt,expiresAt,algorithms,publicIdentity,challengeHash,possessionCommitment`.
Schema `scripture-armor.dock-proof/1`; epoch-ms expiry exactly issuedAt+60000.
Algorithms object order `ecdh,kem,signature,pqSignature`, values `X25519,ML-KEM-768,Ed25519,ML-DSA-65`.
PublicIdentity order `x25519,ed25519,mlkem768,mldsa65`: canonical base64 DER SPKIs derived from the daemon's actual private keys.
Both signatures cover UTF8(`scripture-armor.dock-proof/1\n` + JSON.stringify(doc)); signature bytes are canonical base64.

Consumer must independently pin public keys, check all key types, freshness, audience and one-time challenge, verify both signatures and the independently calculated commitment. Identity assertion alone is not enrollment. Paid entitlement/fleet capability must be separately authenticated; this endpoint issues neither. No trust-on-first-use or payment bypass.

This is local proof protocol glue over existing Node/OpenSSL primitives, not a claim of formal protocol validation, PQ hardware custody or complete compromise resistance. Requester channel is refused even with an owner token. Fixed purpose avoids generic arbitrary payload signing. Shared/proof Buffer copies are cleared best-effort; JS cannot guarantee heap erasure. Replays must be rejected by consumer challenge lifecycle.

## Verification (synthetic only)
21 provider/real-daemon/crypto/framing/package-closure tests pass. Independent consumer interop also passes, including replay and challenge substitution refusal:
```
ARMOR_DOCK_CONSUMER=/absolute/path/to/kingmaker/lib/armor-dock-provider.mjs node --test scripture-armor/test/dock-proof-interop.test.mjs
```
Interop is skipped when no consumer path is supplied; do not count that skip as verification. No production paid entitlement, installation or key enrollment is established by these tests.
