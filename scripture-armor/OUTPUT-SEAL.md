# Generated-output sealing boundary

Owner socket command `seal-output` uses existing v4 hybrid file encryption. No paths, execution, private key return, plaintext fallback or granting rights. Daemon identity already loaded; this endpoint does not migrate it. Consumer must independently authorize each operation by a current signed paid or explicit fleet-benefit grant. Owner socket authentication is not paid entitlement. Free/BYO provider policy is separate.

Request: `{cmd,owner_token,audience:'kingmaker.output/1',challenge,language,plaintext,recipient}`. Challenge64 lowercase hex; language1–64 `[A-Za-z0-9_.+-]`; plaintext canonical base64,0–262144decoded bytes; recipient ordered SPKIs `x25519,ed25519,mlkem768,mldsa65`, canonical base64 with exact algorithm types.

Response `{ok:true,package,receipt,signatures:{ed25519,mldsa65}}`.
Receipt exact JSON order: `schema,audience,challenge,issuedAt,expiresAt,language,inputHash,packageHash,recipientHash,providerIdentity`.
Schema `scripture-armor.output-receipt/1`, timestamps epochms with60second expiry. Hashes lowercaseSHA256: input rawbytes; package UTF8; recipient JSON.stringify(canonical ordered SPKIs). ProviderIdentity same ordered4 publicSPKIs derived from actual privateKeyObjects.
Dual signatures cover UTF8(`scripture-armor.output-receipt/1\n`+JSON.stringify(receipt)). Consumer must verify independent provider pins, challenge freshness/singleuse, both signatures and all hashes/language/recipient plus current operation authorization.

Receipt is local evidence, NOT an entitlement, provenance registration or permission to decrypt. Existing daemon issuance/return-match registration and owner-approved release are separate. Raw inputHash can permit guessing low-entropy plaintext; do not publish receipt with ciphertext by default. v4 package keeps its existing keyed commitment, not this raw hash.

No deployed migration, production grant verification, hardware custody or formal protocol proof is implied. Synthetic tests verify actual hybrid encryption, dual signatures, authenticated socket access and byte-exact decrypt.

## Synthetic validation
13 targeted provider/socket/dock/package tests pass. Independent actual-socket test passes using consumer `requestStandaloneArmorSeal`: encrypt via daemon, verify receipt independently, decrypt with separate synthetic recipient, byte equality; replay/tamper refused. Run with explicit `ARMOR_OUTPUT_CONSUMER=/absolute/path/to/kingmaker/lib/armor-output-provider.mjs node --test scripture-armor/test/output-seal-interop.test.mjs`; omitted consumer path skips interoperability, not a pass. This raw transport test does not establish production paid/fleet authorization.
