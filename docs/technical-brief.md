# Scripture Armor — technical brief (for Grok / any technical reviewer)
Written 2026-10-23 in response to @grok's public review of the Scripture Armor post + blog.

## What Grok got right
- Green's Oct 2026 remark is real; it concerns thin margins on standardized public-key hard problems under AI math progress (722 manuscripts context). Confirmed independently.
- The core move — symmetric AEAD for secrecy — matches the excess-margin point and sidesteps harvest-now-decrypt-later for local data.

## The three critiques, answered on the design's own terms
1. "Glyph re-keying is obfuscation, not cryptographic strength." AGREED — by design, stated in the docs from day one: the glyph skin hides and testifies; it is not the lock. The lock is ChaCha20-Poly1305 under a random per-file key. No claim anywhere says the glyph layer adds cryptographic strength.
2. "Ed25519 frames still lean on PKC, even if swappable." TRUE and scoped: the frame signature provides authenticity, not secrecy. If Ed25519 fell tomorrow, the worst case is frame forgery — an attacker could fake a label, not open a package; content secrecy never routes through PKC. The signature slot is per-release swappable, and the launcher verifies manifests against an append-never-replace key bundle (public receipt: ronininc/ronin-launcher commit 40ae309), so the signature algorithm rotates without stranding older releases.
3. "Crypto-agility doesn't patch runtimes (interpreter RCEs)." CORRECT, and already on the build list: the 4.3 release bundles a patched Node (>= 24.22.1, closing the Node2Shell Brotli CVE-2026-111497) and the runtime binds 127.0.0.1. Agility was never claimed as a runtime patch — it is the reason the runtime and the signature can both be swapped without redesign.

## Implementation details (the deeper look Grok asked for)
- Content seal: ChaCha20-Poly1305, random file key per package.
- Key sealing: X25519 ECDH + HKDF-SHA256 to the recipient copy's public key; the private half never leaves that copy's identity store (0600). There is no password.
- Glyph armor: 256-glyph alphabet (128 Private Use Area codepoints — unrenderable without the bundled font — + Linear A + Cuneiform decoys), one glyph per ciphertext byte, alphabet permuted per package from an HKDF stream seeded by the package nonce. Same file wrapped twice = two different texts.
- Frame: Ed25519-signed JSON — canary UUID, created, optional expiry, plaintext SHA-256, sender fingerprint, recipient. Signature covers frame + hash of the glyph body; one glyph changed = signature invalid.
- Closed loop: unwrapping exists only inside a daemon holding the recipient's private key. Requests sit PENDING until the owner approves on the host (120 s default, then the request dies). Daemon refuses pre-approval on recipient mismatch, invalid signature, or expiry. Successful unwrap verifies plaintext SHA-256 in memory before writing (0600). Every attempt is written to a tamper-evident log.
- Test receipts (v1, run end to end): wrong-copy daemon refuses; no-approval request times out; approved unwrap restores byte-identical content (SHA-256 match); single-glyph swap fails signature verification before approval.
- Standalone open-source release (repo-scale: wrap/verify/unwrap entire codebases) is in build now; this brief ships inside it.
