# Scripture Armor Android companion

Installable Pixel companion for Scripture Armor. The phone keeps a separate live HTTPS session to each paired Mac on the local LAN or the private Headscale/Tailscale mesh (for example a Mac Studio and a MacBook Pro at the same time), shows connection health side by side, and can target either Mac or both. Pairing works over Wi-Fi or cellular/eSIM when the Mac is reachable on RFC1918 LAN or `100.64.0.0/10`.

## Check files on the phone

**CHECK FILES** looks for security flaws in files you pick on the phone. It needs no Mac, no internet and no other app.

- **Everything ships in the app.** The engine is the QuickJS virtual machine, compiled in from the source in `app/src/main/cpp`, and the app carries its own copy of the tools.
- **The sealed box.** The engine runs in an Android isolated process: its own user ID, no permissions, no internet, no access to the app's or the phone's files. It gets one pipe in and one pipe out, runs one check, and ends itself. The parts of QuickJS that open files, sockets or programs are not in this repository. It refuses to run outside that process.
- It runs Armor's tools. It is not a Linux virtual machine and cannot start other programs.
- **Get the tools from** this app, the repo (this GitHub repository) or a paired Mac. All three are the same file, `scripture-armor/mobile/mobile-tools.js`, so newer tools can be streamed without a new app. If a source cannot be reached, the app uses another copy and tells you.
- For the repo, the app pins one version. Every copy is checked against its list (SHA-256), and streamed tools are kept in memory only. The list comes from the same place as the tools, so the check catches damage and mix-ups; it is not a signature.
- 271 of the 274 tools run on the phone, and tests hold the app's own engine to exactly the Mac's answers on the same files. Ghidra, the sandbox execution pass and format inspection (archives and documents) stay on the Mac.
- Up to 50 files and 8 MB at a time. The files stay on the phone. The report leaves it only if you share it.

After changing any reading tool, rebuild the pack and commit it: `node android/companion/tools/build-mobile-tools.mjs`. CI refuses a stale one.

## What the app keeps

Everything the app saves is sealed, with no setting to turn that off: paired Macs and their sign-in cookies, field photos, and your choice of tool source. The key is made on the phone and held by Android's own key store, so the app itself cannot read it out. If something cannot be sealed, it is not saved, and the app says so. Records an older version saved in the clear are sealed on first launch and the open copy is removed. Photos are taken in memory and sealed before they are written.

If the phone loses its key, saved pairings cannot be recovered. The app says so and offers to erase them. File checks work either way.

## Pairing

**With Scripture Armor on the Mac:** open its PHONES page, press TURN ON, then GET A CODE. On the phone, open MACS and type the address and the code. Agree to the certificate only if the SHA-256 number matches the one on the Mac. Armor answers the phone itself (`scripture-armor/phone-node.mjs`); no other Ronin app has to run. Photos and pairings are sealed to that Mac's Armor identity. If Kingmaker is already using the ports, pair through Kingmaker instead.

**With Kingmaker:** its companion (`lib/phone-companion.mjs`) uses the same ports.

Both serve:

- HTTP setup on port `3090`: Ronin Local CA (`/ronin-ca.pem`; Kingmaker also `/ronin-ca.cer` and `/ronin-ca.mobileconfig`)
- HTTPS app on port `3091`: QR token pairing (`/?pair=`), six-digit `/pair-code`, `/family`, `/field/upload`, `/arsenal/boxed`, `/arsenal/run`

The app allows private RFC1918 LAN, loopback/link-local, `.local` names, and the private Headscale/Tailscale mesh (`100.64.0.0/10`, Tailscale IPv6 ULA `fd7a:115c:a1e0::/48`, and `.ts.net` MagicDNS). Other public addresses are refused. The one exception is streaming tools from the repo, which downloads from `api.github.com` and `raw.githubusercontent.com` only.

## Human gate

Boxed analyzers run only after the owner checks the manual-intake confirmation on the phone. The request then carries `arsenalConfirm: RUN_ARSENAL_PASS`, `humanIntake: manual`, and `intakeSource: mobile-manual`. Intake and injection also carry Now routing metadata: `source: ronin-os-android-companion`, `transport: lan|headscale-mesh`, `studioStack`, optional `orosoluCrmRef` / `homeNode` / `localStack`, and `deferred: false` so `ronin-crm` stays deferred. Each targeted Mac runs locally; a Mac never opens external egress to drive another Mac.

## Build

```bash
cd android/companion
scripts/build-apk.sh
```

Libraries come from any copy of Maven Central that answers. To use your own: `RONIN_MAVEN=https://your.mirror/maven2 scripts/build-apk.sh`.

The debug APK is `app/build/outputs/apk/debug/app-debug.apk`. It is a CI/test artifact, not an upgrade or release-signed installer. GitHub Actions does not overwrite the existing public stable download with a debug build.

### Private owner release

Use the already-held Android release identity for this package; do not create a new identity to disguise a signer mismatch. Build from the reviewed source, using JDK 17, the pinned Android SDK/NDK/CMake versions in `app/build.gradle.kts`, and the checked-in Gradle wrapper:

```bash
./gradlew --no-daemon :app:testDebugUnitTest :app:assembleRelease
```

`app/build/outputs/apk/release/app-release-unsigned.apk` is unsigned. The Android CI job also creates a short-lived generic unsigned release artifact with the exact checkout tree, head commit, and APK SHA-256. It does not contain any owner identity or personal configuration and must not be treated as an installer. Verify its source tree and checksum before signing. The owner signing script takes that exact path and writes a new APK to an explicitly chosen private destination. Supply `ARMOR_ANDROID_KEYSTORE` (the existing owner-only keystore path), `ARMOR_ANDROID_KEY_ALIAS`, `ARMOR_ANDROID_CERT_SHA256` (the expected existing certificate fingerprint from an independently verified installed or released APK), and `ARMOR_ANDROID_STORE_PASSWORD` in the environment. If its key password differs, also supply `ARMOR_ANDROID_KEY_PASSWORD`. Never put passwords, keys, pairing tokens or owner-specific configuration in the repository.

```bash
scripts/sign-owner-release-apk.sh /absolute/private/path/scripture-armor-companion.apk
```

The script refuses missing identity material, an APK with the debug flag or wrong package/version, a debug certificate, a certificate different from the pinned owner fingerprint, invalid signatures, or an existing destination file. It preserves normal QR pairing. Deliver the signed APK privately only after Android install/upgrade and pairing checks. If the installed app uses an incompatible signing certificate, do not uninstall it or lose its pairing; obtain the actual existing signer or plan a separately approved migration.

### Android cryptographic boundary (1.4.5)

The Android companion does **not** currently implement the desktop Armor v4 post-quantum
envelope protocol. Keep these protections distinct:

- **On-device records:** PhoneVault uses a 256-bit AES/GCM key held by AndroidKeyStore,
  provider-generated per-record nonce, authenticated record name, and atomic storage.
  Pairing metadata/session cookies, tool-source preference, and field photos are sealed
  locally. An unavailable/unreadable vault does not fall back to plaintext. This is not a
  claim that every device provides hardware-backed storage; security level is device-specific.
- **Paired Mac traffic:** NodeClient uses owner-confirmed local CA/X.509 TLS on local/private
  mesh and authenticated session cookies. No hybrid PQ TLS negotiation is verified here.
- **File checks:** Native Android's isolated QuickJS engine is a read-only scan sandbox,
  not a PQ encryption implementation. The report share action is an explicit Android
  share chooser; it does not generate an Armor v4 `.scripture` package.
- **Desktop interoperability gap:** desktop Armor v4 uses X25519 + ML-KEM-768 hybrid key
  establishment, HKDF-SHA256, ChaCha20-Poly1305, and dual Ed25519 + ML-DSA-65 signatures.
  The current Android companion has no corresponding recipient identity, frame parser,
  import/export or dual-signature validation. Do not treat local AES/GCM or TLS as that protocol.
  Desktop credential migration seals self-recipient packages and verifies them there; the
  companion does not currently import the desktop credential vault.

The interoperability gate is a maintained standard provider, versioned envelope compatibility,
FIPS 203/204 known-answer tests, both-way Mac/Android round trips, signature/ciphertext tamper
and downgrade rejection, explicit approved enrollment, and a device-specific key-protection
test. The Android 17/KeyMint 5 ML-DSA hardware capability and hybrid APK signature scheme are
separate and do not establish data-plane PQC by themselves. No new keys or cipher
implementation are introduced in this UI release.

Official algorithm references: [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final),
[NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final).
Android platform: [KeyGenParameterSpec](https://developer.android.com/reference/android/security/keystore/KeyGenParameterSpec),
[Android 17 features](https://developer.android.com/about/versions/17/features).

### Secure files (1.4.6 candidate)

The top menu opens a separate **Secure files** surface. Scanning and pairing are
unchanged. Nothing activates automatically: the owner must choose Activate and
confirm; a four-key v4-capable identity is encoded and written to the existing
PhoneVault's nonexportable AndroidKeyStore AES-256-GCM protected records. This is
at-rest wrapping, not a claim that PQ private keys execute in hardware. Missing,
interrupted, or unreadable activation/replay records fail closed, with no auto-
regeneration. The public identity block is compatible with the Mac Armor v4
public block and exports only via the owner's document picker. Importing a public
block is NOT trust: the owner must compare all four full fingerprints externally
and explicitly confirm. One pinned peer is supported at a time. 

A selected plaintext file (at most 1 MiB) can be sealed offline to the pinned
peer using X25519 + ML-KEM-768 and Ed25519 + ML-DSA-65 with the existing Armor v4
codec, with a 24-hour expiration. The local protected replay log is reserved
before decryption; repeated, interrupted and capacity-exhausted opening fails
closed (1,024 reservations, no automatic eviction). Opening requires selected
file, explicit owner approval, both pinned signatures, recipient and time
verification. No unverified plaintext is released. Verified plaintext lives in
memory until a separate explicit export dialog; discarding it still consumes
the replay reservation. Export intentionally gives the user-selected document
provider access. The device's existing vault key, not PQ primitives alone,
protects persisted private identity. There is no online issuance/registry,
revocation synchronization, key recovery or device-wide PQC claim. No scan
verdict, override or certification is asserted by the secure-file surface.

#### Cross-app document sealing contract (v1, 1.4.9 QA candidate)

The receiver is exported for explicit activity-result requests only. The generic
source defaults to **deny all**. The owner-only build may supply an explicit
private `RONIN_ARMOR_CALLER_POLICY` path containing package=lowercase-SHA256
certificate entries, one per line (maximum 32, no duplicates). Missing file
configuration means empty allowlist. No private signing key or owner-specific
certificate pins are committed to public source. Exact current single signer
required; no signer-history, wildcard or package-name-only fallback. Do not
expose integration as working until exact signed end-to-end QA passes.

Caller contract:
- Explicit activity result action
  `org.ronininc.scripturearmor.action.SEAL_DOCUMENT`, component
  `org.ronininc.scripturearmor.companion/.SealDocumentActivity`;
  integer extra `org.ronininc.scripturearmor.extra.CONTRACT_VERSION=1`.
- One caller-owned scoped FileProvider `content://` URI in Intent data,
  MIME `application/octet-stream`; exactly a one-time
  `FLAG_GRANT_READ_URI_PERMISSION` grant. No write, prefix, persistable,
  ClipData, file URI, selector, raw bytes or additional document grants.
- Use `StartActivityForResult`; Android establishes actual calling package
  and activity, provider ownership, current exact signer and actual read
  grant. Unknown or invalid caller finishes RESULT_CANCELED, no file read.
- Request UI shows authenticated caller, document display name, all four
  currently pinned recipient fingerprints, explicit owner consent. Caller
  cannot enroll or select a new peer. If the trust pin changes before seal,
  deny. No background export, automatic write, open, or scan clearance.
- Owner chooses the sealed output using Android SAF. RESULT_OK only after
  successful sealed document write; otherwise RESULT_CANCELED. No result
  data, output URI, plaintext or secret. Caller revokes the incoming read
  grant and deletes its temporary export when the request returns.
- Limit 1 MiB source; process death/recreation cancels, never auto-replays.
  Plaintext export remains a separate explicit workflow in other apps.

This does not implement account provisioning, device-wide PQC, or a central
recipient registry. The owner must explicitly activate the local secure identity,
pin a peer, and approve each document export. Production enablement remains
subject to deployment policy and verified signer compatibility.
