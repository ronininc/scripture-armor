# Scripture Armor 1.2.5: release notes (STAGED)

Branch `armor-1.2.5` @ `660dc6a`, 2026-11-21.

**Status: staged, not published.** The DMG is built, signed, notarized and stapled, and it is uploaded to the private
release bucket. The download pointer still names 1.2.4, and `latest.json` is not written. Both change only at publish,
by the owner, together with the updater's issuer-key pin. Not FIPS-validated and not independently reviewed.

## Download

| | |
|---|---|
| File | `Scripture-Armor-1.2.5.dmg` |
| Size | 129,236,779 bytes |
| SHA-256 | `961d5e57d24932041f494ffc6287d7df2dcb39aefff721595aca31cb1bde8832` |
| Signed | Developer ID Application: ROBERT DILLON GLOVER (W9DZM3W6QC) |
| Notarized | Apple notary submission `9c0eace8-09a1-45d5-80b1-636a8dd70ff8` (Accepted), ticket stapled |
| Bucket key | `armor-releases/scripture-armor/660dc6a/Scripture-Armor-1.2.5.dmg` |

**1.2.4 customers: download this version manually, one last time.** 1.2.4 has no self-updater, so it cannot fetch
1.2.5 by itself. Download 1.2.5 from your member download page and replace the app. From 1.2.5 on, updates arrive
through the signed self-updater in Settings.

## New in 1.2.5

- **Signed self-updater** (Settings → Updates). Each update is signature-verified against the pinned release key before
  anything is applied. It fails closed and switches over in one atomic step.
- **Updates never brick.** The update is verified before it is applied, and the last good version is kept. A first start
  that fails a liveness probe rolls back to the previous build automatically.
- **Forgot password** in the dashboard, against the account reset endpoints.
- **First-start diagnosis.** The dashboard service's output is written to `~/Library/Logs/Scripture Armor/dashboard.log`,
  and a failure window shows its first error line. 1.2.4 showed only an exit code.
- **Sandbox view.** The file and link review intake now has its own live view.
- **Engagement layer**:
  - every run is bound to an engagement record;
  - finding lifecycle and retests;
  - CVSS v3.1 and compliance mapping;
  - a sealed evidence bundle;
  - JSON and SARIF 2.1.0 export;
  - scheduled retests with drift diff;
  - critical alerting and a live Findings box;
  - authenticated testing with vaulted credentials;
  - run-safety controls;
  - a read-only client view;
  - retention and verified deletion.
- **Active-proof discipline.** Findings are labelled PROVEN, SHIELDED or SURFACE. A detection alone is not a finding.
  One vulnerability per entry: the PHP upload-progress race and CVE-2026-115560 (session serializer mismatch) are
  reported as two separate entries. An inconclusive race carries its run record (attempts, window, the target config
  values); the CVE is cited only with its applicability conditions, each checked or explicitly marked unchecked.
- **Little Brother native tools in the app:** httpx 1.12.0, katana 1.8.0 and subfinder 2.17.0 (darwin-arm64). Each one was
  admitted through the supply-chain gate under an owner-signed acknowledgement and admission. Each ships its licence
  and the third-party notices of every Go module linked into it (`littlebrother/licenses/`), and carries Armor's
  Developer ID signature. The gate-admitted upstream bytes are recorded beside the shipped bytes (`upstreamSha256`).
  Tools the gate has not admitted are not in this build.

## Build integrity

- Release signing runs inside-out, in one script: nested Mach-O files first, the manifest written over the signed bytes,
  and the app bundle sealed last. Every one of the bundle's 500 pinned files is verified against disk after signing.
- The build now refuses a bundle with a missing module: every local import reachable from the shipped entry points must
  be in the bundle. The first notarized 1.2.5 candidate (`846a7164…6426`) failed its launch proof because three new
  modules were missing. It was withdrawn and never uploaded.
- The launch proof was run from a clean folder:
  - DMG copied and its hash re-checked;
  - hdiutil checksum VALID;
  - image mounted read-only;
  - app passes the deep strict signature check and Gatekeeper ("Notarized Developer ID");
  - manifest and toolkit verified inside the image;
  - launched from the image: the service printed its loopback URL, answered on it, and was still running 44 s later,
    with no error in its log.

## Known limits carried

- **Release key not pinned yet.** The updater's production issuer key (`firewall/signing.mjs` `PRODUCTION_ISSUER_KEYSET`)
  is pinned by the owner at publish. Until then the updater refuses every update, as designed.
- **nuclei is not included.** Its full Ghidra analysis does not finish on an 8 GB host; the gate requires a complete
  scan, so it remains deferred.
- **ffuf and john remain refused** on provenance.
- **Intel Macs:** arm64 only in this build.
