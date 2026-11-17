// Small hardening helpers used by vaultd (2026-11-16, vault review L4 / M6).
//
// ownerTokenMatches: constant-time comparison of the owner token. Both sides are hashed to a
//   fixed 32 bytes first so a length difference does not short-circuit. NOTE: this only removes a
//   timing side channel; the owner token itself is still a same-uid-readable file (review C2) and
//   is NOT a defence against same-user malware.
// withTempPlaintext: write plaintext to a private temp dir, run fn, and ALWAYS remove the dir
//   (finally), including when fn throws. Before this, the activate freshness re-scan left the
//   plaintext behind when scanFile threw (review M6, vaultd.mjs activate re-scan).
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export function ownerTokenMatches(given, expected) {
  if (typeof given !== 'string' || typeof expected !== 'string' || expected.length === 0) return false;
  const h = (s) => crypto.createHash('sha256').update(s, 'utf8').digest();
  return crypto.timingSafeEqual(h(given), h(expected));
}

export async function withTempPlaintext(root, name, bytes, fn) {
  const tmpDir = fs.mkdtempSync(path.join(root, 'rescan-'));
  try {
    try { fs.chmodSync(tmpDir, 0o700); } catch {}
    const tmpFile = path.join(tmpDir, name);
    fs.writeFileSync(tmpFile, bytes, { mode: 0o600 });
    return await fn(tmpFile);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}
