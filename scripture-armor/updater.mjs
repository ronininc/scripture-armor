// Scripture Armor updater core (Part 2, flagship build, Phase 1).
//
// Design (owner-approved):
//   - Fetch latest.json from ronininc.org. When the site does not hand over
//     a record or a file, take the same one from the public GitHub release:
//     the signature and the hash decide what is trusted, never the place.
//   - Verify an Ed25519 signature against a PINNED public key over the
//     canonical manifest bytes, and verify the downloaded DMG's SHA-256.
//   - Staged download only. The native swap helper is Mac-side and is
//     NOT part of this module.
//
// Honesty rule (critical):
//   Until the owner generates the issuer keypair at publish time, there
//   is no pinned key. In that state checkForUpdates() reports exactly
//   'issuer-key-not-provisioned' and makes NO network call, and nothing
//   is staged.

import { createPublicKey, verify as cryptoVerify } from 'node:crypto';
import { createHash } from 'node:crypto';
import { createWriteStream } from 'node:fs';
import { mkdir, rename, rm, stat } from 'node:fs/promises';
import { join } from 'node:path';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { Transform } from 'node:stream';

/**
 * Numeric x.y.z compare. Returns -1 if a < b, 0 if equal, 1 if a > b.
 * Missing components are treated as 0; non-numeric components as 0.
 */
export function compareVersions(a, b) {
  const parse = (v) =>
    String(v)
      .split('.')
      .map((part) => {
        const n = parseInt(part, 10);
        return Number.isFinite(n) ? n : 0;
      });
  const pa = parse(a);
  const pb = parse(b);
  const len = Math.max(pa.length, pb.length, 3);
  for (let i = 0; i < len; i += 1) {
    const x = pa[i] ?? 0;
    const y = pb[i] ?? 0;
    if (x < y) return -1;
    if (x > y) return 1;
  }
  return 0;
}

/**
 * The signed byte string: JSON.stringify of exactly the four fields
 * {version, url, sha256, size} in that key order. Nothing else is signed.
 */
export function canonicalManifest({ version, url, sha256, size }) {
  return JSON.stringify({ version, url, sha256, size });
}

const GITHUB = 'https://github.com/ronininc/scripture-armor/releases';

/**
 * Check for an update.
 *
 * @returns one of:
 *   {status:'issuer-key-not-provisioned'}
 *   {status:'fetch-failed', error}
 *   {status:'signature-invalid'}
 *   {status:'up-to-date', latest}
 *   {status:'update-available', latest}
 */
export async function checkForUpdates({
  currentVersion,
  latestUrl,
  pinnedPublicKeyPem = null,
  fetchFn = fetch,
} = {}) {
  // No pinned issuer key: report honestly and make NO network call.
  if (!pinnedPublicKeyPem) {
    return { status: 'issuer-key-not-provisioned' };
  }

  const read = async (url) => {
    const res = await fetchFn(url);
    if (!res || (typeof res.ok === 'boolean' && !res.ok)) {
      const code = res && typeof res.status !== 'undefined' ? ` HTTP ${res.status}` : '';
      throw new Error(`latest.json fetch failed${code}`);
    }
    // Support both fetch Response (.json()) and plain {json} / text bodies.
    if (typeof res.json === 'function') return res.json();
    if (typeof res.text === 'function') return JSON.parse(await res.text());
    throw new Error('latest.json response has no readable body');
  };
  let latest;
  try {
    latest = await read(latestUrl).catch((site) =>
      read(`${GITHUB}/latest/download/latest.json`).catch(() => { throw site; }));
  } catch (err) {
    return { status: 'fetch-failed', error: err instanceof Error ? err.message : String(err) };
  }

  // Verify the Ed25519 signature over the canonical manifest bytes.
  try {
    const { version, url, sha256, size, signature } = latest ?? {};
    if (typeof signature !== 'string' || signature.length === 0) {
      return { status: 'signature-invalid' };
    }
    const canonical = canonicalManifest({ version, url, sha256, size });
    const ok = cryptoVerify(
      null,
      Buffer.from(canonical, 'utf8'),
      createPublicKey(pinnedPublicKeyPem),
      Buffer.from(signature, 'base64'),
    );
    if (!ok) {
      return { status: 'signature-invalid' };
    }
  } catch {
    return { status: 'signature-invalid' };
  }

  if (compareVersions(latest.version, currentVersion) <= 0) {
    return { status: 'up-to-date', latest };
  }
  return { status: 'update-available', latest };
}

/**
 * Stage an update: download latest.url, or the same file from GitHub, to
 *   <stagingDir>/Scripture-Armor-<version>.dmg.part
 * streaming via the fetch body, computing SHA-256 incrementally.
 * On hash or size mismatch the partial file is deleted.
 * On success the .part file is renamed to its final name.
 *
 * @returns one of:
 *   {status:'staged', path, sha256, size}
 *   {status:'hash-mismatch', expected, actual}
 *   {status:'size-mismatch', expected, actual}
 *   {status:'fetch-failed', error}   (download could not be completed)
 */
export async function stageUpdate({ latest, stagingDir, fetchFn = fetch } = {}) {
  if (!latest || typeof latest.url !== 'string' || typeof latest.version !== 'string') {
    return { status: 'fetch-failed', error: 'stageUpdate requires latest.url and latest.version' };
  }
  await mkdir(stagingDir, { recursive: true });
  const site = await download(latest.url, latest, stagingDir, fetchFn);
  if (site.status === 'staged') return site;
  const github = await download(`${GITHUB}/download/v${latest.version}/Scripture-Armor-${latest.version}.dmg`, latest, stagingDir, fetchFn);
  return github.status === 'staged' ? github : site;
}

async function download(url, latest, stagingDir, fetchFn) {
  const finalName = `Scripture-Armor-${latest.version}.dmg`;
  const finalPath = join(stagingDir, finalName);
  const partPath = `${finalPath}.part`;

  const hash = createHash('sha256');
  let bytes = 0;
  const meter = new Transform({
    transform(chunk, _encoding, callback) {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      hash.update(buf);
      bytes += buf.length;
      callback(null, buf);
    },
  });

  try {
    const res = await fetchFn(url);
    if (!res || (typeof res.ok === 'boolean' && !res.ok)) {
      const code = res && typeof res.status !== 'undefined' ? ` HTTP ${res.status}` : '';
      throw new Error(`DMG fetch failed${code}`);
    }
    if (!res.body) {
      throw new Error('DMG response has no body');
    }
    // fetch bodies are web ReadableStreams in Node; also accept Node streams.
    const source =
      typeof res.body.getReader === 'function' ? Readable.fromWeb(res.body) : res.body;
    await pipeline(source, meter, createWriteStream(partPath));
  } catch (err) {
    await rm(partPath, { force: true }).catch(() => {});
    return { status: 'fetch-failed', error: err instanceof Error ? err.message : String(err) };
  }

  const actualSha256 = hash.digest('hex');
  const expectedSha256 = String(latest.sha256 ?? '').toLowerCase();

  if (typeof latest.size === 'number' && bytes !== latest.size) {
    await rm(partPath, { force: true }).catch(() => {});
    return { status: 'size-mismatch', expected: latest.size, actual: bytes };
  }

  if (actualSha256 !== expectedSha256) {
    await rm(partPath, { force: true }).catch(() => {});
    return { status: 'hash-mismatch', expected: expectedSha256, actual: actualSha256 };
  }

  await rename(partPath, finalPath);
  const st = await stat(finalPath);
  return { status: 'staged', path: finalPath, sha256: actualSha256, size: st.size };
}
