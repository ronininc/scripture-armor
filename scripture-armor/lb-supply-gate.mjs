// lb-supply-gate.mjs — Little Brother SUPPLY-CHAIN GATE (2026-11-17, owner requirement).
//
// Every third-party artifact Little Brother may package (tool archives, source tarballs, runtimes, build outputs) goes
// through this gate BEFORE it is packaged, and nothing is executed before the static scan has passed:
//
//   1. ORIGIN     the URL (and every redirect hop) must match the tool's allow-listed official origin; the gate records
//                 url, final url, hops, size and sha256.
//   2. CHECKSUM   the bytes must match the publisher's checksum file fetched from the same official release (the record
//                 names that file). No publisher checksum => not verified => quarantine.
//   3. SIGNATURE  GitHub attestation (gh attestation verify), Apple pkg signature (pkgutil --check-signature), code
//                 signature (codesign/spctl, read-only) or OpenPGP (.asc/.sig against the publisher's published keys,
//                 verified with OpenPGP.js from a scratch dir). A publisher signature that cannot be verified, or a
//                 failed one => quarantine. "none-published" is recorded as such, never as "verified".
//   4. EXTRACT    only inside a sandbox-exec profile: network denied, writes only to the staging dir; tar / unzip /
//                 pkgutil --expand-full; installers are never run. Links that leave the tree are refused.
//   5. SCAN       Scripture Armor's own scan.mjs (Ghidra headless for binaries, lexical/REA rules for scripts) over the
//                 archive and every extracted executable / library / script and any build output. Any verdict other
//                 than 'pass' (or 'not-applicable' for a NON-executable data file), a scanner error or a missing scanner
//                 => quarantine with the exact findings. A clean result is recorded as
//                 "no findings by Armor scan <version>" — never as "malware-free".
//   6. DECISION   admitted only when 1-5 hold. Scan findings (never provenance failures) may be released ONLY by an
//                 owner acknowledgement file that names every finding and is Ed25519-signed by the owner key pinned in
//                 littlebrother/supply/owner-ack-key.pub.pem. The gate never acknowledges anything itself.
//   7. BEHAVIOUR  (callers) run admitted tools only inside behaviourSandbox(): network denied or limited to one
//                 127.0.0.1 fixture port, writes only to a temp dir.
//
// Records go to littlebrother/supply/inventory.json (schema scripture-armor.lb-supply-inventory/1).
import { createHash, createPublicKey, verify as cryptoVerify } from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const INVENTORY_SCHEMA = 'scripture-armor.lb-supply-inventory/1';
export const OWNER_ACK_SCHEMA = 'scripture-armor.lb-supply-owner-ack/1';
export const INVENTORY_FILE = path.join(HERE, 'littlebrother', 'supply', 'inventory.json');
export const OWNER_ACK_KEY_FILE = path.join(HERE, 'littlebrother', 'supply', 'owner-ack-key.pub.pem');
const HEX64 = /^[a-f0-9]{64}$/;

// ---------------------------------------------------------------------------------------------------------------
// 1. Origins
// ---------------------------------------------------------------------------------------------------------------
const GITHUB_HOSTS = ['github.com', 'objects.githubusercontent.com', 'release-assets.githubusercontent.com', 'codeload.github.com'];
/** Origin kinds: an initial-URL prefix builder and the hosts a redirect chain may pass through. */
export const ORIGIN_KINDS = Object.freeze({
  'github-release': { prefix: (o) => `https://github.com/${o.repo}/releases/download/`, hosts: GITHUB_HOSTS },
  'github-archive': { prefix: (o) => `https://github.com/${o.repo}/archive/refs/tags/`, hosts: GITHUB_HOSTS },
  'github-raw': { prefix: (o) => `https://raw.githubusercontent.com/${o.repo}/`, hosts: ['raw.githubusercontent.com'] },
  'nodejs-dist': { prefix: () => 'https://nodejs.org/dist/', hosts: ['nodejs.org'] },
  exiftool: { prefix: () => 'https://exiftool.org/', hosts: ['exiftool.org'] },
  // exiftool.org links its release downloads to SourceForge (mirror network); the trust anchor is exiftool.org/checksums.txt.
  sourceforge: { prefix: (o) => `https://sourceforge.net/projects/${o.project}/files/`, hosts: ['sourceforge.net', 'downloads.sourceforge.net', '*.dl.sourceforge.net'] },
  openwall: { prefix: () => 'https://www.openwall.com/', hosts: ['www.openwall.com'] },
  'github-user-keys': { prefix: (o) => `https://github.com/${o.user}.gpg`, hosts: ['github.com'] },
  // Public keyservers: KEYS ONLY, and only with the fingerprint pinned from the publisher's own page (expectFingerprints).
  keyserver: { prefix: (o) => o.prefix, hosts: ['keys.openpgp.org', 'keyserver.ubuntu.com'] },
  pypi: { prefix: () => 'https://files.pythonhosted.org/packages/', hosts: ['files.pythonhosted.org'] },
  'hashcat-net': { prefix: () => 'https://hashcat.net/files/', hosts: ['hashcat.net'] },
  'pypi-json': { prefix: (o) => `https://pypi.org/pypi/${o.project}/`, hosts: ['pypi.org'] },
  // GitHub's public attestation API (Sigstore bundles), read unauthenticated: no gh login, no keychain (2026-11-17 hold).
  'github-attestations': { prefix: (o) => `https://api.github.com/repos/${o.repo}/attestations/`, hosts: ['api.github.com'] },
  // python.org release files (installers, embeddable zips) and their Sigstore bundles.
  'python-org': { prefix: () => 'https://www.python.org/ftp/python/', hosts: ['www.python.org'] },
});
/** Allow-list: tool -> the official origins its artifacts may come from. Anything else is refused. */
export const TOOL_ORIGINS = Object.freeze({
  nuclei: [{ kind: 'github-release', repo: 'projectdiscovery/nuclei' }, { kind: 'github-attestations', repo: 'projectdiscovery/nuclei' }],
  subfinder: [{ kind: 'github-release', repo: 'projectdiscovery/subfinder' }, { kind: 'github-attestations', repo: 'projectdiscovery/subfinder' }],
  httpx: [{ kind: 'github-release', repo: 'projectdiscovery/httpx' }, { kind: 'github-attestations', repo: 'projectdiscovery/httpx' }],
  katana: [{ kind: 'github-release', repo: 'projectdiscovery/katana' }, { kind: 'github-attestations', repo: 'projectdiscovery/katana' }],
  ffuf: [{ kind: 'github-release', repo: 'ffuf/ffuf' }, { kind: 'github-attestations', repo: 'ffuf/ffuf' }, { kind: 'github-user-keys', user: 'joohoi' }, { kind: 'keyserver', prefix: 'https://keys.openpgp.org/vks/v1/by-fingerprint/D4060D6A12CE425E19693F3EF860001E7E0108E9' }, { kind: 'keyserver', prefix: 'https://keyserver.ubuntu.com/pks/lookup?op=get&search=0xD4060D6A12CE425E19693F3EF860001E7E0108E9' }],
  gobuster: [{ kind: 'github-release', repo: 'OJ/gobuster' }],
  dalfox: [{ kind: 'github-release', repo: 'hahwul/dalfox' }, { kind: 'github-attestations', repo: 'hahwul/dalfox' }],
  clamav: [{ kind: 'github-release', repo: 'Cisco-Talos/clamav' }, { kind: 'github-raw', repo: 'Cisco-Talos/clamav-documentation' }],
  exiftool: [{ kind: 'exiftool' }, { kind: 'sourceforge', project: 'exiftool' }],
  'testssl-sh': [{ kind: 'github-archive', repo: 'testssl/testssl.sh' }],
  sqlmap: [{ kind: 'pypi', project: 'sqlmap' }, { kind: 'pypi-json', project: 'sqlmap' }, { kind: 'github-archive', repo: 'sqlmapproject/sqlmap' }],
  'ssh-audit': [{ kind: 'github-release', repo: 'jtesta/ssh-audit' }],
  nikto: [{ kind: 'github-archive', repo: 'sullo/nikto' }],
  yara: [{ kind: 'github-archive', repo: 'VirusTotal/yara' }, { kind: 'github-release', repo: 'VirusTotal/yara' }],
  john: [{ kind: 'openwall' }],
  hydra: [{ kind: 'github-archive', repo: 'vanhauser-thc/thc-hydra' }],
  hashcat: [{ kind: 'github-release', repo: 'hashcat/hashcat' }, { kind: 'hashcat-net' }, { kind: 'keyserver', prefix: 'https://keys.openpgp.org/vks/v1/by-fingerprint/A70833229D040B4199CC00523C17DA8B8A16544F' }, { kind: 'keyserver', prefix: 'https://keyserver.ubuntu.com/pks/lookup?op=get&search=0xA70833229D040B4199CC00523C17DA8B8A16544F' }],
  binwalk: [{ kind: 'github-archive', repo: 'ReFirmLabs/binwalk' }],
  node: [{ kind: 'nodejs-dist' }, { kind: 'github-raw', repo: 'nodejs/release-keys' }],
  ghidra: [{ kind: 'github-release', repo: 'NationalSecurityAgency/ghidra' }],
  'temurin-jdk': [{ kind: 'github-release', repo: 'adoptium/temurin25-binaries' }, { kind: 'keyserver', prefix: 'https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x3B04D753C9050D9A5D343F39843C48A565F8F04B' }],
  'python-runtime': [{ kind: 'github-release', repo: 'astral-sh/python-build-standalone' }, { kind: 'github-attestations', repo: 'astral-sh/python-build-standalone' }],
});

// SIGNATURE EXCEPTIONS (owner ruling, 2026-11-20) — named per tool, never general. clamav: the Apple .pkg signature
// is verified and carries provenance; Talos's OpenPGP leg is over SHA-1, which this gate rejects by policy. That leg
// records as 'weak-hash-noted' (not a blocker) ONLY for clamav and ONLY while the Apple .pkg signature verifies.
export const SIGNATURE_EXCEPTIONS = Object.freeze({
  clamav: Object.freeze({ kind: 'openpgp', from: 'weak-hash-rejected', to: 'weak-hash-noted', requires: 'apple-pkg-signature verified',
    holds: (sigs) => sigs.some((s) => s.kind === 'apple-pkg-signature' && s.status === 'verified'),
    ruling: 'owner ruling 2026-11-20: the Apple .pkg signature is verified and carries provenance; the SHA-1 OpenPGP leg is noted, not a blocker; names clamav only' }),
});
/** Relabel a signature leg per the tool's named exception (a copy; the original status is kept on the leg). */
export function applySignatureExceptions(tool, sigs = []) {
  const x = SIGNATURE_EXCEPTIONS[tool]; if (!x || !x.holds(sigs)) return sigs;
  return sigs.map((s) => (s.kind === x.kind && s.status === x.from ? { ...s, status: x.to, originalStatus: x.from, exception: x.ruling } : s));
}

/** Is `url` an allow-listed official origin for `tool`? Returns the matching origin or null. */
export function originFor(tool, url) {
  let u; try { u = new URL(url); } catch { return null; }
  if (u.protocol !== 'https:' || u.username || u.password || u.port) return null;
  if (/\/\.\.?(\/|$)|%2e%2e|%2f|\\/i.test(url) || u.href !== url) return null; // traversal / non-canonical URLs
  for (const o of TOOL_ORIGINS[tool] ?? []) {
    const k = ORIGIN_KINDS[o.kind];
    if (k && url.startsWith(k.prefix(o))) return { ...o, hosts: k.hosts };
  }
  return null;
}

/**
 * Download `url` to `dest` (which must not exist), following redirects manually so every hop is checked against the
 * origin's host allow-list. Returns the origin record: { url, finalUrl, hops, size, sha256, fetchedAt, origin }.
 */
export async function fetchArtifact(tool, url, dest, { maxBytes = 2 * 1024 ** 3, fetchImpl = fetch } = {}) {
  const origin = originFor(tool, url);
  if (!origin) throw gateError('ORIGIN_REFUSED', `${url} is not an allow-listed official origin for ${tool}`);
  if (fs.existsSync(dest)) throw gateError('DEST_EXISTS', `${dest} already exists`);
  const hops = [url]; let cur = url; let res;
  for (let i = 0; i < 10; i++) {
    res = await fetchImpl(cur, { redirect: 'manual', headers: { 'user-agent': 'scripture-armor-lb-supply-gate/1' } });
    if (res.status >= 300 && res.status < 400 && res.headers.get('location')) {
      const next = new URL(res.headers.get('location'), cur).toString();
      const nu = new URL(next);
      const hostOk = origin.hosts.some((h) => (h.startsWith('*.') ? nu.hostname.endsWith(h.slice(1)) && /^[a-z0-9-]+$/.test(nu.hostname.slice(0, -h.length + 1)) : nu.hostname === h));
      if (nu.protocol !== 'https:' || !hostOk) throw gateError('REDIRECT_REFUSED', `redirect to ${nu.protocol}//${nu.hostname} leaves the allow-listed hosts for ${tool}`);
      hops.push(next); cur = next; continue;
    }
    break;
  }
  if (!res || res.status !== 200) throw gateError('FETCH_FAILED', `GET ${cur} -> HTTP ${res?.status}`);
  const h = createHash('sha256'); let size = 0;
  const fd = fs.openSync(dest, 'wx', 0o600);
  try {
    for await (const chunk of res.body) {
      size += chunk.length;
      if (size > maxBytes) throw gateError('TOO_LARGE', `${url} exceeds ${maxBytes} bytes`);
      h.update(chunk); fs.writeSync(fd, chunk);
    }
  } catch (e) { fs.closeSync(fd); fs.rmSync(dest, { force: true }); throw e; }
  fs.closeSync(fd);
  return { url, finalUrl: cur, hops, size, sha256: h.digest('hex'), fetchedAt: new Date().toISOString(), origin: { kind: origin.kind, ...(origin.repo ? { repo: origin.repo } : {}), ...(origin.project ? { project: origin.project } : {}) } };
}

// ---------------------------------------------------------------------------------------------------------------
// 2. Checksums
// ---------------------------------------------------------------------------------------------------------------
/** Parse a publisher checksum file. Returns Map(filename -> lowercase hex). Supports GNU/BSD/openssl styles. */
export function parseChecksums(text, { algo = 'sha256' } = {}) {
  const len = { sha256: 64, sha512: 128 }[algo];
  const out = new Map();
  for (const raw of String(text).split(/\r?\n/)) {
    const line = raw.trim(); if (!line || line.startsWith('#')) continue;
    let m = line.match(new RegExp(`^([a-fA-F0-9]{${len}})\\s+\\*?(.+)$`));
    if (m) { out.set(path.posix.basename(m[2].trim()), m[1].toLowerCase()); continue; }
    m = line.match(new RegExp(`^(?:${algo.toUpperCase()}|SHA2-${algo.slice(3)})\\s*\\((.+)\\)\\s*=\\s*([a-fA-F0-9]{${len}})$`, 'i'));
    if (m) { out.set(path.posix.basename(m[1].trim()), m[2].toLowerCase()); continue; }
    m = line.match(new RegExp(`^([a-fA-F0-9]{${len}})$`));
    if (m) out.set('', m[1].toLowerCase()); // single-file .sha256
  }
  return out;
}

/** Verify a fetched artifact against a publisher checksum text. */
export function verifyChecksum(record, checksumText, { name, checksumSource, algo = 'sha256', fileSha512 = null }) {
  const sums = parseChecksums(checksumText, { algo });
  const expected = sums.get(name) ?? (sums.size === 1 && sums.has('') ? sums.get('') : undefined);
  const actual = algo === 'sha256' ? record.sha256 : fileSha512;
  if (!expected) return { status: 'not-listed', algo, checksumSource, detail: `${name} is not listed in ${checksumSource}` };
  return expected === actual ? { status: 'verified', algo, checksumSource, expected } : { status: 'mismatch', algo, checksumSource, expected, actual };
}

export const sha256File = (p) => createHash('sha256').update(fs.readFileSync(p)).digest('hex');
export const sha512File = (p) => createHash('sha512').update(fs.readFileSync(p)).digest('hex');

// ---------------------------------------------------------------------------------------------------------------
// 3. Signatures / attestations (all read-only)
// ---------------------------------------------------------------------------------------------------------------
const run = (cmd, args, opts = {}) => spawnSync(cmd, args, { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, timeout: 300000, ...opts });

/** gh attestation verify <file> --repo <owner/repo>. */
// gh keeps its login under the REAL user's home; scans may run with HOME pointed at a scratch dir.
export const ghEnv = () => ({ ...process.env, HOME: os.userInfo().homedir });
export function verifyGhAttestation(file, repo, { gh = 'gh' } = {}) {
  const r = run(gh, ['attestation', 'verify', file, '--repo', repo, '--format', 'json'], { env: ghEnv() });
  if (r.error) return { kind: 'gh-attestation', status: 'verifier-unavailable', detail: String(r.error.message) };
  if (r.status === 0) {
    let n = 0; let predicate = null; let signer = null;
    try { const j = JSON.parse(r.stdout); n = j.length; predicate = j[0]?.verificationResult?.statement?.predicateType ?? null; signer = j[0]?.verificationResult?.signature?.certificate?.subjectAlternativeName ?? null; } catch {}
    return { kind: 'gh-attestation', status: 'verified', repo, attestations: n, predicateType: predicate, signerWorkflow: signer };
  }
  const text = `${r.stderr}${r.stdout}`.trim();
  if (/no attestations found|HTTP 404/i.test(text)) return { kind: 'gh-attestation', status: 'none-published', repo, detail: text.split('\n').slice(-2).join(' ') };
  return { kind: 'gh-attestation', status: 'failed', repo, detail: text.split('\n').slice(-3).join(' ') };
}

/**
 * GitHub artifact attestation WITHOUT a gh login (2026-11-17, owner Keychain hold: gh keeps its token in the login
 * keychain, so the gate must not run gh with the real HOME). The Sigstore bundles are fetched from the public,
 * unauthenticated attestation API (allow-listed origin 'github-attestations'), written to a scratch file, and verified
 * OFFLINE with `gh attestation verify --bundle` under a scratch GH_CONFIG_DIR/HOME and a placeholder GH_TOKEN, so gh
 * never consults a keyring. gh still checks the Sigstore certificate chain (public-good trust root via TUF), the
 * SLSA predicate, the artifact digest and that the signer workflow belongs to --repo. Read-only.
 */
export async function verifyGhAttestationBundle(file, repo, { tool, work, gh = 'gh', fetchImpl = fetch } = {}) {
  const digest = sha256File(file);
  const url = `https://api.github.com/repos/${repo}/attestations/sha256:${digest}`;
  // Owner ruling (2026-11-20): 'failed' is reserved for a verification that ran and failed. A lookup the allow-list
  // refuses never ran: it records 'refused-not-checked' (still a provenance blocker in decide(); releasable stays false).
  if (!originFor(tool, url)) return { kind: 'gh-attestation', status: 'refused-not-checked', repo, detail: `${url} is not an allow-listed origin for ${tool}; the attestation was not checked` };
  fs.mkdirSync(work, { recursive: true, mode: 0o700 });
  const res = await fetchImpl(url, { headers: { accept: 'application/vnd.github+json', 'user-agent': 'scripture-armor-lb-supply-gate/1' } });
  if (res.status === 404) return { kind: 'gh-attestation', status: 'none-published', repo, detail: `no attestation for sha256:${digest} (HTTP 404)`, via: 'public attestation API (unauthenticated)' };
  if (res.status !== 200) return { kind: 'gh-attestation', status: 'verifier-unavailable', repo, detail: `attestation API HTTP ${res.status}` };
  const body = await res.json();
  const bundles = (body.attestations ?? []).map((a) => a.bundle).filter(Boolean);
  if (!bundles.length) return { kind: 'gh-attestation', status: 'none-published', repo, detail: 'attestation API returned no bundles' };
  const bundleFile = path.join(work, `attestations-${digest.slice(0, 16)}.jsonl`);
  fs.writeFileSync(bundleFile, bundles.map((b) => JSON.stringify(b)).join('\n') + '\n');
  const home = path.join(work, 'gh-home'); fs.mkdirSync(path.join(home, 'config'), { recursive: true, mode: 0o700 });
  const env = { PATH: '/usr/bin:/bin:/usr/sbin:/sbin:' + path.dirname(spawnSync('/usr/bin/which', [gh], { encoding: 'utf8' }).stdout.trim() || '/usr/bin'), HOME: home, GH_CONFIG_DIR: path.join(home, 'config'), XDG_CACHE_HOME: path.join(home, 'cache'),
    GH_TOKEN: 'offline-bundle-verification-no-api-use', GH_NO_UPDATE_NOTIFIER: '1', GH_PROMPT_DISABLED: '1', LANG: 'C' };
  const r = run(gh, ['attestation', 'verify', file, '--bundle', bundleFile, '--repo', repo, '--format', 'json'], { env });
  if (r.error) return { kind: 'gh-attestation', status: 'verifier-unavailable', detail: String(r.error.message) };
  if (r.status === 0) {
    let n = 0; let predicate = null; let signer = null;
    try { const j = JSON.parse(r.stdout); n = j.length; predicate = j[0]?.verificationResult?.statement?.predicateType ?? null; signer = j[0]?.verificationResult?.signature?.certificate?.subjectAlternativeName ?? null; } catch {}
    return { kind: 'gh-attestation', status: 'verified', repo, attestations: n, predicateType: predicate, signerWorkflow: signer, via: 'public attestation API bundle + gh attestation verify --bundle (offline, no login, no keychain)', bundleSha256: sha256File(bundleFile) };
  }
  return { kind: 'gh-attestation', status: 'failed', repo, detail: `${r.stderr}${r.stdout}`.trim().split('\n').slice(-3).join(' ') };
}

/** pkgutil --check-signature <pkg> (read-only; never installs). */
export function verifyPkgSignature(pkg) {
  const r = run('/usr/sbin/pkgutil', ['--check-signature', pkg]);
  const text = `${r.stdout}${r.stderr}`;
  const status = /Status: signed by a (developer certificate issued by Apple for distribution|certificate trusted by)/.test(text) ? 'verified' : /Status: no signature/.test(text) ? 'unsigned' : 'failed';
  const chain = [...text.matchAll(/^\s*\d+\.\s+(.+)$/gm)].map((m) => m[1].trim());
  return { kind: 'apple-pkg-signature', status, notarized: /Notarization: trusted by the Apple notary service/.test(text), signer: chain[0] ?? null, chain, raw: text.trim().split('\n').slice(0, 12).join('\n') };
}

/** codesign -dv --verbose=4 + spctl --assess (read-only) for a Mach-O. */
export function inspectCodeSignature(file) {
  const r = run('/usr/bin/codesign', ['-dv', '--verbose=4', file]);
  const text = `${r.stdout}${r.stderr}`;
  const authority = [...text.matchAll(/^Authority=(.+)$/gm)].map((m) => m[1]);
  const team = text.match(/^TeamIdentifier=(.+)$/m)?.[1] ?? null;
  const adhoc = /Signature=adhoc/.test(text);
  const linker = /flags=.*linker-signed/.test(text);
  const s = run('/usr/sbin/spctl', ['--assess', '-vv', '--type', 'execute', file]);
  const spctl = `${s.stdout}${s.stderr}`.trim().split('\n').slice(0, 3).join(' | ');
  const status = r.status !== 0 ? (/not signed at all/.test(text) ? 'unsigned' : 'failed') : adhoc ? 'adhoc' : authority.length ? 'developer-id' : 'unknown';
  return { kind: 'codesign', status, adhoc, linkerSigned: linker, authority, teamIdentifier: team, identifier: text.match(/^Identifier=(.+)$/m)?.[1] ?? null, spctl };
}

/**
 * Verify an OpenPGP detached signature with OpenPGP.js loaded from `openpgpModule` (a scratch path; Armor does not
 * ship it). `keys` = armored public key texts from the publisher. Returns fingerprints of the keys and the signer.
 */
export async function verifyOpenPgp({ dataFile, signatureFile, keys, openpgpModule, cleartext = false }) {
  if (!openpgpModule || !fs.existsSync(openpgpModule)) return { kind: 'openpgp', status: 'verifier-unavailable', detail: 'OpenPGP.js not provided' };
  const openpgp = await import(pathToFileURL(openpgpModule).href);
  const verificationKeys = [];
  for (const k of keys) { try { verificationKeys.push(...(await openpgp.readKeys({ armoredKeys: k }))); } catch (e) { verificationKeys.push(await openpgp.readKey({ binaryKey: Buffer.from(k, 'binary') })); } }
  const keyFingerprints = verificationKeys.map((k) => k.getFingerprint().toUpperCase());
  let message; let signature;
  if (cleartext) {
    message = await openpgp.readCleartextMessage({ cleartextMessage: fs.readFileSync(dataFile, 'utf8') });
  } else {
    const sigBytes = fs.readFileSync(signatureFile);
    signature = sigBytes.toString('latin1').includes('-----BEGIN PGP SIGNATURE-----')
      ? await openpgp.readSignature({ armoredSignature: sigBytes.toString('utf8') })
      : await openpgp.readSignature({ binarySignature: new Uint8Array(sigBytes) });
    message = await openpgp.createMessage({ binary: new Uint8Array(fs.readFileSync(dataFile)) });
  }
  const res = await openpgp.verify({ message, ...(signature ? { signature } : {}), verificationKeys, format: 'binary' });
  const results = [];
  for (const s of res.signatures) {
    const keyID = s.keyID.toHex().toUpperCase();
    const signer = verificationKeys.find((k) => k.getKeys(s.keyID).length);
    let ok = false; let err = null;
    try { ok = await s.verified; } catch (e) { err = e.message; }
    results.push({ keyID, signerFingerprint: signer ? signer.getFingerprint().toUpperCase() : null, signerUser: signer ? signer.getUserIDs()[0] ?? null : null, ok, error: err });
  }
  const good = results.find((x) => x.ok);
  // A signature by the right key but over a SHA-1 (or MD5) message digest is rejected by policy, not "verified".
  const weak = !good && results.some((x) => x.signerFingerprint && /Insecure message hash algorithm/i.test(x.error ?? ''));
  return { kind: 'openpgp', status: good ? 'verified' : weak ? 'weak-hash-rejected' : results.some((x) => x.signerFingerprint) ? 'failed' : 'unknown-signer', signer: good ?? results[0] ?? null, keyFingerprints, results, verifier: `OpenPGP.js ${openpgp.config?.versionString ?? ''}`.trim() };
}

// ---------------------------------------------------------------------------------------------------------------
// 4. Sandboxed extraction / execution
// ---------------------------------------------------------------------------------------------------------------
const q = (s) => JSON.stringify(s);
/**
 * sandbox-exec profile: everything readable, NO network (or only 127.0.0.1:<port> for a fixture), and file writes
 * confined to `writable` (+ /dev/null, /dev/tty, /dev/fd). Used for extraction and behavioural tests.
 */
export function sandboxProfile({ writable, loopbackPort = null }) {
  if (!Array.isArray(writable) || !writable.length || writable.some((w) => !path.isAbsolute(w) || w === '/' || w === os.homedir())) throw gateError('SANDBOX_SCOPE', 'sandbox writable roots must be absolute, narrow directories');
  const port = loopbackPort == null ? null : Number(loopbackPort);
  if (port !== null && !(Number.isInteger(port) && port > 1024 && port < 65536)) throw gateError('SANDBOX_SCOPE', 'fixture port must be an unprivileged port');
  return `(version 1)
(allow default)
(deny network*)
${port ? `(allow network-outbound (remote ip "localhost:${port}"))\n(allow network-inbound (local ip "localhost:${port}"))\n` : ''}(deny file-write*)
(allow file-write* ${writable.map((w) => `(subpath ${q(fs.realpathSync(w))})`).join(' ')} (literal "/dev/null") (literal "/dev/tty") (literal "/dev/dtracehelper") (regex #"^/dev/fd/"))
(deny file-write-setugid)
(deny process-exec (literal "/usr/sbin/installer") (literal "/usr/bin/sudo") (literal "/usr/bin/open"))`;
}

/** Run argv inside the sandbox. Resolves { code, signal, stdout, stderr, timedOut, ms }. */
export function runSandboxed(argv, { writable, loopbackPort = null, env = {}, cwd, timeoutMs = 120000, input = null } = {}) {
  const profile = sandboxProfile({ writable, loopbackPort });
  const home = fs.realpathSync(writable[0]);
  const baseEnv = { PATH: '/usr/bin:/bin:/usr/sbin:/sbin', HOME: home, TMPDIR: home, LANG: 'C', LC_ALL: 'C' };
  return new Promise((resolve) => {
    const t0 = Date.now();
    const child = spawn('/usr/bin/sandbox-exec', ['-p', profile, ...argv], { cwd: cwd ?? home, env: { ...baseEnv, ...env }, stdio: ['pipe', 'pipe', 'pipe'], detached: true });
    let stdout = ''; let stderr = ''; let timedOut = false;
    const cap = (s, c) => (s.length > 2e6 ? s : s + c);
    child.stdout.on('data', (c) => { stdout = cap(stdout, c.toString()); });
    child.stderr.on('data', (c) => { stderr = cap(stderr, c.toString()); });
    const timer = setTimeout(() => { timedOut = true; try { process.kill(-child.pid, 'SIGKILL'); } catch {} }, timeoutMs);
    child.on('close', (code, signal) => { clearTimeout(timer); resolve({ code, signal, stdout, stderr, timedOut, ms: Date.now() - t0 }); });
    if (input != null) child.stdin.end(input); else child.stdin.end();
  });
}

const EXTRACTORS = {
  zip: (a, d, inc = []) => ['/usr/bin/unzip', '-q', '-o', a, ...inc, '-d', d],
  tar: (a, d, inc = []) => ['/usr/bin/tar', '-x', '-f', a, '-C', d, ...inc.flatMap((g) => ['--include', g])],
  '7z': (a, d) => ['/usr/bin/tar', '-x', '-f', a, '-C', d], // bsdtar (libarchive) reads 7-Zip
  pkg: (a, d) => ['/usr/sbin/pkgutil', '--expand-full', a, path.join(d, 'pkg')],
};
/**
 * Extract `archive` into a NEW `destDir` inside the sandbox. `include` (zip/tar glob patterns) extracts only the
 * matching members — used when the disk cannot hold a full unpack; the record then says the extraction was partial.
 * Returns the file list (see listTree).
 */
export async function extractInSandbox(archive, destDir, kind, { include = [] } = {}) {
  if (!EXTRACTORS[kind]) throw gateError('EXTRACT_KIND', `unsupported archive kind ${kind}`);
  if (include.length && !['zip', 'tar'].includes(kind)) throw gateError('EXTRACT_KIND', `selective extraction is only supported for zip/tar`);
  if (fs.existsSync(destDir)) throw gateError('DEST_EXISTS', `${destDir} already exists`);
  fs.mkdirSync(destDir, { recursive: true, mode: 0o700 });
  // Mode-blind staging (gate Run 1, 2026-11-20): FAT/exFAT on the SD card (msdos, noowners) reports every file as
  // 0700, so the filesystem mode said all 4,743 node files were executable and 473 data files became
  // executable-not-analysed. Probed on the EMPTY destination before extraction; on such a filesystem each file's mode is
  // taken from the signed archive's own header instead. A POSIX staging filesystem is unchanged (modes from the disk).
  const blind = modeBlind(destDir);
  const r = await runSandboxed(EXTRACTORS[kind](archive, destDir, include), { writable: [destDir], timeoutMs: 900000 });
  // unzip exits 11 when one of several include patterns matched nothing; the members that matched were extracted.
  if (kind === 'zip' && include.length && r.code === 11 && /filename not matched/.test(r.stdout + r.stderr)) r.code = 0;
  if (r.code !== 0) throw gateError('EXTRACT_FAILED', `${kind} extraction failed (exit ${r.code}${r.timedOut ? ', timed out' : ''}): ${(r.stderr || r.stdout).slice(-400)}`);
  // Only a probe that PROVED the disk keeps modes uses them; an unknown (null) probe takes the archive header too.
  if (blind === false) return { ...listTree(destDir), modes: { stagingFs: 'posix', source: 'filesystem' } };
  if (!ARCHIVE_LISTABLE.has(kind)) throw gateError('STAGING_MODE_BLIND', `the staging filesystem does not keep file modes and a ${kind} archive has no member-mode listing here; stage on a POSIX filesystem`);
  const declared = await archiveModes(archive, `${destDir}.modes`);
  const tree = listTree(destDir, { declaredModes: declared });
  return { ...tree, modes: { stagingFs: blind ? 'mode-blind' : 'unknown', source: 'archive-header', listed: declared.size, unmatched: tree.files.filter((f) => f.modeSource !== 'archive-header').length } };
}

/**
 * True when `dir`'s filesystem does not keep POSIX modes (a 0644 file reads back as anything else — FAT/exFAT under
 * noowners reads 0700). The probe file is created and removed inside `dir`; null when the probe cannot be written.
 */
export function modeBlind(dir) {
  const probe = path.join(dir, `.armor-mode-probe-${process.pid}-${Date.now()}`);
  try { fs.writeFileSync(probe, '', { mode: 0o600 }); fs.chmodSync(probe, 0o644); return (fs.statSync(probe).mode & 0o777) !== 0o644; }
  catch { return null; } finally { try { fs.rmSync(probe, { force: true }); } catch {} }
}
const ARCHIVE_LISTABLE = new Set(['tar', 'zip', '7z']); // bsdtar (libarchive) lists all three with member modes
/** Parse `bsdtar -tv` lines into Map(relative member path -> mode bits) for regular files and hard links. */
export function parseArchiveListing(text) {
  const out = new Map();
  for (const line of text.split('\n')) {
    const m = /^([-h])([r-][w-][xsS-][r-][w-][xsS-][r-][w-][xtT-])\s+\d+\s+\S+\s+\S+\s+\d+\s+\S+\s+\d+\s+\S+\s(.+)$/.exec(line);
    if (!m) continue;
    const name = (m[1] === 'h' ? m[3].replace(/ link to .*$/, '') : m[3]).replace(/^(\.\/)+/, '');
    const b = m[2]; let mode = 0;
    const bit = (i, v) => { if (b[i] !== '-' && b[i] !== 'S' && b[i] !== 'T') mode |= v; };
    bit(0, 0o400); bit(1, 0o200); bit(2, 0o100); bit(3, 0o040); bit(4, 0o020); bit(5, 0o010); bit(6, 0o004); bit(7, 0o002); bit(8, 0o001);
    if (/[sS]/.test(b[2])) mode |= 0o4000; if (/[sS]/.test(b[5])) mode |= 0o2000; if (/[tT]/.test(b[8])) mode |= 0o1000;
    out.set(name, mode);
  }
  return out;
}
/** Member modes as the signed archive declares them, listed by bsdtar inside the sandbox (network denied). */
export async function archiveModes(archive, scratch) {
  fs.mkdirSync(scratch, { recursive: true, mode: 0o700 });
  try {
    const out = path.join(fs.realpathSync(scratch), 'listing.txt');
    const r = await runSandboxed(['/bin/sh', '-c', 'exec /usr/bin/tar -t -v -f "$1" > "$2"', 'sh', archive, out], { writable: [scratch], timeoutMs: 900000 });
    if (r.code !== 0) throw gateError('ARCHIVE_MODES', `member-mode listing failed (exit ${r.code}${r.timedOut ? ', timed out' : ''}): ${(r.stderr || r.stdout).slice(-400)}`);
    const modes = parseArchiveListing(fs.readFileSync(out, 'utf8'));
    if (!modes.size) throw gateError('ARCHIVE_MODES', 'member-mode listing named no regular files');
    return modes;
  } finally { fs.rmSync(scratch, { recursive: true, force: true }); }
}

/**
 * Walk a tree: regular files (sha256, size, mode, executable), links (refused if they leave the root).
 * `declaredModes` (Map from archiveModes, mode-blind staging only): each file's mode/executable/setuid come from the
 * archive header; a file the listing does not name is treated as executable (never silently downgraded).
 */
export function listTree(root, { declaredModes = null } = {}) {
  const realRoot = fs.realpathSync(root); const files = []; const links = []; const problems = [];
  const walk = (d) => {
    for (const ent of fs.readdirSync(d, { withFileTypes: true })) {
      const p = path.join(d, ent.name); const rel = path.relative(realRoot, p);
      const st = fs.lstatSync(p);
      if (st.isSymbolicLink()) {
        const target = fs.readlinkSync(p); const resolved = path.resolve(path.dirname(p), target);
        const inside = resolved === realRoot || resolved.startsWith(realRoot + path.sep);
        links.push({ path: rel, target, inside }); if (!inside) problems.push(`link ${rel} -> ${target} leaves the extraction root`);
      } else if (st.isDirectory()) walk(p);
      else if (st.isFile()) {
        if (!declaredModes) { files.push({ path: rel, size: st.size, mode: (st.mode & 0o7777).toString(8), executable: (st.mode & 0o111) !== 0, setuid: (st.mode & 0o6000) !== 0, sha256: sha256File(p) }); continue; }
        const dm = declaredModes.get(rel.split(path.sep).join('/'));
        if (dm == null) files.push({ path: rel, size: st.size, mode: null, modeSource: 'unlisted', executable: true, setuid: false, sha256: sha256File(p) });
        else files.push({ path: rel, size: st.size, mode: (dm & 0o7777).toString(8), modeSource: 'archive-header', executable: (dm & 0o111) !== 0, setuid: (dm & 0o6000) !== 0, sha256: sha256File(p) });
      }
      else problems.push(`special file ${rel}`);
    }
  };
  walk(realRoot);
  for (const f of files) if (f.setuid) problems.push(`setuid/setgid bit on ${f.path}`);
  return { root: realRoot, files, links, problems };
}

/** Mach-O / ELF / PE / script detection by content (for choosing which extracted files must be scanned). */
export function fileKind(abs) {
  const fd = fs.openSync(abs, 'r'); const b = Buffer.alloc(4); const n = fs.readSync(fd, b, 0, 4, 0); fs.closeSync(fd);
  if (n < 2) return 'other';
  if (n === 4) {
    const m = b.readUInt32BE(0);
    if ([0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe, 0xcafebabe, 0xcafebabf].includes(m)) return 'macho';
    if (m === 0x7f454c46) return 'elf';
  }
  if (b[0] === 0x4d && b[1] === 0x5a) return 'pe';
  if (b[0] === 0x23 && b[1] === 0x21) return 'script';
  return 'other';
}
const SCRIPT_EXT = /\.(sh|bash|zsh|pl|pm|py|rb|js|mjs|cjs|php|lua|ps1|bat|cmd|command|plugin|cgi)$/i;
/**
 * Shebang-less, extension-less scripts (nikto's *.plugin files are Perl with neither): the first 16 KiB of a NUL-free
 * file is sniffed with Armor's own Perl language sniffs (`sniff` = scan.mjs sniffScriptLanguage, passed in so this
 * module still loads when the scanner does not). Closes a coverage gap — such files were never analysed.
 */
export function sniffsAsScript(abs, sniff) {
  if (typeof sniff !== 'function') return null;
  let head;
  try { const fd = fs.openSync(abs, 'r'); try { const b = Buffer.alloc(16384); head = b.subarray(0, fs.readSync(fd, b, 0, b.length, 0)); } finally { fs.closeSync(fd); } } catch { return null; }
  if (!head.length || head.subarray(0, 8192).includes(0)) return null;
  return sniff(head);
}
/** Which files of an extracted tree the gate must scan: executables, libraries, scripts (by kind, mode, name or content). */
export function mustScan(root, f, { sniff = null } = {}) {
  const k = fileKind(path.join(root, f.path));
  if (k === 'macho' || k === 'elf' || k === 'pe' || k === 'script' || f.executable || SCRIPT_EXT.test(f.path) || /\.(dylib|so|jnilib|node)$/i.test(f.path)) return true;
  return !!sniffsAsScript(path.join(root, f.path), sniff);
}

/**
 * ROLE of a file inside an upstream tree (2026-11-17). Recorded on every scan; it never removes a file from scanning
 * and never removes a finding. Non-shipped roles are content Little Brother neither ships nor executes while
 * packaging or building (container recipes, CI configuration, test suites and fixtures, fuzz corpora, documentation).
 * Everything else — including build scripts (configure, Makefile, *.sh the build runs) — is 'shipped' and is judged
 * at full severity. A path-based role can be spoofed by an upstream, so a role only ever caps a CRITICAL verdict at
 * 'warn': the file still fails the gate, the tool stays quarantined, and every finding stays on the acknowledgement list.
 */
export const FILE_ROLES = Object.freeze([
  { role: 'ci-config', re: /(^|\/)(\.github|\.circleci|\.buildkite)\/|(^|\/)(\.gitlab-ci\.yml|\.travis\.yml|\.?appveyor\.yml[^/]*|azure-pipelines[^/]*\.yml|Jenkinsfile|\.cirrus\.yml)$/i },
  { role: 'container-recipe', re: /(^|\/)(Dockerfile|Containerfile)[^/]*$|\.dockerfile$|(^|\/)docker\//i },
  { role: 'test-fixture', re: /(^|\/)(fuzz|fuzzing|corpus|corpora|testdata)\/|(^|\/)tests?\/(data|images|files|fixtures|samples)\/|(^|\/)t\/images\//i },
  { role: 'test-asset', re: /(^|\/)(t|test|tests|testing|__tests__|spec)\/|(^|\/)test_[^/]*\.py$|_test\.(go|py|c|rs)$|\.t$/i },
  { role: 'doc-asset', re: /(^|\/)(doc|docs|documentation|man)\/|(^|\/)share\/doc\/|\.(md|rst|pdf|[1-8])$/i },
]);
export const NON_SHIPPED_ROLES = Object.freeze(FILE_ROLES.map((r) => r.role));
export function fileRole(relPath) {
  const p = String(relPath ?? '').replace(/\\/g, '/');
  if (p.startsWith('(archive) ')) return { role: 'archive', reason: 'the downloaded archive itself' };
  for (const r of FILE_ROLES) if (r.re.test(p)) return { role: r.role, reason: `path matches ${r.role} pattern` };
  return { role: 'shipped', reason: 'default: shipped or executed (program, library, runtime file or build script)' };
}

// ---------------------------------------------------------------------------------------------------------------
// 5. Static scan with Scripture Armor itself
// ---------------------------------------------------------------------------------------------------------------
/** Scan one file with Armor's scan.mjs. Never throws: a scanner failure is a recorded 'unscanned-engine-error'. */
/**
 * Kill every process whose command line names this store's scan workdir (the Ghidra wrapper, launch.sh and the JVM).
 * Needed because scan.mjs's timeout SIGKILLs only the analyzeHeadless wrapper: the JVM is re-parented, keeps the
 * stdio pipes open, and the scan never settles (observed 2026-11-17 on a 19 MB Go binary).
 */
export function killScanWork(storeDir) {
  const pat = path.join(storeDir, 'scan-work').replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const r = run('/usr/bin/pgrep', ['-f', pat]);
  const pids = String(r.stdout ?? '').split('\n').map(Number).filter((p) => p && p !== process.pid);
  for (const pid of pids) { try { process.kill(pid, 'SIGKILL'); } catch {} }
  return pids;
}

export async function armorScan(abs, opts = {}) {
  // Size cap (2026-11-17, portable runtimes): a binary larger than opts.ghidraMaxBytes is NOT handed to Ghidra on this
  // host — the same-size Node 26 bin/node already exceeded a 900 s Ghidra timeout here (8 GB host). The verdict is the
  // same one a timeout gives (unscanned-engine-error, never a pass), with the reason recorded; a partial record may be
  // attached beside it below. Never applies to a non-binary.
  let isBin = false;
  if (opts.ghidraMaxBytes) { try { isBin = ['macho', 'elf', 'pe'].includes(fileKind(abs)); } catch { isBin = false; } }
  const res = isBin && opts.ghidraMaxBytes && fs.statSync(abs).size > opts.ghidraMaxBytes
    ? { verdict: 'unscanned-engine-error', error: `ENGINE_NOT_ATTEMPTED: ${fs.statSync(abs).size} bytes exceeds this host's Ghidra cap (${opts.ghidraMaxBytes} bytes); a full analysis needs a larger host (the same-size node 26 binary hit the 900 s Ghidra timeout on this 8 GB Mac on 2026-11-17)` }
    : await armorScanOnce(abs, opts);
  if (opts.role && opts.role !== 'shipped' && opts.role !== 'archive') {
    res.role = opts.role;
    if (NON_SHIPPED_ROLES.includes(opts.role) && res.verdict === 'critical') {
      res.roleAdjusted = { from: 'critical', to: 'warn', role: opts.role, reason: `${opts.role}: content Little Brother neither ships nor executes while packaging/building; a critical verdict is capped at warn — the file still fails the gate (quarantine), and every finding stays listed for acknowledgement` };
      res.verdict = 'warn';
      res.summary = `flagged by Armor scan (${res.engine}): critical, capped at warn for role ${opts.role}`;
    }
  }
  // Bounded partial analysis (opt-in): only for a binary whose full analysis failed. Attached BESIDE the verdict,
  // which stays 'unscanned-engine-error'; a partial record can never make a file pass.
  if (res.verdict === 'unscanned-engine-error' && opts.partialOnEngineError && ['macho', 'elf', 'pe'].includes(fileKind(abs))) {
    try {
      // 'static' (scan-rules/3): no Ghidra at all — tables read by nm/otool inside the sandbox plus pure byte parsing.
      const partialImpl = opts.partialScanImpl ?? (opts.partialMode === 'static'
        ? async (file, o) => (await import('./scan.mjs')).scanBinaryStaticPartial(await binaryStaticTables(file, { scratch: opts.partialScratch }), o)
        : (await import('./scan.mjs')).scanBinaryPartial);
      const rec = await partialImpl(abs, { policy: opts.policy, storeDir: opts.storeDir, targetSha: sha256File(abs), engineError: res.error });
      res.partial = { label: 'PARTIAL analysis (load-only) — not a scan result, never a pass', verdict: rec.verdict, confidence: rec.analysis_confidence, engine: `${rec.engine?.name ?? '?'} ${rec.engine?.version ?? ''} rules ${rec.engine?.rules ?? '?'}`.trim(), counts: rec.counts,
        findings: (rec.findings ?? []).map((f) => ({ rule: f.rule, severity: f.severity, location: f.location, detail: f.detail ?? null })), shortfalls: rec.shortfalls ?? [], durationMs: rec.duration_ms ?? null };
    } catch (e) {
      res.partial = { label: 'PARTIAL analysis attempted and failed', verdict: 'partial-failed', error: String(e.code ? `${e.code}: ${e.message}` : e.message).slice(0, 600) };
    }
  }
  return res;
}

/** Execution / download / persistence texts searched for in a binary's bytes (static-string-indicator, inventory only). */
export const STATIC_INDICATORS = Object.freeze([
  ['process-execution', ['os/exec.(*Cmd).Start', 'syscall.Exec', 'syscall.forkExec', 'os.StartProcess', '/bin/sh', '/bin/bash', 'sh -c', 'bash -c', 'posix_spawn', 'std::process::Command']],
  ['code-loading', ['plugin.Open', 'dlopen', 'NSCreateObjectFileImageFromMemory']],
  ['download', ['curl ', 'wget ', 'net/http.(*Client).Do', 'chmod +x', 'chmod 755']],
  ['persistence', ['LaunchAgents', 'LaunchDaemons', 'launchctl', 'crontab', '/etc/systemd', '/etc/init.d', 'osascript', 'CurrentVersion\\Run']],
]);
/**
 * Read a binary's tables WITHOUT executing or disassembling it: the dynamic import table (`nm -u`) and linked libraries
 * (`otool -L`), both run inside the gate sandbox (no network, writes only to a scratch dir); Go build information,
 * indicator texts and URL strings by pure byte parsing in this process. Input to scan.mjs scanBinaryStaticPartial.
 */
export async function binaryStaticTables(abs, { scratch = null } = {}) {
  const tmp = scratch ?? fs.mkdtempSync(path.join(os.tmpdir(), 'lb-static-'));
  const own = !scratch;
  try {
    const nm = await runSandboxed(['/usr/bin/nm', '-u', abs], { writable: [tmp], timeoutMs: 300000 });
    if (nm.code !== 0 || nm.timedOut) throw gateError('STATIC_TABLES', `nm -u failed (exit ${nm.code}${nm.timedOut ? ', timed out' : ''}): ${nm.stderr.slice(-300)}`);
    const imports = [...new Set(nm.stdout.split('\n').map((l) => l.trim()).filter((l) => l && !l.endsWith(':')))];
    const ot = await runSandboxed(['/usr/bin/otool', '-L', abs], { writable: [tmp], timeoutMs: 300000 });
    const libs = ot.code === 0 ? [...new Set(ot.stdout.split('\n').filter((l) => /^\s/.test(l)).map((l) => l.trim().split(' (')[0]).filter(Boolean))] : [];
    const buf = fs.readFileSync(abs);
    const { parseGoBuildInfo } = await import('./scan.mjs');
    const indicators = [];
    for (const [kind, tokens] of STATIC_INDICATORS) {
      for (const token of tokens) {
        const needle = Buffer.from(token, 'latin1'); let count = 0; let at = buf.indexOf(needle);
        while (at >= 0 && count < 1000) { count++; at = buf.indexOf(needle, at + needle.length); }
        if (count) indicators.push({ kind, token, count });
      }
    }
    const urls = [...new Set((buf.toString('latin1').match(/https?:\/\/[A-Za-z0-9.-]+(?::\d+)?(?:\/[\x21-\x7e]{0,80})?/g) ?? []))].slice(0, 200);
    return { imports, libs, goBuildInfo: parseGoBuildInfo(buf), indicators, urls, tools: 'nm/otool (Xcode cctools) in sandbox-exec' };
  } finally { if (own) fs.rmSync(tmp, { recursive: true, force: true }); }
}

async function armorScanOnce(abs, { policy, storeDir, scanFileImpl = null, executable = false, watchdogMs = null } = {}) {
  let scanFile = scanFileImpl; let rulesVersion = null;
  try {
    if (!scanFile) { const m = await import('./scan.mjs'); scanFile = m.scanFile; rulesVersion = m.SCAN_RULES_VERSION; }
  } catch (e) { return { verdict: 'scanner-unavailable', error: String(e.message) }; }
  try {
    // Gate watchdog: the policy timeout plus a grace period, enforced here because scan.mjs cannot stop the JVM.
    const limit = watchdogMs ?? ((policy?.scan?.timeout_s ?? 600) + 120) * 1000;
    const scanning = Promise.resolve().then(() => scanFile(abs, { policy, storeDir })).then((v) => ({ v }), (e) => ({ e }));
    let timer; const watchdog = new Promise((res) => { timer = setTimeout(() => res({ watchdog: true }), limit); });
    const first = await Promise.race([scanning, watchdog]); clearTimeout(timer);
    if (first.watchdog) {
      const killed = storeDir ? killScanWork(storeDir) : [];
      await Promise.race([scanning, new Promise((res) => setTimeout(res, Math.min(30000, limit)))]);
      return { verdict: 'unscanned-engine-error', error: `ENGINE_TIMEOUT (gate watchdog after ${Math.round(limit / 1000)} s; scan.mjs's own timeout did not stop the analysis — killed ${killed.length} scan process(es))` };
    }
    if (first.e) throw first.e;
    const { cls, record } = first.v;
    const findings = (record.findings ?? []).map((f) => ({ rule: f.rule, severity: f.severity, location: f.location, detail: f.detail ?? null }));
    const engine = `${record.engine?.name ?? 'unknown'} ${record.engine?.version ?? ''} rules ${record.engine?.rules ?? rulesVersion ?? '?'}`.replace(/\s+/g, ' ').trim();
    let verdict = record.verdict;
    // A data-class verdict means "not code": acceptable only for a file that is not executable.
    if (cls === 'data' && executable) verdict = 'executable-not-analysed';
    return { cls, verdict, engine, confidence: record.analysis_confidence ?? null, counts: record.counts ?? null, findings, shortfalls: (record.shortfalls ?? []).map((s) => ({ kind: s.kind, what: s.what ?? s.packer ?? null, disposition: s.disposition ?? null })), durationMs: record.duration_ms ?? null,
      summary: verdict === 'pass' ? `no findings by Armor scan (${engine}) at or above the gate threshold` : verdict === 'not-applicable' ? `data class (not code) per Armor scan (${engine})` : `flagged by Armor scan (${engine}): ${verdict}` };
  } catch (e) {
    return { verdict: 'unscanned-engine-error', error: String(e.code ? `${e.code}: ${e.message}` : e.message).slice(0, 600) };
  }
}
export const SCAN_OK = (s) => s && (s.verdict === 'pass' || s.verdict === 'not-applicable');

// Owner scan standard (2026-11-19): FULL Ghidra analysis, EVERY time. An
// incomplete scan ('unscanned-engine-error' — Ghidra did not finish) is NEVER
// admissible and NEVER owner-releasable: not a partial-scan policy, not a
// static-partial admission, for this dist or any future one. The scan seat must
// be a host that can finish the analysis (this 8 GB Mac cannot for the 147 MB
// node binary). decide() treats an incomplete scan as HARD, like a provenance
// failure — an owner acknowledgement cannot release it.
export const SCAN_STANDARD = Object.freeze({
  id: 'full-ghidra-required', setBy: 'owner', at: '2026-11-19',
  rule: 'A distribution is admissible only with a COMPLETE Armor/Ghidra analysis from a host that can finish it. No partial-scan policy; no static-partial admission; an unscanned-engine-error is hard-quarantined, not owner-releasable.',
});
/** An INCOMPLETE analysis (the scan engine did not finish). Never admissible per SCAN_STANDARD. */
// FIXTURE ARCHIVE MEMBERS (owner ruling, 2026-11-20, gate Run 2 exiftool t/images/EXE.a): Ghidra refuses a static
// library (ar archive) as a whole ("No load spec found"), so the code inside it was never analysed. No exception covers
// a member that classes as executable code: inside a fixture tree, each code member is extracted (in the sandbox) and
// analysed like any other binary; the archive passes only when every member is analysed or is data. Its scan becomes
// the worst member verdict, every member finding listed as "<member>: <location>", and the original refusal is kept.
export const FIXTURE_TREE = /(^|\/)(t|test|tests|fixtures)\//;
export function isArArchive(abs) {
  try { const fd = fs.openSync(abs, 'r'); try { const b = Buffer.alloc(8); return fs.readSync(fd, b, 0, 8, 0) === 8 && b.toString('latin1') === '!<arch>\n'; } finally { fs.closeSync(fd); } } catch { return false; }
}
export const needsMemberAnalysis = (rel, abs, scan) => FIXTURE_TREE.test(rel) && scan?.verdict === 'unscanned-engine-error' && /import-refused|No load spec/.test(scan.error ?? '') && isArArchive(abs);
const MEMBER_RANK = { 'not-applicable': 0, pass: 1, warn: 2, critical: 3 };
/** `scanMember(abs, kind)` -> a scan result (armorScan); `scratch` is a directory the sandbox may write. */
export async function analyseArchiveMembers(abs, scan, { scratch, scanMember }) {
  fs.mkdirSync(scratch, { recursive: true, mode: 0o700 });
  const dir = fs.mkdtempSync(path.join(fs.realpathSync(scratch), 'ar-members-'));
  try {
    const x = await runSandboxed(['/usr/bin/ar', 'x', abs], { writable: [dir], cwd: dir, timeoutMs: 120000 });
    if (x.code !== 0) return { ...scan, memberAnalysis: { archiveRefusal: scan.error, error: `ar x failed (exit ${x.code}): ${(x.stderr || x.stdout).slice(-300)}` } };
    const members = [];
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      const m = path.join(dir, ent.name);
      if (!ent.isFile()) { members.push({ member: ent.name, kind: 'not-a-regular-file', scan: { verdict: 'unscanned-engine-error', error: 'archive member is not a regular file' } }); continue; }
      const kind = fileKind(m); const sha256 = sha256File(m); const bytes = fs.statSync(m).size;
      const ms = kind === 'other' ? { verdict: 'not-applicable', cls: 'data', summary: 'archive member classes as data (no executable magic, no shebang)' } : await scanMember(m, kind);
      members.push({ member: ent.name, bytes, sha256, kind, scan: ms });
    }
    const memberAnalysis = { archiveRefusal: scan.error, members: members.map((m) => ({ member: m.member, bytes: m.bytes ?? null, sha256: m.sha256 ?? null, kind: m.kind, verdict: m.scan.verdict, engine: m.scan.engine ?? null, error: m.scan.error ?? null, findings: (m.scan.findings ?? []).length })) };
    const unanalysed = members.filter((m) => !(m.scan.verdict in MEMBER_RANK));
    if (!members.length || unanalysed.length) return { ...scan, memberAnalysis: { ...memberAnalysis, incomplete: members.length ? unanalysed.map((m) => m.member) : 'archive has no members' } };
    const worst = members.reduce((w, m) => (MEMBER_RANK[m.scan.verdict] > MEMBER_RANK[w] ? m.scan.verdict : w), 'not-applicable');
    const findings = members.flatMap((m) => (m.scan.findings ?? []).map((f) => ({ ...f, location: `${m.member}: ${f.location}` })));
    const engines = [...new Set(members.map((m) => m.scan.engine).filter(Boolean))].join(' + ') || 'member classification';
    return { cls: 'binary', verdict: worst, engine: engines, confidence: members.every((m) => m.scan.confidence !== 'partial') ? 'full' : 'partial', findings,
      summary: `fixture archive analysed member by member (${members.length} member(s): ${members.map((m) => `${m.member}=${m.scan.verdict}`).join(', ')}); Ghidra had refused the archive as a whole`, memberAnalysis };
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
}
export const SCAN_INCOMPLETE = (s) => Boolean(s) && s.verdict === 'unscanned-engine-error';

// ---------------------------------------------------------------------------------------------------------------
// 6. Decision, owner acknowledgement, quarantine
// ---------------------------------------------------------------------------------------------------------------
/** Canonical JSON (sorted keys) for signing acknowledgements. */
export function canonicalJson(v) {
  if (Array.isArray(v)) return `[${v.map(canonicalJson).join(',')}]`;
  if (v && typeof v === 'object') return `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canonicalJson(v[k])}`).join(',')}}`;
  return JSON.stringify(v);
}
/** The exact findings an owner would have to acknowledge for an entry (scan findings only). */
/**
 * NAMED EXCEPTIONS (owner rulings, 2026-11-20) — the same rule the gate chain judged by:
 *  - fixture-exception: inside a fixture tree (t/, test/, tests/, fixtures/), an executable-not-analysed file whose
 *    content the scanner classed as data — executable by mode bits only.
 *  - fuzz-corpus-exception: inside tests/oss-fuzz/ or tests/data/, a file whose Ghidra outcome is no-observations —
 *    void if the same bytes also sit outside the test tree; a file that analyses as code is a normal scan result.
 * Each excepted file is listed individually for the owner's acknowledgement (rule = the exception kind). Any other
 * executable-not-analysed or engine-error file is never owner-releasable.
 */
const FUZZ_TREE = /(^|\/)tests\/(oss-fuzz|data)\//; const TEST_TREE = /(^|\/)(t|tests?|fixtures)\//;
export function namedException(s, scans = []) {
  const v = s.scan?.verdict;
  if (v === 'executable-not-analysed' && FIXTURE_TREE.test(s.path) && s.scan?.cls === 'data') return { kind: 'fixture-exception', basis: 'fixture tree; content classes as data; executable by mode bits only' };
  if (v === 'unscanned-engine-error' && FUZZ_TREE.test(s.path) && /exporter produced no observations/.test(s.scan?.error ?? '')
    && !scans.some((y) => y !== s && y.sha256 && y.sha256 === s.sha256 && !TEST_TREE.test(y.path))) return { kind: 'fuzz-corpus-exception', basis: 'fuzz corpus; Ghidra no-observations; the bytes ship only inside the test tree' };
  return null;
}

export function findingsToAcknowledge(scans) {
  const out = [];
  for (const s of scans) {
    if (SCAN_OK(s.scan)) continue;
    const ex = namedException(s, scans);
    if (ex) { out.push({ file_sha256: s.sha256, path: s.path, rule: ex.kind, severity: 'exception', location: '(whole file)', detail: ex.basis }); continue; }
    if (!s.scan?.findings?.length || !['warn', 'critical'].includes(s.scan.verdict)) {
      out.push({ file_sha256: s.sha256, path: s.path, rule: `verdict:${s.scan?.verdict}`, severity: 'gate', location: '(whole file)' });
      // A partial (load-only) record never replaces the verdict row, but its own non-info facts must be acknowledged too.
      for (const f of s.scan?.partial?.findings ?? []) if (f.severity !== 'info') out.push({ file_sha256: s.sha256, path: s.path, rule: `partial:${f.rule}`, severity: f.severity, location: f.location });
      continue;
    }
    for (const f of s.scan.findings) if (f.severity !== 'info' || s.scan.verdict === 'warn') out.push({ file_sha256: s.sha256, path: s.path, rule: f.rule, severity: f.severity, location: f.location });
  }
  return out;
}
const findingKey = (f) => `${f.file_sha256}|${f.rule}|${f.severity}|${f.location}`;

/**
 * Verify an owner acknowledgement: schema, tool, artifact sha256, an Ed25519 signature by the pinned owner key over the
 * canonical JSON of everything but `signature`, and coverage of EVERY finding. Returns { valid, reasons }.
 */
export function verifyOwnerAck(ack, { tool, artifactSha256, findings, ownerKeyPem }) {
  const reasons = [];
  if (!ownerKeyPem) return { valid: false, reasons: ['owner-ack key not provisioned (littlebrother/supply/owner-ack-key.pub.pem): no owner release is possible'] };
  if (!ack || ack.schema !== OWNER_ACK_SCHEMA) return { valid: false, reasons: ['not an owner acknowledgement'] };
  if (ack.tool !== tool) reasons.push('acknowledgement names a different tool');
  if (ack.artifact_sha256 !== artifactSha256) reasons.push('acknowledgement names different artifact bytes');
  if (!ack.acknowledged_by || !ack.acknowledged_at || !ack.statement) reasons.push('acknowledgement must name who, when and what statement');
  try {
    const { signature, ...body } = ack;
    const ok = cryptoVerify(null, Buffer.from(canonicalJson(body)), createPublicKey(ownerKeyPem), Buffer.from(String(signature ?? ''), 'base64'));
    if (!ok) reasons.push('owner signature does not verify');
  } catch (e) { reasons.push(`owner signature unusable: ${e.message}`); }
  const acked = new Set((ack.findings ?? []).map(findingKey));
  const missing = findings.filter((f) => !acked.has(findingKey(f)));
  if (missing.length) reasons.push(`${missing.length} finding(s) not acknowledged, e.g. ${missing.slice(0, 3).map((f) => `${f.path}: ${f.rule} @ ${f.location}`).join('; ')}`);
  return { valid: reasons.length === 0, reasons };
}

/**
 * Gate decision for one artifact entry. Provenance / checksum / signature failures quarantine and can NEVER be
 * acknowledged away; scan findings quarantine unless a valid owner acknowledgement covers every one.
 */
export function decide(entry, { ack = null, ownerKeyPem = null } = {}) {
  const hard = []; const scanReasons = []; const incompleteScan = []; const exceptions = [];
  if (!entry.origin?.sha256 || !HEX64.test(entry.origin.sha256)) hard.push('origin not recorded');
  if (entry.checksum?.status !== 'verified') hard.push(`checksum ${entry.checksum?.status ?? 'missing'}${entry.checksum?.detail ? `: ${entry.checksum.detail}` : ''}`);
  const sigs = entry.signatures?.length ? entry.signatures : [{ kind: 'none', status: 'not-checked' }];
  for (const sig of sigs) {
    if (sig.status === 'verified' || (sig.status === 'none-published' && !sig.publisherSigns)) continue;
    // A noted leg passes only for the tool its exception names, and only while that exception's condition holds.
    { const x = SIGNATURE_EXCEPTIONS[entry.tool]; if (x && sig.status === x.to && sig.kind === x.kind && x.holds(sigs)) continue; }
    hard.push(sig.publisherSigns ? `publisher signs (${sig.kind}) but the signature was not verified (${sig.status})` : `signature/attestation ${sig.kind}: ${sig.status}${sig.detail ? ` (${String(sig.detail).slice(0, 200)})` : ''}`);
  }
  if (entry.extraction?.problems?.length) hard.push(...entry.extraction.problems.map((p) => `extraction: ${p}`));
  const scans = entry.scans ?? [];
  if (!scans.length) scanReasons.push('no Armor scan recorded');
  for (const s of scans) if (!SCAN_OK(s.scan)) {
    const line = `${s.path}: ${s.scan?.verdict}${s.scan?.error ? ` (${s.scan.error})` : ''}${s.scan?.roleAdjusted ? ` [role ${s.scan.role}: critical capped at warn]` : s.scan?.role ? ` [role ${s.scan.role}]` : ''}${s.scan?.partial ? ` [partial: ${s.scan.partial.verdict}]` : ''}`;
    const ex = namedException(s, scans);
    if (ex) { scanReasons.push(`${line} [NAMED ${ex.kind.toUpperCase()}: ${ex.basis}]`); exceptions.push({ path: s.path, kind: ex.kind }); continue; }
    // Owner ruling (2026-11-20): an executable-not-analysed file outside every named exception is never owner-releasable.
    if (s.scan?.verdict === 'executable-not-analysed') { incompleteScan.push(`${line} [EXECUTABLE NOT ANALYSED outside every named exception — not owner-releasable]`); continue; }
    // SCAN_STANDARD: an incomplete analysis is hard — never owner-releasable.
    if (SCAN_INCOMPLETE(s.scan)) incompleteScan.push(`${line} [INCOMPLETE SCAN — ${SCAN_STANDARD.id}: a complete Ghidra analysis from a host that can finish it is required; not owner-releasable]`);
    else scanReasons.push(line);
  }
  if (hard.length || incompleteScan.length) return { status: 'quarantined', releasable: false, ...(exceptions.length ? { namedExceptions: exceptions } : {}), reasons: [...hard, ...incompleteScan, ...scanReasons], ...(incompleteScan.length ? { scanStandard: SCAN_STANDARD.id, incompleteScan: incompleteScan.length } : {}) };
  if (!scanReasons.length) return { status: 'admitted', releasable: null, reasons: [] };
  const toAck = findingsToAcknowledge(scans);
  if (ack) {
    const v = verifyOwnerAck(ack, { tool: entry.tool, artifactSha256: entry.origin.sha256, findings: toAck, ownerKeyPem });
    if (v.valid) return { status: 'owner-released', releasable: true, ...(exceptions.length ? { namedExceptions: exceptions } : {}), reasons: scanReasons, ownerAck: { by: ack.acknowledged_by, at: ack.acknowledged_at, digest: createHash('sha256').update(canonicalJson(ack)).digest('hex') } };
    return { status: 'quarantined', releasable: true, reasons: [...scanReasons, ...v.reasons.map((r) => `owner acknowledgement rejected: ${r}`)], findingsToAcknowledge: toAck.length };
  }
  return { status: 'quarantined', releasable: true, ...(exceptions.length ? { namedExceptions: exceptions } : {}), reasons: scanReasons, findingsToAcknowledge: toAck.length, ownerRelease: 'requires an owner-signed acknowledgement of every finding (none supplied)' };
}

/** Move files into <staging>/quarantine/<tool>/ with a reason record. Never deletes. */
export function quarantine(staging, tool, absPaths, decision) {
  const qdir = path.join(staging, 'quarantine', tool);
  fs.mkdirSync(qdir, { recursive: true, mode: 0o700 });
  const moved = [];
  for (const p of absPaths) {
    if (!fs.existsSync(p)) continue;
    const dest = path.join(qdir, path.basename(p));
    if (fs.existsSync(dest)) throw gateError('QUARANTINE_EXISTS', `${dest} already exists`);
    fs.renameSync(p, dest); moved.push(dest);
  }
  fs.writeFileSync(path.join(qdir, 'QUARANTINE.json'), `${JSON.stringify({ tool, at: new Date().toISOString(), decision, moved }, null, 2)}\n`);
  return { dir: qdir, moved };
}

// ---------------------------------------------------------------------------------------------------------------
// 7. Behaviour helpers + inventory
// ---------------------------------------------------------------------------------------------------------------
/** otool -L: classify every linked library as system, bundled (@rpath/@loader_path/@executable_path) or foreign. */
export function linkedLibraries(file) {
  const r = run('/usr/bin/otool', ['-L', file]);
  if (r.status !== 0) return { status: 'error', detail: r.stderr.trim() };
  // Fat binaries print one "<file> (architecture X):" header per slice; those are not dependencies.
  const libs = r.stdout.split('\n').filter((l) => /^\s/.test(l)).map((l) => l.trim().split(' (')[0]).filter(Boolean);
  const cls = (l) => (/^\/(usr\/lib|System)\//.test(l) ? 'system' : /^@(rpath|loader_path|executable_path)\//.test(l) ? 'bundled' : 'foreign');
  const entries = [...new Set(libs)].map((l) => ({ lib: l, class: cls(l) }));
  return { status: entries.some((e) => e.class === 'foreign') ? 'foreign-dependency' : 'ok', libs: entries };
}

/**
 * Read the inventory. A MISSING file is an empty inventory (the gate's first record creates it); a file that exists but
 * cannot be read or parsed throws INVENTORY_UNREADABLE — so a corrupt inventory is never silently replaced by
 * recordInventory() and never read as "nothing recorded". readGateState() is the strict form the package step uses.
 */
export function loadInventory(file = INVENTORY_FILE) {
  let text;
  try { text = fs.readFileSync(file, 'utf8'); } catch (e) {
    if (e.code === 'ENOENT') return { schema: INVENTORY_SCHEMA, updated: null, tools: {} };
    throw gateError('INVENTORY_UNREADABLE', `${file}: ${e.code ?? e.message}`);
  }
  try { return JSON.parse(text); } catch (e) { throw gateError('INVENTORY_UNREADABLE', `${file}: not JSON (${e.message})`); }
}

// ---------------------------------------------------------------------------------------------------------------
// 8. Packaging admission (2026-11-17, owner requirement)
// ---------------------------------------------------------------------------------------------------------------
// The package step (lb-assemble-toolkit.mjs) includes a third-party tool ONLY when its gate state is 'admitted', which
// requires ALL of: security (every scan clean, or every finding covered by a verified owner acknowledgement), provenance
// (checksum + signatures verified; never acknowledgeable), licence (an evidence-backed decision that redistribution in a
// paid commercial bundle is allowed — 'yes'; 'no' and 'needs-owner-decision' exclude), and an owner ADMISSION
// acknowledgement: Ed25519-signed by the pinned owner key over the tool, platform, exact artifact sha256, the licence
// decision and the sha256 of every licence file it rests on. The stored status string is never trusted alone: every
// condition is recomputed from the record. Unreadable gate state fails the build closed.
export const ADMISSION_SCHEMA = 'scripture-armor.lb-supply-admission/1';
export const LICENCE_DECISIONS = Object.freeze(['yes', 'no', 'needs-owner-decision']);

/** Strict read of the gate state for packaging: missing, unreadable, unparseable or wrong-schema state throws. */
export function readGateState(file = INVENTORY_FILE) {
  let inv;
  try { inv = JSON.parse(fs.readFileSync(file, 'utf8')); } catch (e) { throw gateError('GATE_STATE_UNREADABLE', `supply-gate state ${file} is unreadable (${e.code ?? e.message}) — the package step fails closed`); }
  if (!inv || inv.schema !== INVENTORY_SCHEMA || !inv.tools || typeof inv.tools !== 'object') throw gateError('GATE_STATE_UNREADABLE', `supply-gate state ${file} is not ${INVENTORY_SCHEMA} — the package step fails closed`);
  return inv;
}

/** The owner key pinned for acknowledgements/admissions, or null when it has not been provisioned. */
export function readOwnerKey(file = OWNER_ACK_KEY_FILE) {
  try { return fs.readFileSync(file, 'utf8'); } catch { return null; }
}

/** Verify an owner ADMISSION acknowledgement for one tool/platform/artifact and licence decision. */
export function verifyAdmission(adm, { tool, platform, artifactSha256, licence, ownerKeyPem }) {
  const reasons = [];
  if (!ownerKeyPem) return { valid: false, reasons: ['owner key not provisioned (littlebrother/supply/owner-ack-key.pub.pem): no tool can be admitted'] };
  if (!adm || adm.schema !== ADMISSION_SCHEMA) return { valid: false, reasons: ['no owner admission acknowledgement'] };
  if (adm.tool !== tool || adm.platform !== platform) reasons.push('admission names a different tool/platform');
  if (adm.artifact_sha256 !== artifactSha256) reasons.push('admission names different artifact bytes');
  if (adm.licence_decision !== 'yes' || adm.licence_decision !== licence?.redistribution) reasons.push('admission does not carry the recorded licence decision \'yes\'');
  const want = (licence?.evidence ?? []).map((e) => e.sha256).sort();
  if (JSON.stringify([...(adm.licence_evidence_sha256 ?? [])].sort()) !== JSON.stringify(want)) reasons.push('admission does not name exactly the recorded licence evidence files');
  if (!adm.acknowledged_by || !adm.acknowledged_at || !adm.statement) reasons.push('admission must name who, when and what statement');
  try {
    const { signature, ...body } = adm;
    if (!cryptoVerify(null, Buffer.from(canonicalJson(body)), createPublicKey(ownerKeyPem), Buffer.from(String(signature ?? ''), 'base64'))) reasons.push('owner signature on the admission does not verify');
  } catch (e) { reasons.push(`owner signature unusable: ${e.message}`); }
  return { valid: reasons.length === 0, reasons };
}

/**
 * Packaging decision for one inventory record and the exact bytes the catalog pins. Returns { admitted, reasons }.
 * admitted is true ONLY when the stored state is 'admitted' AND security, provenance, licence and the owner admission
 * all re-verify from the record itself.
 */
export function packagingAdmission(rec, { tool, platform, sha256, ownerKeyPem = readOwnerKey() } = {}) {
  if (!rec) return { admitted: false, reasons: [`no supply-gate record for ${tool}/${platform}`] };
  const reasons = [];
  if (rec.gate?.status !== 'admitted') reasons.push(`gate state is '${rec.gate?.status ?? 'unknown'}', not 'admitted'`);
  let d;
  try { d = decide(rec, { ack: rec.scanAck ?? null, ownerKeyPem }); } catch (e) { d = { status: 'error', reasons: [e.message] }; }
  if (!['admitted', 'owner-released'].includes(d.status)) reasons.push(`security/provenance do not clear: ${(d.reasons ?? []).slice(0, 3).join('; ')}`);
  const scanned = (rec.scans ?? []).find((s) => s.sha256 === sha256);
  if (!scanned) reasons.push(`the catalog-pinned bytes (${String(sha256).slice(0, 12)}…) are not bytes the supply gate scanned`);
  else if (!SCAN_OK(scanned.scan) && d.status !== 'owner-released') reasons.push(`the catalog-pinned bytes were not cleared by the scan (${scanned.scan?.verdict})`);
  const lic = rec.licence ?? {};
  if (!LICENCE_DECISIONS.includes(lic.redistribution)) reasons.push('no licence redistribution decision recorded');
  else if (lic.redistribution !== 'yes') reasons.push(`licence redistribution in a paid commercial bundle: '${lic.redistribution}'`);
  if (lic.redistribution === 'yes' && !(lic.evidence ?? []).length) reasons.push('licence decision has no licence-file evidence (path + sha256)');
  const adm = verifyAdmission(rec.admission ?? null, { tool, platform, artifactSha256: rec.origin?.sha256, licence: lic, ownerKeyPem });
  if (!adm.valid) reasons.push(...adm.reasons.map((r) => `owner admission: ${r}`));
  return { admitted: reasons.length === 0, reasons };
}
/** Merge one tool/platform record into the inventory (atomic write). */
export function recordInventory(tool, platform, record, file = INVENTORY_FILE) {
  const inv = loadInventory(file);
  if (inv.schema !== INVENTORY_SCHEMA) throw gateError('INVENTORY_SCHEMA', `${file} is not ${INVENTORY_SCHEMA}`);
  inv.tools[tool] ??= {}; inv.tools[tool][platform] = record; inv.updated = new Date().toISOString();
  const tmp = `${file}.tmp-${process.pid}`;
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(tmp, `${JSON.stringify(inv, null, 2)}\n`); fs.renameSync(tmp, file);
  return inv;
}

export function gateError(code, message) { const e = new Error(`${code}: ${message}`); e.code = code; return e; }
