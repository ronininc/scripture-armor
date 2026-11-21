// lb-toolkit.mjs — the ONE canonical Little Brother native toolkit, shipped inside Scripture Armor's bundle
// (2026-11-16). Armor owns the binaries; Kingmaker discovers and verifies them in place and never copies them.
//
// Layout inside the standalone bundle (the directory holding BUNDLE.json):
//   littlebrother/toolkit.json                      manifest, schema scripture-armor.lb-toolkit/1 (below)
//   littlebrother/bin/<platform>-<arch>/<tool>[.exe] the tool binaries for THIS build's platform only
//   littlebrother/licenses/<tool>.LICENSE            upstream licence text shipped with each tool (attribution)
//   littlebrother/templates/…                        optional data (e.g. a pinned nuclei-templates subset)
// Every one of those files is ALSO a BUNDLE.json files[] record (path, size, mode, sha256), and the manifest itself
// is pinned there, so a changed manifest is detected the same way a changed binary is.
//
// Two forms share the schema (2026-11-17): the SOURCE CATALOG committed at littlebrother/toolkit.json (kind 'catalog':
// every tool, per platform, local bytes + provenance, or why it is missing — see validateToolkitCatalog) and the
// per-platform manifest a packaged build carries (kind 'platform', made by lb-assemble-toolkit.mjs from the catalog and
// staged over it by build-standalone --lb-toolkit). A bundle carrying only the catalog reports status 'absent'.
// toolkit.json = { schema, platform: 'darwin-arm64', tools: [ { name, version, path, sha256, size, licence,
//   licenceFile, sourceUrl, upstreamSha256?, platforms: [...], role?, licenceDecision? } ] }
//   sha256 is the hash AS SHIPPED (after Armor's own code signing); upstreamSha256 is the release artefact's hash so
//   provenance stays traceable after re-signing.
//
// Verification (loadPackagedToolkit) is fail-closed: an unpinned or modified manifest, a binary whose bytes differ from
// the manifest or BUNDLE.json, a symlink, a non-executable, a path outside littlebrother/bin/<platform>/, a non-
// permissive licence without a recorded owner decision, a forbidden tool, or ANY unknown file in the bin directory
// refuses the whole toolkit. Nothing is ever looked up on PATH. A developer toolkit (devToolkit) is labelled
// mode:'dev' and every report says "NOT packaged".
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import os from 'node:os';
import fs from 'node:fs';
import path from 'node:path';

export const LB_TOOLKIT_SCHEMA = 'scripture-armor.lb-toolkit/1';
export const LB_TOOLKIT_MANIFEST = 'littlebrother/toolkit.json';
export const platformKey = (platform = process.platform, arch = process.arch) => `${platform}-${arch}`;
export const lbBinDir = (platform = platformKey()) => `littlebrother/bin/${platform}`;
/** Licences Armor may ship without a further owner/legal decision (see proofs/little-brother/REPORT.md). */
export const PERMISSIVE_LICENCES = Object.freeze(['MIT', 'Apache-2.0', 'BSD-2-Clause', 'BSD-3-Clause', 'ISC', 'curl']);
/** Never shipped, whatever the manifest says (owner ruling: holehe forbidden). */
export const FORBIDDEN_TOOLS = Object.freeze(['holehe']);

const HEX64 = /^[a-f0-9]{64}$/;
const NAME = /^[a-z0-9][a-z0-9-]{0,40}$/;
const sha = (p) => createHash('sha256').update(fs.readFileSync(p)).digest('hex');
const exeName = (name, platform) => (platform.startsWith('win32-') ? `${name}.exe` : name);

/** Structural checks on a toolkit manifest for one platform. Returns a list of problems (empty = valid). */
export function validateToolkitManifest(m, platform = platformKey()) {
  const bad = [];
  if (!m || m.schema !== LB_TOOLKIT_SCHEMA) return [`toolkit manifest schema is not ${LB_TOOLKIT_SCHEMA}`];
  if (m.platform !== platform) bad.push(`toolkit is for ${m.platform}, this host is ${platform}`);
  if (!Array.isArray(m.tools)) return [...bad, 'toolkit manifest has no tools array'];
  const seen = new Set();
  for (const t of m.tools) {
    const n = t?.name;
    if (typeof n !== 'string' || !NAME.test(n)) { bad.push(`invalid tool name ${JSON.stringify(n)}`); continue; }
    if (seen.has(n)) bad.push(`${n}: duplicate entry`); seen.add(n);
    if (FORBIDDEN_TOOLS.includes(n)) bad.push(`${n}: forbidden tool`);
    if (t.path !== `${lbBinDir(platform)}/${exeName(n, platform)}`) bad.push(`${n}: path must be ${lbBinDir(platform)}/${exeName(n, platform)}`);
    if (!HEX64.test(t.sha256 ?? '')) bad.push(`${n}: sha256 missing or malformed`);
    if (t.upstreamSha256 !== undefined && !HEX64.test(t.upstreamSha256)) bad.push(`${n}: upstreamSha256 malformed`);
    if (!Number.isSafeInteger(t.size) || t.size <= 0) bad.push(`${n}: size missing`);
    if (typeof t.version !== 'string' || !t.version) bad.push(`${n}: version missing`);
    if (typeof t.sourceUrl !== 'string' || !/^https:\/\//.test(t.sourceUrl)) bad.push(`${n}: sourceUrl must be https`);
    if (!Array.isArray(t.platforms) || !t.platforms.includes(platform)) bad.push(`${n}: platforms does not list ${platform}`);
    if (typeof t.licence !== 'string' || !t.licence) bad.push(`${n}: licence missing`);
    else if (!PERMISSIVE_LICENCES.includes(t.licence) && !(t.licenceDecision?.approvedBy && t.licenceDecision?.reference)) bad.push(`${n}: ${t.licence} is not pre-cleared; needs licenceDecision { approvedBy, reference }`);
    if (t.licenceFile !== `littlebrother/licenses/${n}.LICENSE`) bad.push(`${n}: licenceFile must be littlebrother/licenses/${n}.LICENSE`);
  }
  return bad;
}

export const LB_TOOLKIT_PLATFORMS = Object.freeze(['darwin-arm64', 'darwin-x64', 'linux-x64', 'linux-arm64', 'win32-x64']);
/** Operating-system binary locations (Apple /usr/bin, /System; Windows System32): never copied into Armor. */
const SYSTEM_BINARY_DIRS = /^(\/usr\/bin\/|\/bin\/|\/usr\/sbin\/|\/sbin\/|\/usr\/libexec\/|\/System\/|[A-Za-z]:\\Windows\\)/i;
export const CATALOG_STATUSES = Object.freeze(['local-build', 'upstream-release', 'system-runtime-not-shippable', 'missing']);

/**
 * The source catalog (littlebrother/toolkit.json, kind 'catalog'): every tool, per platform, with the bytes Armor may
 * ship ('local-build'/'upstream-release' entries carry localPath + sha256 + size + provenance), platform system
 * binaries that may only be USED ('system-runtime-not-shippable'), and what is 'missing'. Returns problems (empty = ok).
 */
export function validateToolkitCatalog(c) {
  const bad = [];
  if (!c || c.schema !== LB_TOOLKIT_SCHEMA || c.kind !== 'catalog') return [`not a ${LB_TOOLKIT_SCHEMA} catalog`];
  if (!Array.isArray(c.tools)) return ['catalog has no tools array'];
  const seen = new Set();
  for (const t of c.tools) {
    const n = t?.name;
    if (typeof n !== 'string' || !NAME.test(n)) { bad.push(`invalid tool name ${JSON.stringify(n)}`); continue; }
    if (seen.has(n)) bad.push(`${n}: duplicate entry`); seen.add(n);
    if (FORBIDDEN_TOOLS.includes(n)) bad.push(`${n}: forbidden tool`);
    if (typeof t.licence !== 'string' || !t.licence) bad.push(`${n}: licence missing`);
    else if (!PERMISSIVE_LICENCES.includes(t.licence) && !(t.licenceDecision?.approvedBy && t.licenceDecision?.reference)) bad.push(`${n}: ${t.licence} is not pre-cleared; needs licenceDecision { approvedBy, reference }`);
    if (t.licenceFile !== `littlebrother/licenses/${n}.LICENSE`) bad.push(`${n}: licenceFile must be littlebrother/licenses/${n}.LICENSE`);
    if (!['native', 'linux-container'].includes(t.adapter?.preferred)) bad.push(`${n}: adapter.preferred must be native (or linux-container for a linuxOnly tool)`);
    if (t.adapter?.preferred === 'linux-container' && t.linuxOnly !== true) bad.push(`${n}: only a linuxOnly tool may prefer the container fallback`);
    if (typeof t.linuxOnly !== 'boolean') bad.push(`${n}: linuxOnly must be stated`);
    if (!t.source || typeof t.source.upstreamRelease !== 'boolean') bad.push(`${n}: source.upstreamRelease must be stated`);
    for (const [p, e] of Object.entries(t.platforms ?? {})) {
      if (!LB_TOOLKIT_PLATFORMS.includes(p)) { bad.push(`${n}: unknown platform ${p}`); continue; }
      if (!CATALOG_STATUSES.includes(e?.status)) { bad.push(`${n}/${p}: status must be one of ${CATALOG_STATUSES.join(', ')}`); continue; }
      if (t.linuxOnly && !p.startsWith('linux-') && e.status !== 'missing') bad.push(`${n}/${p}: a linuxOnly tool has no native ${p} build`);
      if (['local-build', 'upstream-release'].includes(e.status)) {
        if (!HEX64.test(e.sha256 ?? '') || !Number.isSafeInteger(e.size) || e.size <= 0 || typeof e.localPath !== 'string' || !path.isAbsolute(e.localPath) || typeof e.provenance !== 'string' || !e.provenance) bad.push(`${n}/${p}: shippable entries need localPath, sha256, size and provenance`);
        if (!t.licenceSource?.path || !HEX64.test(t.licenceSource?.sha256 ?? '')) bad.push(`${n}/${p}: shippable entries need licenceSource { path, sha256 }`);
        if (SYSTEM_BINARY_DIRS.test(String(e.localPath))) bad.push(`${n}/${p}: ${e.localPath} is a platform system binary; it can never be shipped (mark it system-runtime-not-shippable)`);
        if (e.status === 'upstream-release' && t.source.upstreamRelease !== true) bad.push(`${n}/${p}: upstream-release status but source.upstreamRelease is false`);
      }
    }
  }
  return bad;
}
function catalogSummary(c, platform) {
  return (c.tools ?? []).map((t) => `${t.name}: ${t.platforms?.[platform]?.status ?? 'missing'}`).join(', ');
}

/**
 * Verify the packaged toolkit in place. bundleRoot = the directory holding BUNDLE.json (on macOS
 * <App>.app/Contents/Resources/armor). Read-only: never writes, copies or executes anything.
 */
export function loadPackagedToolkit({ bundleRoot, platform = platformKey() } = {}) {
  const refuse = (...reasons) => ({ status: 'refused', mode: 'packaged', platform, bundleRoot, reasons, tools: {} });
  if (!bundleRoot || !path.isAbsolute(bundleRoot)) return refuse('bundle root must be an absolute path');
  let bundle; try { bundle = JSON.parse(fs.readFileSync(path.join(bundleRoot, 'BUNDLE.json'), 'utf8')); } catch { return refuse('BUNDLE.json missing or unreadable'); }
  if (bundle.schema !== 'scripture-armor.standalone-bundle/1' || !Array.isArray(bundle.files)) return refuse('BUNDLE.json is not a scripture-armor standalone bundle');
  const manifestFile = path.join(bundleRoot, LB_TOOLKIT_MANIFEST);
  if (!fs.existsSync(manifestFile)) return { status: 'absent', mode: 'packaged', platform, bundleRoot, reasons: [`${LB_TOOLKIT_MANIFEST} is not in this build`], tools: {} };
  const pins = new Map(bundle.files.filter((f) => typeof f?.path === 'string').map((f) => [f.path, f]));
  const mpin = pins.get(LB_TOOLKIT_MANIFEST);
  if (!mpin) return refuse(`${LB_TOOLKIT_MANIFEST} is not pinned in BUNDLE.json`);
  if (fs.lstatSync(manifestFile).isSymbolicLink() || sha(manifestFile) !== mpin.sha256) return refuse(`${LB_TOOLKIT_MANIFEST} does not match its BUNDLE.json pin`);
  let m; try { m = JSON.parse(fs.readFileSync(manifestFile, 'utf8')); } catch { return refuse('toolkit manifest is not JSON'); }
  // A build without --lb-toolkit carries only the source catalog (littlebrother/toolkit.json, kind 'catalog'): it
  // names tools but ships no binaries, so the toolkit is absent on this platform (never "refused", never "verified").
  if (m?.kind === 'catalog') {
    const bad = validateToolkitCatalog(m);
    if (bad.length) return refuse(...bad.map((b) => `catalog: ${b}`));
    return { status: 'absent', mode: 'packaged', platform, bundleRoot, reasons: [`this build ships the Little Brother toolkit catalog only: no binaries for ${platform} were staged (${catalogSummary(m, platform)})`], tools: {} };
  }
  const problems = validateToolkitManifest(m, platform);
  if (problems.length) return refuse(...problems);

  const binRel = lbBinDir(platform); const binDir = path.join(bundleRoot, ...binRel.split('/'));
  let realBin; try { realBin = fs.realpathSync(binDir); } catch { return refuse(`${binRel} is missing`); }
  if (fs.lstatSync(binDir).isSymbolicLink()) return refuse(`${binRel} must not be a link`);
  const listed = new Set(m.tools.map((t) => path.posix.basename(t.path)));
  const unknown = fs.readdirSync(binDir).filter((f) => !listed.has(f));
  if (unknown.length) return refuse(`unknown file(s) in ${binRel}: ${unknown.join(', ')}`);

  const reasons = []; const tools = {};
  for (const t of m.tools) {
    const file = path.join(bundleRoot, ...t.path.split('/'));
    let st; try { st = fs.lstatSync(file); } catch { reasons.push(`${t.name}: binary missing`); continue; }
    if (!st.isFile()) { reasons.push(`${t.name}: not a regular file (links are refused)`); continue; }
    if (path.dirname(fs.realpathSync(file)) !== realBin) { reasons.push(`${t.name}: resolves outside ${binRel}`); continue; }
    if (!platform.startsWith('win32-') && (st.mode & 0o111) === 0) { reasons.push(`${t.name}: not executable`); continue; }
    const pin = pins.get(t.path); const lic = pins.get(t.licenceFile);
    if (!pin) { reasons.push(`${t.name}: not pinned in BUNDLE.json`); continue; }
    if (!lic || !fs.existsSync(path.join(bundleRoot, ...t.licenceFile.split('/')))) { reasons.push(`${t.name}: licence text not shipped/pinned`); continue; }
    const got = sha(file);
    if (got !== t.sha256 || got !== pin.sha256 || st.size !== t.size) { reasons.push(`${t.name}: binary modified (sha256 ${got.slice(0, 12)}… does not match its pins)`); continue; }
    tools[t.name] = { path: file, sha256: got, version: t.version, licence: t.licence, sourceUrl: t.sourceUrl, upstreamSha256: t.upstreamSha256 ?? null,
      source: `packaged in Scripture Armor (${t.path})` };
  }
  if (reasons.length) return refuse(...reasons);
  return { status: 'verified', mode: 'packaged', platform, bundleRoot, binDir: realBin, reasons: [], tools };
}

/**
 * Developer toolkit: explicit absolute paths only (no PATH lookup), hashed at load, and labelled NOT packaged in every
 * report. For tests and the dev Mac; a packaged Armor never constructs one.
 */
export function devToolkit(tools = {}) {
  const out = {};
  for (const [name, t] of Object.entries(tools)) {
    if (!t?.path || !path.isAbsolute(t.path)) throw new Error(`dev toolkit: ${name} needs an absolute path (no PATH lookup)`);
    out[name] = { path: t.path, sha256: t.sha256 ?? sha(t.path), version: t.version ?? 'unknown', licence: t.licence ?? 'unknown', sourceUrl: t.sourceUrl ?? null,
      source: `DEV MODE — developer machine binary (${t.path}), NOT packaged` };
  }
  return { status: 'verified', mode: 'dev', platform: platformKey(), binDir: null, reasons: [], tools: out };
}

/**
 * Build-time staging: copy a prepared toolkit directory (toolkit.json + bin/<platform>/ + licenses/ [+ templates/])
 * into <out>/littlebrother, refusing any binary whose bytes do not match the manifest. build-standalone then pins
 * every staged file in BUNDLE.json. No downloads happen here — the caller supplies already-vetted files.
 */
export function stageLbToolkit(sourceDir, out, { platform = platformKey() } = {}) {
  const m = JSON.parse(fs.readFileSync(path.join(sourceDir, 'toolkit.json'), 'utf8'));
  const problems = validateToolkitManifest(m, platform);
  if (problems.length) throw new Error(`release refused: Little Brother toolkit: ${problems.join('; ')}`);
  const binSrc = path.join(sourceDir, 'bin', platform);
  const listed = new Set(m.tools.map((t) => path.posix.basename(t.path)));
  const extra = fs.readdirSync(binSrc).filter((f) => !listed.has(f));
  if (extra.length) throw new Error(`release refused: unlisted Little Brother binaries: ${extra.join(', ')}`);
  for (const t of m.tools) {
    const src = path.join(sourceDir, 'bin', platform, path.posix.basename(t.path));
    if (fs.lstatSync(src).isSymbolicLink() || sha(src) !== t.sha256) throw new Error(`release refused: ${t.name} does not match its manifest sha256`);
    if (!fs.existsSync(path.join(sourceDir, 'licenses', `${t.name}.LICENSE`))) throw new Error(`release refused: ${t.name} licence text missing`);
  }
  const dest = path.join(out, 'littlebrother');
  fs.mkdirSync(path.join(dest, 'bin'), { recursive: true });
  fs.cpSync(binSrc, path.join(dest, 'bin', platform), { recursive: true, errorOnExist: true });
  fs.cpSync(path.join(sourceDir, 'licenses'), path.join(dest, 'licenses'), { recursive: true, errorOnExist: true });
  if (fs.existsSync(path.join(sourceDir, 'templates'))) fs.cpSync(path.join(sourceDir, 'templates'), path.join(dest, 'templates'), { recursive: true, errorOnExist: true });
  fs.copyFileSync(path.join(sourceDir, 'toolkit.json'), path.join(dest, 'toolkit.json'));
  return { platform, tools: m.tools.map((t) => t.name) };
}

/**
 * RELEASE SIGNING OF THE STAGED TOOLKIT (2026-11-21, A4): notarization requires every nested Mach-O to carry the
 * Developer ID signature, so build-native-app.sh re-signs the staged Little Brother binaries. That changes their bytes,
 * and loadPackagedToolkit compares the shipped bytes to littlebrother/toolkit.json. This records the change, but only
 * when it is provably a signature change and nothing else:
 *   - the gate-admitted original (<sourceDir>/bin/<platform>/<tool>, already re-verified against the supply gate by
 *     assertToolkitAdmitted at staging) must still hash to the manifest's recorded upstream bytes;
 *   - `codesign --remove-signature` on copies of the shipped file and of the admitted original must give IDENTICAL bytes;
 *   - the shipped file must pass `codesign --verify --strict` and, when `team` is given, carry that TeamIdentifier.
 * Then sha256/size become the shipped bytes and upstreamSha256 keeps the admitted bytes. Anything else refuses.
 */
/**
 * codesign sizes the __LINKEDIT segment for the signature it writes and rewrites that segment's vmsize in the load
 * commands; `--remove-signature` does not restore the linker's value (measured 2026-11-21 on Go 1.2x linker-signed
 * binaries: 3 bytes differ, all inside this one 8-byte field; file size and every other byte identical). For the
 * signature-only comparison that ONE field is blanked in place, in a thin 64-bit little-endian Mach-O only. Anything
 * else (fat, 32-bit, no __LINKEDIT) is left untouched, so it must match byte-for-byte.
 */
export function blankLinkeditVmsize(buf) {
  if (buf.length < 32 || buf.readUInt32LE(0) !== 0xfeedfacf) return false;
  const ncmds = buf.readUInt32LE(16); let off = 32;
  for (let i = 0; i < ncmds && off + 8 <= buf.length; i++) {
    const cmd = buf.readUInt32LE(off); const size = buf.readUInt32LE(off + 4);
    if (size < 8) return false;
    if (cmd === 0x19 && buf.toString('latin1', off + 8, off + 24).replace(/\0+$/, '') === '__LINKEDIT') { buf.fill(0, off + 32, off + 40); return true; }
    off += size;
  }
  return false;
}

export function recordToolkitSigning(bundleOut, sourceDir, { platform = platformKey(), team = null } = {}) {
  const mf = path.join(bundleOut, 'littlebrother', 'toolkit.json');
  const m = JSON.parse(fs.readFileSync(mf, 'utf8'));
  if (m.kind !== 'platform') throw new Error('release refused: no staged Little Brother toolkit to record');
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'lb-sign-record-'));
  const strip = (src, name) => {
    const d = path.join(tmp, name); fs.copyFileSync(src, d); fs.chmodSync(d, 0o755);
    const r = spawnSync('/usr/bin/codesign', ['--remove-signature', d], { encoding: 'utf8' });
    if (r.status !== 0) throw new Error(`release refused: codesign --remove-signature failed for ${name}: ${r.stderr}`);
    const buf = fs.readFileSync(d); blankLinkeditVmsize(buf);
    return createHash('sha256').update(buf).digest('hex');
  };
  const changed = [];
  try {
    for (const t of m.tools) {
      const shipped = path.join(bundleOut, ...t.path.split('/'));
      const original = path.join(sourceDir, 'bin', platform, path.posix.basename(t.path));
      const upstream = t.upstreamSha256 ?? t.sha256;
      if (sha(original) !== upstream) throw new Error(`release refused: ${t.name}: the admitted original no longer matches its recorded bytes`);
      const now = sha(shipped);
      if (now === t.sha256) continue;
      if (strip(shipped, `${t.name}.shipped`) !== strip(original, `${t.name}.original`)) throw new Error(`release refused: ${t.name}: the shipped binary differs from the admitted bytes beyond its code signature`);
      const v = spawnSync('/usr/bin/codesign', ['--verify', '--strict', '--verbose=1', shipped], { encoding: 'utf8' });
      if (v.status !== 0) throw new Error(`release refused: ${t.name}: signature does not verify: ${v.stderr.trim()}`);
      if (team) {
        const d = spawnSync('/usr/bin/codesign', ['-dv', shipped], { encoding: 'utf8' });
        if (!new RegExp(`^TeamIdentifier=${team}$`, 'm').test(d.stderr)) throw new Error(`release refused: ${t.name}: not signed by team ${team}`);
      }
      t.upstreamSha256 = upstream; t.sha256 = now; t.size = fs.statSync(shipped).size;
      changed.push(t.name);
    }
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
  const bad = validateToolkitManifest(m, platform);
  if (bad.length) throw new Error(`release refused: recorded toolkit manifest does not validate: ${bad.join('; ')}`);
  fs.writeFileSync(mf, `${JSON.stringify(m, null, 2)}\n`);
  return { changed };
}
