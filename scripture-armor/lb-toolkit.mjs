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
