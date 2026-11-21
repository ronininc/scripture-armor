// lb-assemble-toolkit.mjs — assemble Little Brother's per-platform toolkit directory from the source catalog
// (littlebrother/toolkit.json, kind 'catalog') and LOCALLY PRESENT, authorized binaries (2026-11-17).
//
//   node lb-assemble-toolkit.mjs --out <new scratch dir> [--platform darwin-arm64] [--catalog <file>] [--templates <vetted dir>]
//                                [--inventory <file>] [--payload-dir <gate payload folder>] [--notices-dir <dir of <tool>.THIRD-PARTY-NOTICES>]
//
// Output = exactly what `build-standalone.mjs --lb-toolkit <dir>` (stageLbToolkit) consumes:
//   <out>/toolkit.json               kind 'platform' manifest (validateToolkitManifest passes)
//   <out>/bin/<platform>/<tool>      copied bytes, re-hashed against the catalog pin (0755)
//   <out>/licenses/<tool>.LICENSE    copied licence text, re-hashed against the catalog pin
//   <out>/templates/…                only if --templates names an already-vetted directory
//   <out>/ASSEMBLY.json              what was included, what was not and why (missing / system-only / notices)
//
// Never downloads, never installs, never signs, never runs a tool. Refuses: an existing --out, a catalog that does not
// validate, a binary or licence whose bytes differ from the catalog pin, a symlinked source, and an assembly that ends
// with zero shippable tools (a toolkit with nothing in it is not a toolkit). Platform system binaries (e.g. Apple's
// /usr/bin/curl) are NEVER copied, whatever the catalog says: only 'local-build'/'upstream-release' entries ship.
// SUPPLY GATE (2026-11-17, owner requirement): a shippable entry is copied ONLY when lb-supply-gate.mjs
// packagingAdmission() admits it: the gate state in littlebrother/supply/inventory.json is 'admitted' AND security,
// provenance, licence (redistribution 'yes' with licence-file evidence) and an owner admission acknowledgement signed by
// the pinned owner key all re-verify from the record, for exactly the catalog-pinned bytes. Anything else — quarantined,
// owner-released-but-licence-undecided, ungated, or admitted without an owner key — is excluded as
// 'not-admitted-by-supply-gate'. Gate state that cannot be read fails the whole assembly closed (no output).
// INVENTORY CANDIDATES (2026-11-18): with --payload-dir <dir> (the gate's quarantine/payload folder, <dir>/<tool>/…)
// the assembler also proposes every single-binary upstream release the inventory records for this platform whose
// EXACT scanned bytes are found under <dir>/<tool>/ (sha256-matched, regular files only), with its licence text taken
// from the record's licence evidence (or notices) — again sha256-matched. A candidate is only a proposal: it goes
// through the very same packagingAdmission check as every catalog entry, so an unsigned / unadmitted tool is
// excluded with its reasons. Nothing is downloaded; a tool whose bytes are not present is listed as such.
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { LB_TOOLKIT_SCHEMA, PERMISSIVE_LICENCES, lbBinDir, platformKey, validateToolkitCatalog, validateToolkitManifest } from './lb-toolkit.mjs';
import { packagingAdmission, readGateState, readOwnerKey } from './lb-supply-gate.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const sha = (p) => createHash('sha256').update(fs.readFileSync(p)).digest('hex');
const exeName = (name, platform) => (platform.startsWith('win32-') ? `${name}.exe` : name);
const SHIPPABLE = ['local-build', 'upstream-release'];

function regularFile(p) {
  const st = fs.lstatSync(p); // throws if missing
  if (st.isSymbolicLink() || !st.isFile()) throw new Error(`${p} is not a regular file (links are refused)`);
  return st;
}

/** Is this exact binary admitted by the supply gate for packaging? Returns null when admitted, else the reason. */
export function supplyGateRefusal(inventory, name, platform, sha256, { ownerKeyPem = readOwnerKey() } = {}) {
  const a = packagingAdmission(inventory?.tools?.[name]?.[platform] ?? null, { tool: name, platform, sha256, ownerKeyPem });
  return a.admitted ? null : a.reasons.slice(0, 6).join('; ');
}

function findBySha(dir, wantSha, basename = null) {
  if (!dir || !fs.existsSync(dir)) return null;
  const stack = [dir];
  while (stack.length) {
    const d = stack.pop();
    for (const ent of fs.readdirSync(d, { withFileTypes: true })) {
      const p = path.join(d, ent.name);
      if (ent.isSymbolicLink()) continue;
      if (ent.isDirectory()) { stack.push(p); continue; }
      if (ent.isFile() && (!basename || ent.name === basename) && sha(p) === wantSha) return p;
    }
  }
  return null;
}

/**
 * Catalog entries proposed from the supply-gate inventory + a local payload folder (see header). Returns
 * { tools: [catalog tool entries], notes: [{ name, why }] } — notes say why a recorded tool could not be proposed.
 */
export function inventoryCandidates(inventory, { payloadDir, platform }) {
  const tools = []; const notes = [];
  for (const [name, byPlatform] of Object.entries(inventory?.tools ?? {})) {
    const rec = byPlatform?.[platform];
    if (!rec || rec.kind !== 'upstream-binary-release') continue;
    // the executable named like the tool (a binary whose analysis failed carries no cls, so match by name, not class)
    const bins = (rec.scans ?? []).filter((x) => !String(x.path).startsWith('(archive) ') && path.posix.basename(x.path) === name);
    if (bins.length !== 1) { notes.push({ name, why: `not a single-binary release (${bins.length} scanned files named ${name}); the toolkit layout ships one executable per tool` }); continue; }
    const bin = bins[0];
    const localPath = findBySha(path.join(payloadDir, name), bin.sha256, name);
    if (!localPath) { notes.push({ name, why: `the gated bytes (${bin.sha256.slice(0, 12)}…) are not present under ${path.join(payloadDir, name)}; nothing is downloaded here` }); continue; }
    const ev = [...(rec.licence?.redistribution === 'yes' ? rec.licence.evidence ?? [] : []), ...(rec.notices ?? [])];
    let licenceSource = null;
    for (const e of ev) { const p = findBySha(path.join(payloadDir, name), e.sha256, path.posix.basename(e.path)); if (p) { licenceSource = { path: p, sha256: e.sha256 }; break; } }
    if (!licenceSource) { notes.push({ name, why: 'no licence text from the gate record (licence evidence / notices) is present locally with its recorded sha256' }); continue; }
    const licence = String(rec.licence?.spdx ?? '').trim();
    const adm = rec.admission;
    const licenceDecision = adm?.acknowledged_by ? { approvedBy: adm.acknowledged_by, reference: `owner-signed supply-gate admission ${name}/${platform} (${adm.acknowledged_at}); licence proposal sha256 ${rec.licence?.proposalSha256 ?? 'n/a'}` } : null;
    if (!PERMISSIVE_LICENCES.includes(licence) && !licenceDecision) { notes.push({ name, why: `licence ${licence || '(none)'} is not pre-cleared and there is no owner admission` }); continue; }
    const st = fs.statSync(localPath);
    tools.push({ name, role: `supply-gate inventory candidate (${rec.displayName ?? name})`, version: rec.version, licence, licenceFile: `littlebrother/licenses/${name}.LICENSE`, licenceSource,
      ...(licenceDecision ? { licenceDecision } : {}), notices: { status: 'missing', required: typeof rec.obligations === 'string' ? rec.obligations : 'see the supply-gate record obligations' },
      adapter: { preferred: 'native', native: name, fallback: null }, linuxOnly: false, source: { project: rec.upstream ?? null, sourceUrl: rec.origin?.url, upstreamRelease: true },
      platforms: { [platform]: { status: 'upstream-release', localPath, sha256: bin.sha256, size: st.size, provenance: `official release ${rec.origin?.url} (artifact sha256 ${rec.origin?.sha256}); bytes = the supply gate's scanned ${bin.path}; found at ${localPath}` } } });
  }
  return { tools, notes };
}

// Build-time re-verification lives in runtime-admission.mjs (shipped with build-standalone); re-exported for callers.
export { assertToolkitAdmitted } from './runtime-admission.mjs';

export function assembleLbToolkit({ catalogFile = path.join(HERE, 'littlebrother', 'toolkit.json'), out, platform = platformKey(), templatesDir = null, inventoryFile = path.join(HERE, 'littlebrother', 'supply', 'inventory.json'), ownerKeyPem = readOwnerKey(), payloadDir = null, noticesDir = null } = {}) {
  if (noticesDir && (!path.isAbsolute(noticesDir) || !fs.existsSync(noticesDir))) throw new Error('assembly refused: --notices-dir must be an existing absolute directory');
  if (!out || !path.isAbsolute(out)) throw new Error('assembly refused: --out must be an absolute path');
  if (fs.existsSync(out)) throw new Error(`assembly refused: ${out} already exists`);
  const catalog = JSON.parse(fs.readFileSync(catalogFile, 'utf8'));
  // Fail closed: unreadable gate state refuses the whole assembly before anything is written.
  let inventory;
  try { inventory = readGateState(inventoryFile); } catch (e) { throw new Error(`assembly refused: ${e.message}`); }
  let candidateNotes = [];
  if (payloadDir) {
    if (!path.isAbsolute(payloadDir) || !fs.existsSync(payloadDir)) throw new Error('assembly refused: --payload-dir must be an existing absolute directory');
    const c = inventoryCandidates(inventory, { payloadDir, platform }); candidateNotes = c.notes;
    for (const t of c.tools) {
      const i = catalog.tools.findIndex((x) => x.name === t.name);
      if (i < 0) catalog.tools.push(t);
      else catalog.tools[i] = { ...catalog.tools[i], licence: t.licence, licenceSource: t.licenceSource, ...(t.licenceDecision ? { licenceDecision: t.licenceDecision } : {}), source: { ...catalog.tools[i].source, sourceUrl: t.source.sourceUrl, upstreamRelease: true }, platforms: { ...catalog.tools[i].platforms, [platform]: t.platforms[platform] } };
    }
  }
  const problems = validateToolkitCatalog(catalog);
  if (problems.length) throw new Error(`assembly refused: catalog: ${problems.join('; ')}`);
  const included = []; const excluded = []; const tools = [];
  for (const t of catalog.tools) {
    const e = t.platforms?.[platform];
    if (!e || !SHIPPABLE.includes(e.status)) {
      excluded.push({ name: t.name, status: e?.status ?? 'missing', why: e?.status === 'system-runtime-not-shippable' ? `platform system binary (${e.runtimePath}) — used at runtime only, never shipped: ${e.note ?? ''}`.trim() : (e?.need ?? 'no authorized binary for this platform') });
      continue;
    }
    if (t.linuxOnly && !platform.startsWith('linux-')) { excluded.push({ name: t.name, status: 'linux-only', why: 'Linux-only tool; on this platform it may run only through the opt-in container fallback' }); continue; }
    const st = regularFile(e.localPath);
    const got = sha(e.localPath);
    if (got !== e.sha256 || st.size !== e.size) throw new Error(`assembly refused: ${t.name} at ${e.localPath} does not match its catalog pin (sha256 ${got.slice(0, 12)}…, size ${st.size})`);
    const gate = supplyGateRefusal(inventory, t.name, platform, e.sha256, { ownerKeyPem });
    if (gate) { excluded.push({ name: t.name, status: 'not-admitted-by-supply-gate', why: gate }); continue; }
    regularFile(t.licenceSource.path);
    if (sha(t.licenceSource.path) !== t.licenceSource.sha256) throw new Error(`assembly refused: ${t.name} licence text at ${t.licenceSource.path} does not match its catalog pin`);
    tools.push({ t, e });
  }
  if (!tools.length) throw new Error(`assembly refused: no shippable tool for ${platform} (${excluded.map((x) => `${x.name}: ${x.status}`).join(', ')})`);

  const bin = path.join(out, 'bin', platform); const lic = path.join(out, 'licenses');
  fs.mkdirSync(bin, { recursive: true, mode: 0o755 }); fs.mkdirSync(lic, { recursive: true, mode: 0o755 });
  const entries = [];
  for (const { t, e } of tools) {
    const dest = path.join(bin, exeName(t.name, platform));
    fs.copyFileSync(e.localPath, dest, fs.constants.COPYFILE_EXCL); fs.chmodSync(dest, 0o755);
    if (sha(dest) !== e.sha256) throw new Error(`assembly refused: ${t.name} changed while copying`);
    fs.copyFileSync(t.licenceSource.path, path.join(lic, `${t.name}.LICENSE`), fs.constants.COPYFILE_EXCL);
    // THIRD-PARTY NOTICES (2026-11-21): a statically linked binary's admission obligations can require the notices of
    // every module linked into it. --notices-dir <dir> supplies <dir>/<tool>.THIRD-PARTY-NOTICES (a regular file, never
    // a link); it ships beside the licence (stageLbToolkit copies licenses/, BUNDLE.json pins it) and the tool's
    // notices status becomes 'present' with the file's sha256. No file = the status stays as the catalog said.
    let noticesFile = null;
    const nsrc = noticesDir ? path.join(noticesDir, `${t.name}.THIRD-PARTY-NOTICES`) : null;
    if (nsrc && fs.existsSync(nsrc)) {
      regularFile(nsrc);
      const ndest = path.join(lic, `${t.name}.THIRD-PARTY-NOTICES`);
      fs.copyFileSync(nsrc, ndest, fs.constants.COPYFILE_EXCL);
      noticesFile = { path: `littlebrother/licenses/${t.name}.THIRD-PARTY-NOTICES`, sha256: sha(ndest), from: nsrc };
      t.notices = { status: 'present', file: noticesFile.path, sha256: noticesFile.sha256 };
    }
    entries.push({ name: t.name, version: t.version, path: `${lbBinDir(platform)}/${exeName(t.name, platform)}`, sha256: e.sha256, size: e.size,
      ...(e.upstreamSha256 ? { upstreamSha256: e.upstreamSha256 } : {}), supplyGate: inventory.tools[t.name][platform].gate.status, licence: t.licence, ...(t.licenceDecision ? { licenceDecision: t.licenceDecision } : {}),
      licenceFile: t.licenceFile, ...(noticesFile ? { noticesFile: noticesFile.path, noticesSha256: noticesFile.sha256 } : {}), sourceUrl: t.source.sourceUrl, platforms: [platform], role: t.role, adapter: t.adapter, provenance: e.provenance, upstreamRelease: e.status === 'upstream-release' });
    included.push({ name: t.name, sha256: e.sha256, size: e.size, from: e.localPath, provenance: e.provenance, notices: t.notices?.status ?? null, supplyGate: inventory.tools[t.name][platform].gate.status });
  }
  if (templatesDir) {
    if (!path.isAbsolute(templatesDir) || fs.lstatSync(templatesDir).isSymbolicLink()) throw new Error('assembly refused: --templates must be an absolute, non-link directory');
    fs.cpSync(templatesDir, path.join(out, 'templates'), { recursive: true, errorOnExist: true, verbatimSymlinks: true });
  }
  const manifest = { schema: LB_TOOLKIT_SCHEMA, kind: 'platform', platform, assembledFrom: 'littlebrother/toolkit.json (catalog)', tools: entries };
  const bad = validateToolkitManifest(manifest, platform);
  if (bad.length) throw new Error(`assembly refused: produced manifest does not validate: ${bad.join('; ')}`);
  fs.writeFileSync(path.join(out, 'toolkit.json'), `${JSON.stringify(manifest, null, 2)}\n`);
  const missingNotices = catalog.tools.filter((t) => included.some((i) => i.name === t.name) && t.notices?.status === 'missing').map((t) => ({ name: t.name, required: t.notices.required }));
  const assembly = { schema: 'scripture-armor.lb-toolkit-assembly/1', platform, out, included, excluded, missingNotices, ...(payloadDir ? { payloadDir, notProposed: candidateNotes } : {}), templates: templatesDir ? 'copied from --templates (caller vetted)' : 'none staged',
    releaseReady: missingNotices.length === 0 && excluded.length === 0, note: 'Assembled from local files only; nothing downloaded, installed, signed or executed.' };
  fs.writeFileSync(path.join(out, 'ASSEMBLY.json'), `${JSON.stringify(assembly, null, 2)}\n`);
  return assembly;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2); const opt = (k) => { const i = args.indexOf(k); return i >= 0 ? args[i + 1] : undefined; };
  try {
    const a = assembleLbToolkit({ out: opt('--out') && path.resolve(opt('--out')), platform: opt('--platform') ?? platformKey(), ...(opt('--catalog') ? { catalogFile: path.resolve(opt('--catalog')) } : {}), ...(opt('--inventory') ? { inventoryFile: path.resolve(opt('--inventory')) } : {}), templatesDir: opt('--templates') ? path.resolve(opt('--templates')) : null, payloadDir: opt('--payload-dir') ? path.resolve(opt('--payload-dir')) : null, noticesDir: opt('--notices-dir') ? path.resolve(opt('--notices-dir')) : null });
    console.log(JSON.stringify(a, null, 2));
  } catch (e) { console.error(e.message); process.exitCode = 1; }
}
