// lb-assemble-toolkit.mjs — assemble Little Brother's per-platform toolkit directory from the source catalog
// (littlebrother/toolkit.json, kind 'catalog') and LOCALLY PRESENT, authorized binaries (2026-11-17).
//
//   node lb-assemble-toolkit.mjs --out <new scratch dir> [--platform darwin-arm64] [--catalog <file>] [--templates <vetted dir>]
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
// SUPPLY GATE (2026-11-17, owner requirement): a shippable entry is copied ONLY when littlebrother/supply/inventory.json
// records the tool/platform as 'admitted' (or 'owner-released' with a verified owner acknowledgement) by
// lb-supply-gate.mjs AND one of that record's scanned files has exactly the catalog-pinned sha256. Anything else is
// excluded as 'not-admitted-by-supply-gate' — quarantined or ungated bytes are never packaged.
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { LB_TOOLKIT_SCHEMA, lbBinDir, platformKey, validateToolkitCatalog, validateToolkitManifest } from './lb-toolkit.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const sha = (p) => createHash('sha256').update(fs.readFileSync(p)).digest('hex');
const exeName = (name, platform) => (platform.startsWith('win32-') ? `${name}.exe` : name);
const SHIPPABLE = ['local-build', 'upstream-release'];

function regularFile(p) {
  const st = fs.lstatSync(p); // throws if missing
  if (st.isSymbolicLink() || !st.isFile()) throw new Error(`${p} is not a regular file (links are refused)`);
  return st;
}

/** Is this exact binary admitted by the supply gate? Returns null when admitted, else the reason. */
export function supplyGateRefusal(inventory, name, platform, sha256) {
  const rec = inventory?.tools?.[name]?.[platform];
  if (!rec) return `no supply-gate record for ${name}/${platform} in littlebrother/supply/inventory.json`;
  if (!['admitted', 'owner-released'].includes(rec.gate?.status)) return `supply gate status ${rec.gate?.status ?? 'unknown'}${rec.gate?.reasons?.length ? `: ${rec.gate.reasons.slice(0, 3).join('; ')}` : ''}`;
  if (!(rec.scans ?? []).some((s) => s.sha256 === sha256 && (['pass', 'not-applicable'].includes(s.scan?.verdict) || rec.gate.status === 'owner-released'))) return `the catalog-pinned bytes (${sha256.slice(0, 12)}…) are not the bytes the supply gate scanned and admitted`;
  return null;
}

export function assembleLbToolkit({ catalogFile = path.join(HERE, 'littlebrother', 'toolkit.json'), out, platform = platformKey(), templatesDir = null, inventoryFile = path.join(HERE, 'littlebrother', 'supply', 'inventory.json') } = {}) {
  if (!out || !path.isAbsolute(out)) throw new Error('assembly refused: --out must be an absolute path');
  if (fs.existsSync(out)) throw new Error(`assembly refused: ${out} already exists`);
  const catalog = JSON.parse(fs.readFileSync(catalogFile, 'utf8'));
  const problems = validateToolkitCatalog(catalog);
  if (problems.length) throw new Error(`assembly refused: catalog: ${problems.join('; ')}`);

  let inventory = null; try { inventory = JSON.parse(fs.readFileSync(inventoryFile, 'utf8')); } catch {}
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
    const gate = supplyGateRefusal(inventory, t.name, platform, e.sha256);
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
    entries.push({ name: t.name, version: t.version, path: `${lbBinDir(platform)}/${exeName(t.name, platform)}`, sha256: e.sha256, size: e.size,
      ...(e.upstreamSha256 ? { upstreamSha256: e.upstreamSha256 } : {}), supplyGate: inventory.tools[t.name][platform].gate.status, licence: t.licence, ...(t.licenceDecision ? { licenceDecision: t.licenceDecision } : {}),
      licenceFile: t.licenceFile, sourceUrl: t.source.sourceUrl, platforms: [platform], role: t.role, adapter: t.adapter, provenance: e.provenance, upstreamRelease: e.status === 'upstream-release' });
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
  const assembly = { schema: 'scripture-armor.lb-toolkit-assembly/1', platform, out, included, excluded, missingNotices, templates: templatesDir ? 'copied from --templates (caller vetted)' : 'none staged',
    releaseReady: missingNotices.length === 0 && excluded.length === 0, note: 'Assembled from local files only; nothing downloaded, installed, signed or executed.' };
  fs.writeFileSync(path.join(out, 'ASSEMBLY.json'), `${JSON.stringify(assembly, null, 2)}\n`);
  return assembly;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2); const opt = (k) => { const i = args.indexOf(k); return i >= 0 ? args[i + 1] : undefined; };
  try {
    const a = assembleLbToolkit({ out: opt('--out') && path.resolve(opt('--out')), platform: opt('--platform') ?? platformKey(), ...(opt('--catalog') ? { catalogFile: path.resolve(opt('--catalog')) } : {}), ...(opt('--inventory') ? { inventoryFile: path.resolve(opt('--inventory')) } : {}), templatesDir: opt('--templates') ? path.resolve(opt('--templates')) : null });
    console.log(JSON.stringify(a, null, 2));
  } catch (e) { console.error(e.message); process.exitCode = 1; }
}
