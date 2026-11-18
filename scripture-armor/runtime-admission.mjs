// runtime-admission.mjs — release builds bundle ONLY a runtime the supply-chain gate ADMITTED, and ship no Mach-O
// that loads code from outside the bundle (2026-11-17, owner request "Node portability").
//
// Why this exists: the 1.2.4 test builds bundled HOMEBREW's node. Homebrew splits node into a 68 KB launcher
// (bin/node) plus lib/libnode.147.dylib, and both link 21 dylibs under /opt/homebrew (libuv, openssl@3, icu4c@78,
// sqlite, ...). That is why the bundle carried "a separate launcher file": stageBundledNode copied the @rpath library
// next to the launcher. Such a runtime fails on any Mac without those exact Homebrew kegs. The official nodejs.org
// distribution is one self-contained binary linking only /usr/lib and /System libraries; there is no wrapper.
//
//   assertAdmittedNodeDist(dist, { platform })   gate record for tools.node[platform] must be 'admitted' with every
//                                                 condition re-verified (packagingAdmission), and the dist's bin/node
//                                                 and LICENSE bytes must be bytes the gate scanned/recorded.
//                                                 Runs BEFORE anything executes the candidate binary.
//   assertToolkitAdmitted(dir)                    every Little Brother toolkit binary staged by --lb-toolkit must be
//                                                 admitted (packagingAdmission) for exactly its staged bytes.
//   machoLinkage(root) / assertPortableMachO(root) every Mach-O under root may load only /usr/lib, /System or a
//                                                 path that resolves inside root (@rpath/@loader_path/@executable_path);
//                                                 an absolute LC_RPATH outside root is also refused.
// Node standard library + the gate module only.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { packagingAdmission, readGateState, readOwnerKey, INVENTORY_FILE } from './lb-supply-gate.mjs';

/** Gate platform id for an OS/arch (the ids recipes.mjs and the card use). */
export function gatePlatform(platform = process.platform, arch = process.arch) {
  const os = { darwin: 'darwin', linux: 'linux', win32: 'win' }[platform];
  if (!os || !['arm64', 'x64'].includes(arch)) return null;
  return `${os}-${arch}`;
}

const sha256File = (f) => crypto.createHash('sha256').update(fs.readFileSync(f)).digest('hex');

/**
 * Release-build admission of a Node distribution directory. Throws 'release refused: …' with every reason unless the
 * supply-gate record is admitted and the directory's bytes are the gated bytes. Returns the record facts used.
 */
export function assertAdmittedNodeDist(dist, { platform = gatePlatform(), inventoryFile = INVENTORY_FILE, ownerKeyPem = readOwnerKey() } = {}) {
  if (!dist || !fs.existsSync(dist) || !fs.statSync(dist).isDirectory()) throw new Error(`release refused: SCRIPTURE_NODE_DIST is not a directory: ${dist}`);
  if (!platform) throw new Error(`release refused: no supply-gate platform id for ${process.platform}-${process.arch}`);
  const binRel = platform.startsWith('win-') ? 'node.exe' : 'bin/node';
  const bin = path.join(dist, binRel); const lic = path.join(dist, 'LICENSE');
  for (const f of [bin, lic]) if (!fs.existsSync(f) || !fs.lstatSync(f).isFile()) throw new Error(`release refused: the Node distribution lacks ${path.relative(dist, f)} (or it is not a regular file)`);
  let inv;
  try { inv = readGateState(inventoryFile); } catch (e) { throw new Error(`release refused: ${e.message}`); }
  const rec = inv.tools?.node?.[platform];
  if (!rec) throw new Error(`release refused: no supply-gate record for node/${platform}; run the gate (lb-supply-run.mjs --tool node --platform ${platform})`);
  const binSha = sha256File(bin); const licSha = sha256File(lic);
  const reasons = [];
  const scanned = (rec.scans ?? []).find((s) => s.sha256 === binSha);
  if (!scanned) reasons.push(`${binRel} (sha256 ${binSha.slice(0, 12)}…) is not the bytes the gate scanned for node ${rec.version} ${platform}`);
  else if (!scanned.path.endsWith(`/${binRel}`)) reasons.push(`${binRel} matches gated bytes at an unexpected path (${scanned.path})`);
  if (!(rec.notices ?? []).some((n) => n.sha256 === licSha) && !(rec.scans ?? []).some((s) => s.sha256 === licSha)) reasons.push(`LICENSE (sha256 ${licSha.slice(0, 12)}…) is not the LICENSE the gate recorded`);
  const adm = packagingAdmission(rec, { tool: 'node', platform, sha256: binSha, ownerKeyPem });
  if (!adm.admitted) reasons.push(...adm.reasons);
  if (reasons.length) throw new Error(`release refused: the Node distribution is not ADMITTED by the supply-chain gate (node ${rec.version} ${platform}, gate state '${rec.gate?.status ?? 'unknown'}'):\n  - ${reasons.join('\n  - ')}`);
  return { platform, version: `v${rec.version}`, binary: binRel, sha256: binSha, licenseSha256: licSha, gateRecordedAt: rec.recordedAt };
}

const MACHO = [0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe, 0xcafebabe, 0xcafebabf];
function isMachO(f) {
  try { const fd = fs.openSync(f, 'r'); try { const b = Buffer.alloc(4); return fs.readSync(fd, b, 0, 4, 0) === 4 && MACHO.includes(b.readUInt32BE(0)); } finally { fs.closeSync(fd); } } catch { return false; }
}
const SYSTEM = /^\/(usr\/lib|System\/Library)\//;
const otool = (args) => spawnSync('/usr/bin/otool', args, { encoding: 'utf8', maxBuffer: 64 << 20, timeout: 60000 });

/** Load commands of one Mach-O (all slices): dependent libraries, LC_RPATHs, own install name. */
export function machoLoadCommands(file) {
  const l = otool(['-l', file]);
  if (l.status !== 0) return { error: (l.stderr || `otool exit ${l.status}`).trim() };
  const lines = l.stdout.split('\n'); const deps = new Set(); const rpaths = new Set(); let id = null;
  for (let i = 0; i < lines.length; i++) {
    const cmd = lines[i].match(/^\s*cmd (LC_\w+)/)?.[1]; if (!cmd) continue;
    const val = (key) => { for (let j = i + 1; j < Math.min(i + 6, lines.length); j++) { const m = lines[j].match(new RegExp(`^\\s*${key} (.+) \\(offset \\d+\\)`)); if (m) return m[1].trim(); } return null; };
    if (['LC_LOAD_DYLIB', 'LC_LOAD_WEAK_DYLIB', 'LC_REEXPORT_DYLIB', 'LC_LAZY_LOAD_DYLIB', 'LC_LOAD_UPWARD_DYLIB'].includes(cmd)) { const v = val('name'); if (v) deps.add(v); }
    else if (cmd === 'LC_RPATH') { const v = val('path'); if (v) rpaths.add(v); }
    else if (cmd === 'LC_ID_DYLIB') id = val('name');
  }
  return { deps: [...deps], rpaths: [...rpaths], id };
}

/** Every Mach-O under root and every load it would make from outside /usr/lib, /System or root. */
export function machoLinkage(root) {
  const realRoot = fs.realpathSync(root); const files = []; const violations = [];
  const inside = (p) => { let r; try { r = fs.realpathSync(p); } catch { return null; } return r === realRoot || r.startsWith(realRoot + path.sep) ? r : false; };
  const walk = (d) => { for (const e of fs.readdirSync(d, { withFileTypes: true })) { const p = path.join(d, e.name); if (e.isDirectory()) walk(p); else if (e.isFile() && isMachO(p)) files.push(p); } };
  walk(realRoot);
  for (const f of files) {
    const rel = path.relative(realRoot, f); const lc = machoLoadCommands(f);
    if (lc.error) { violations.push({ file: rel, load: '(unreadable)', why: `otool failed: ${lc.error.slice(0, 200)}` }); continue; }
    const dir = path.dirname(f);
    const expand = (p) => p.replace(/^@loader_path/, dir).replace(/^@executable_path/, dir);
    for (const rp of lc.rpaths) if (!rp.startsWith('@') && !SYSTEM.test(rp + '/') && !inside(rp)) violations.push({ file: rel, load: `LC_RPATH ${rp}`, why: 'absolute rpath outside the bundle' });
    for (const dep of lc.deps) {
      if (dep === lc.id || SYSTEM.test(dep)) continue;
      if (dep.startsWith('@rpath/')) {
        const hits = lc.rpaths.filter((rp) => rp.startsWith('@')).map((rp) => path.join(expand(rp), dep.slice(7))).map(inside).filter(Boolean);
        if (!hits.length) violations.push({ file: rel, load: dep, why: 'no @loader_path/@executable_path rpath resolves it inside the bundle' });
      } else if (dep.startsWith('@loader_path/') || dep.startsWith('@executable_path/')) {
        if (!inside(expand(dep))) violations.push({ file: rel, load: dep, why: 'resolves outside the bundle or to nothing' });
      } else violations.push({ file: rel, load: dep, why: 'absolute library outside /usr/lib and /System' });
    }
  }
  return { root: realRoot, machO: files.length, violations };
}

/** Release check: throws 'release refused: …' listing every foreign load. */
export function assertPortableMachO(root, { what = 'bundle' } = {}) {
  const r = machoLinkage(root);
  if (r.violations.length) {
    const shown = r.violations.slice(0, 25).map((v) => `${v.file} -> ${v.load} (${v.why})`);
    throw new Error(`release refused: ${r.violations.length} Mach-O load(s) in the ${what} reach outside /usr/lib, /System and the bundle:\n  - ${shown.join('\n  - ')}${r.violations.length > 25 ? `\n  … ${r.violations.length - 25} more` : ''}`);
  }
  return r;
}

/**
 * LITTLE BROTHER TOOLKIT build-time re-verification (2026-11-18): build-standalone calls this before staging a prepared toolkit directory, so
 * a toolkit directory that did not come out of lb-assemble-toolkit.mjs (or whose gate state changed since) cannot be packaged.
 * Every manifest tool must be admitted by packagingAdmission for exactly its manifest bytes, against the BUILD TREE's
 * own inventory and pinned owner key. Throws 'release refused: …' listing every refusal.
 */
export function assertToolkitAdmitted(toolkitDir, { platform = `${process.platform}-${process.arch}`, inventoryFile = INVENTORY_FILE, ownerKeyPem = readOwnerKey() } = {}) {
  const m = JSON.parse(fs.readFileSync(path.join(toolkitDir, 'toolkit.json'), 'utf8'));
  let inventory;
  try { inventory = readGateState(inventoryFile); } catch (e) { throw new Error(`release refused: Little Brother toolkit: ${e.message}`); }
  const refused = [];
  for (const t of m.tools ?? []) {
    const bin = path.join(toolkitDir, 'bin', platform, path.posix.basename(String(t.path)));
    let got = null;
    try { const st = fs.lstatSync(bin); if (st.isSymbolicLink() || !st.isFile()) throw new Error('not a regular file (links are refused)'); got = sha256File(bin); } catch (e) { refused.push(`${t.name}: ${e.message}`); continue; }
    if (got !== t.sha256) { refused.push(`${t.name}: staged bytes do not match the manifest`); continue; }
    const a = packagingAdmission(inventory?.tools?.[t.name]?.[platform] ?? null, { tool: t.name, platform, sha256: got, ownerKeyPem });
    if (!a.admitted) refused.push(`${t.name}: ${a.reasons.slice(0, 6).join('; ')}`);
  }
  if (refused.length) throw new Error(`release refused: Little Brother toolkit not admitted by the supply gate: ${refused.join(' | ')}`);
  return { platform, tools: (m.tools ?? []).map((t) => t.name) };
}
