// node-runtime.mjs — the Node runtime Scripture Armor carries inside its bundle.
//
// Build side (build-standalone.mjs): stageBundledNode copies a pinned Node
// distribution into <bundle>/runtime/node (bin/node, LICENSE, and any
// @rpath library the binary loads relative to itself), proves it runs and has
// the post-quantum APIs Armor needs, and returns the record that BUNDLE.json
// pins (version, sha256 of every staged file, portability).
//
// Run side (launch.mjs, dashboard.mjs, vaultd.mjs, the native app, the mac
// installers): a process started from a bundle must be the bundled runtime,
// and that runtime's bytes must match BUNDLE.json. Anything else is refused;
// there is no fallback to a Node found on PATH or in Homebrew.
//
// Imports only the Node standard library so it can run first.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';

export const NODE_RUNTIME_SCHEMA = 'scripture-armor.node-runtime/1';
// v26.13.1: current Node 26 Active LTS ("Lithium") security release (2026-11-10). Release builds must bundle the
// official nodejs.org distribution of exactly this version, admitted by the supply-chain gate (runtime-admission.mjs).
export const PINNED_NODE_VERSION = 'v26.13.1';
// Oldest Node a TEST-ONLY build (--allow-nonportable-node) may carry: Armor's engines field (>=24).
export const MIN_TEST_NODE_MAJOR = 24;
export const NODE_RUNTIME_DIR = 'runtime/node';
export const NODE_BIN_REL = `${NODE_RUNTIME_DIR}/bin/${process.platform === 'win32' ? 'node.exe' : 'node'}`;
export const NODE_LICENSE_REL = `${NODE_RUNTIME_DIR}/LICENSE`;

function sha256File(file) {
  const h = crypto.createHash('sha256'), fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0)), buf = Buffer.alloc(1 << 20);
  try { let n; while ((n = fs.readSync(fd, buf, 0, buf.length, null))) h.update(buf.subarray(0, n)); return h.digest('hex'); }
  finally { fs.closeSync(fd); }
}

// Mach-O dependency list (darwin only). Returns install names, minus the
// binary's own id line.
function machoDependencies(file) {
  const r = spawnSync('/usr/bin/otool', ['-L', file], { encoding: 'utf8', timeout: 30000 });
  if (r.status !== 0) throw new Error('release refused: cannot inspect Node runtime libraries: ' + (r.stderr || '').trim());
  const deps = r.stdout.split('\n').slice(1).map((l) => l.trim().split(' (compatibility')[0]).filter(Boolean);
  // A dylib lists its own install name (LC_ID_DYLIB) first; it is not a dependency.
  const id = spawnSync('/usr/bin/otool', ['-D', file], { encoding: 'utf8', timeout: 30000 }).stdout?.split('\n')[1]?.trim();
  return id ? deps.filter((d) => d !== id) : deps;
}
function machoRpaths(file) {
  const r = spawnSync('/usr/bin/otool', ['-l', file], { encoding: 'utf8', timeout: 30000 });
  if (r.status !== 0) return [];
  const out = [], lines = r.stdout.split('\n');
  for (let i = 0; i < lines.length; i++) if (/cmd LC_RPATH/.test(lines[i])) { const m = /path (.+) \(offset/.exec(lines[i + 2] || ''); if (m) out.push(m[1].trim()); }
  return out;
}
const SYSTEM_LIB = /^(\/usr\/lib\/|\/System\/Library\/)/;

// Resolve the libraries a Node binary loads relative to itself (@rpath,
// @loader_path, @executable_path). Those travel with the runtime; absolute
// non-system libraries cannot, and make the runtime non-portable.
export function inspectNodeBinary(nodeBin) {
  const real = fs.realpathSync(nodeBin);
  if (process.platform !== 'darwin') return { real, bundled: [], external: [] };
  const bundled = new Map(), external = new Set();
  const visit = (file, loaderDir, rpaths) => {
    for (const dep of machoDependencies(file)) {
      if (SYSTEM_LIB.test(dep)) continue;
      let resolved = null;
      if (dep.startsWith('@rpath/')) {
        for (const rp of rpaths) {
          const cand = path.join(rp.replace(/^@loader_path|^@executable_path/, loaderDir), dep.slice('@rpath/'.length));
          if (fs.existsSync(cand)) { resolved = cand; break; }
        }
        if (!resolved) throw new Error('release refused: Node runtime library cannot be resolved: ' + dep);
      } else if (dep.startsWith('@loader_path/') || dep.startsWith('@executable_path/')) {
        resolved = path.join(loaderDir, dep.replace(/^@(loader|executable)_path\//, ''));
      } else { external.add(dep); continue; }
      const realDep = fs.realpathSync(resolved), rel = path.relative(path.dirname(path.dirname(real)), realDep);
      if (rel.startsWith('..') || path.isAbsolute(rel)) throw new Error('release refused: Node runtime library escapes its distribution: ' + dep);
      if (!bundled.has(rel)) { bundled.set(rel, realDep); visit(realDep, path.dirname(realDep), [...machoRpaths(realDep), ...rpaths]); }
    }
  };
  visit(real, path.dirname(real), machoRpaths(real));
  return { real, bundled: [...bundled].map(([rel, source]) => ({ rel, source })), external: [...external].sort() };
}

// Runs a Node binary (never the one running this build) and proves version
// and post-quantum API support.
export function probeNode(nodeBin) {
  const probe = "const c=require('node:crypto');if(typeof c.encapsulate!=='function'||typeof c.decapsulate!=='function')process.exit(3);c.generateKeyPairSync('ml-kem-768');c.generateKeyPairSync('ml-dsa-65');process.stdout.write(JSON.stringify({version:process.version,platform:process.platform,arch:process.arch}))";
  const r = spawnSync(nodeBin, ['-e', probe], { encoding: 'utf8', timeout: 30000, env: { PATH: '/usr/bin:/bin' } });
  if (r.error || r.signal || r.status !== 0) throw new Error('release refused: Node runtime does not run or lacks ML-KEM-768/ML-DSA-65: ' + (r.error?.message || r.stderr || `exit ${r.status}`).toString().trim().slice(0, 300));
  return JSON.parse(r.stdout);
}

// Locate a distribution's LICENSE: <dist>/LICENSE beside bin/.
export function defaultNodeLicense(nodeBin) {
  return path.join(path.dirname(path.dirname(fs.realpathSync(nodeBin))), 'LICENSE');
}

export function stageBundledNode({ nodeBin, licenseFile, out, allowNonPortable = false, expectVersion = PINNED_NODE_VERSION }) {
  if (!nodeBin || !fs.existsSync(nodeBin)) throw new Error('release refused: a Node runtime to bundle is required (--node-bin or --node-dist)');
  const info = inspectNodeBinary(nodeBin);
  const license = licenseFile || defaultNodeLicense(nodeBin);
  if (!fs.existsSync(license) || !fs.statSync(license).isFile() || !/Node\.js|node contributors/i.test(fs.readFileSync(license, 'utf8').slice(0, 4096))) throw new Error('release refused: Node LICENSE missing or unrecognised: ' + license);
  const probed = probeNode(info.real);
  // expectVersion null = TEST-ONLY build: any Node >= MIN_TEST_NODE_MAJOR, recorded as found (never release-eligible).
  if (expectVersion === null ? Number(probed.version.slice(1).split('.')[0]) < MIN_TEST_NODE_MAJOR : probed.version !== expectVersion) throw new Error(`release refused: bundled Node must be ${expectVersion ?? `>= v${MIN_TEST_NODE_MAJOR}`}, got ${probed.version}`);
  if (probed.platform !== process.platform || probed.arch !== process.arch) throw new Error('release refused: Node runtime platform mismatch');
  const portable = info.external.length === 0;
  if (!portable && !allowNonPortable) throw new Error('release refused: Node runtime depends on libraries outside the bundle (' + info.external.join(', ') + '); use an official self-contained Node distribution, or --allow-nonportable-node for a local test build');
  const dest = path.join(out, NODE_RUNTIME_DIR);
  if (fs.existsSync(dest)) throw new Error('release refused: Node runtime already staged: ' + dest);
  const binOut = path.join(out, NODE_BIN_REL);
  fs.mkdirSync(path.dirname(binOut), { recursive: true });
  fs.copyFileSync(info.real, binOut, fs.constants.COPYFILE_EXCL | fs.constants.COPYFILE_FICLONE); fs.chmodSync(binOut, 0o755);
  for (const { rel, source } of info.bundled) {
    const target = path.join(dest, rel);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.copyFileSync(source, target, fs.constants.COPYFILE_EXCL | fs.constants.COPYFILE_FICLONE); fs.chmodSync(target, 0o644);
  }
  fs.copyFileSync(license, path.join(out, NODE_LICENSE_REL), fs.constants.COPYFILE_EXCL); fs.chmodSync(path.join(out, NODE_LICENSE_REL), 0o644);
  // Prove the staged copy itself runs (catches a missing @rpath library).
  const staged = probeNode(binOut);
  if (staged.version !== probed.version) throw new Error('release refused: staged Node runtime does not run as ' + probed.version);
  const files = [NODE_BIN_REL, ...info.bundled.map((b) => `${NODE_RUNTIME_DIR}/${b.rel.split(path.sep).join('/')}`)].map((rel) => ({ path: rel, sha256: sha256File(path.join(out, rel)), size: fs.statSync(path.join(out, rel)).size }));
  return {
    schema: NODE_RUNTIME_SCHEMA, version: probed.version, platform: probed.platform, arch: probed.arch,
    binary: NODE_BIN_REL, sha256: files[0].sha256, size: files[0].size, files,
    license: NODE_LICENSE_REL, licenseSha256: sha256File(path.join(out, NODE_LICENSE_REL)),
    portable, externalLibraries: info.external, releaseEligible: portable,
  };
}

// ---------------------------------------------------------------------------
// Run side.

export function readBundleManifest(bundleRoot) {
  const file = path.join(bundleRoot, 'BUNDLE.json');
  if (!fs.existsSync(file)) return null;
  return JSON.parse(fs.readFileSync(file, 'utf8'));
}

// Verifies <bundle>/runtime/node against BUNDLE.json (both the runtime record
// and the bundle file records must agree with the bytes on disk). Returns the
// absolute path of the verified binary.
export function verifyBundledNode(bundleRoot) {
  const manifest = readBundleManifest(bundleRoot);
  if (!manifest) throw new Error('Not a packaged Scripture Armor bundle (no BUNDLE.json)');
  const rt = manifest.runtime?.node;
  if (!rt || rt.schema !== NODE_RUNTIME_SCHEMA || rt.binary !== NODE_BIN_REL || !Array.isArray(rt.files) || !rt.files.length) throw new Error('This Scripture Armor bundle carries no verified Node runtime; refusing to run on an unverified Node');
  const records = new Map((manifest.files || []).map((r) => [r.path, r]));
  for (const f of rt.files) {
    if (typeof f.path !== 'string' || !f.path.startsWith(NODE_RUNTIME_DIR + '/') || f.path.split('/').some((p) => !p || p === '.' || p === '..')) throw new Error('Invalid bundled Node runtime record');
    const rec = records.get(f.path);
    if (!rec || rec.sha256 !== f.sha256 || rec.size !== f.size) throw new Error('Bundled Node runtime record disagrees with BUNDLE.json: ' + f.path);
    const abs = path.join(bundleRoot, f.path), s = fs.lstatSync(abs);
    if (!s.isFile() || s.size !== f.size || sha256File(abs) !== f.sha256) throw new Error('Bundled Node runtime failed verification: ' + f.path);
  }
  return path.join(bundleRoot, NODE_BIN_REL);
}

// Guard for every entry point: inside a bundle, the running Node must be the
// verified bundled runtime. Outside a bundle (a source checkout) it is a no-op.
export function assertBundledNodeRuntime(bundleRoot, { execPath = process.execPath } = {}) {
  if (!fs.existsSync(path.join(bundleRoot, 'BUNDLE.json'))) return null;
  const expected = verifyBundledNode(bundleRoot);
  let running;
  try { running = fs.realpathSync(execPath); } catch { running = execPath; }
  if (running !== fs.realpathSync(expected)) throw new Error(`Scripture Armor must run on its bundled Node runtime (${expected}), not ${running}`);
  return expected;
}

