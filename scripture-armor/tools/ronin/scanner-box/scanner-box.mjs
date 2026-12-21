// Ronin isolation scanner box — host side (Scripture Armor 1.3.0).
//
// Owner ruling 2026-12-09: Ronin detectors and scanners attack ONLY files
// inside an isolation box, and the box boundary is wrapped in post-quantum
// crypto so nothing escapes. See ARCHITECTURE.md beside this file.
//
// One run = one box:
//   1. A fresh 0700 box root in the OS temp dir: in/ (sealed samples),
//      work/ (the only writable place for the attack side), out/ (sealed
//      result only), keys/ (the box's ephemeral identity).
//   2. Two ephemeral v4 identities are minted (host + box): X25519 +
//      ML-KEM-768 key establishment, ChaCha20-Poly1305 AEAD, frames dual
//      signed Ed25519 + ML-DSA-65 (armor.mjs / pqc-wrap.mjs, unchanged).
//      Each authorized sample is sealed host -> box before it is written.
//   3. The worker runs under a deny-default macOS seatbelt profile: no
//      network, reads limited to the box + runtime + Ronin source, writes
//      limited to work/ and out/, exec limited to the Node binary.
//   4. The result must come back sealed box -> host and dual-signed by the
//      pinned box identity; anything else in out/ is an escape attempt and
//      is never read. A host canary outside the box and the Ronin source
//      tree are fingerprinted before/after; any change is a critical
//      box-escape finding and the run's result is refused.
//   5. The box root is destroyed. Fails closed: no seatbelt, running as
//      root, or no ML-KEM/ML-DSA runtime -> nothing is attacked.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { generateIdentityRecord, identityFromRecord, publicBlock, parsePublicBlock } from '../../../armor.mjs';
import { createPqcWrapCore } from '../../../pqc-wrap.mjs';
import { sealDesktopFile } from './sealed-box-file.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ARMOR_SRC = path.resolve(HERE, '..', '..', '..');
export const BOX_SCHEMA = 'ronin.scanner-box/1';
export const MODULE_IDS = Object.freeze(['persistence', 'credential-stores', 'evidence-tampering', 'lolbin-download', 'privilege-surface', 'minidump', 'dotnet-deserialization']);
const q = (v) => JSON.stringify(v);

export function boxAvailability() {
  if (process.platform !== 'darwin' || !fs.existsSync('/usr/bin/sandbox-exec')) return { ok: false, reason: 'No OS isolation sandbox on this system (macOS seatbelt required); nothing was attacked.' };
  if (process.getuid?.() === 0) return { ok: false, reason: 'Refusing to run the box as root; nothing was attacked.' };
  try { crypto.generateKeyPairSync('ml-kem-768'); crypto.generateKeyPairSync('ml-dsa-65'); } catch { return { ok: false, reason: 'ML-KEM-768 / ML-DSA-65 unavailable in this runtime; the box will not run unsealed.' }; }
  return { ok: true };
}

// The runtime's own linked libraries: package-manager builds of Node
// (Homebrew, MacPorts) link llhttp, icu, openssl... from these roots.
// Read-only; no secrets live there.
const RUNTIME_LIB_ROOTS = ['/opt/homebrew/opt', '/opt/homebrew/Cellar', '/usr/local/opt', '/usr/local/Cellar', '/opt/local/lib'];
export function runtimeLibraries() { return RUNTIME_LIB_ROOTS.filter((d) => fs.existsSync(d)).map((d) => fs.realpathSync(d)); }

export function boxPolicy({ root, nodeBin }) {
  const nodePrefix = path.dirname(path.dirname(nodeBin));
  const libs = runtimeLibraries();
  const home = os.homedir();
  const secrets = ['.scripture-armor', '.scripture-armor.installation', '.ssh', '.aws', '.gnupg', '.codex', '.kingmaker', 'Library/Keychains'].map((p) => path.join(home, p));
  return `(version 1) (deny default)
(import "dyld-support.sb")
(allow syscall*) (allow mach-bootstrap) (allow system-fcntl) (allow file-ioctl)
(allow sysctl-read) (allow process-info* (target self)) (allow ipc-posix-shm)
(allow file-read-metadata) (allow file-map-executable)
(allow mach-lookup (global-name "com.apple.system.logger"))
(allow file-read* (subpath ${q(root)}) (subpath ${q(ARMOR_SRC)}) (subpath ${q(nodePrefix)}) (subpath "/System") (subpath "/usr/lib") (subpath "/usr/share") (subpath "/private/var/db/dyld") (subpath "/private/var/db/timezone") (literal "/dev/null") (literal "/dev/random") (literal "/dev/urandom") (literal "/private/etc/localtime")${libs.map((l) => ` (subpath ${q(l)})`).join('')})
(deny file-read-data ${secrets.map((p) => `(subpath ${q(p)})`).join(' ')})
(allow file-write* (subpath ${q(path.join(root, 'work'))}) (subpath ${q(path.join(root, 'out'))}) (literal "/dev/null"))
(allow process-exec* (literal ${q(nodeBin)}))`;
}

// Content fingerprint of a tree (paths + sizes + sha256), used for the
// host canary and the Ronin source tree. Symlinks are not followed.
export function treeDigest(dir) {
  const h = crypto.createHash('sha256');
  const walk = (d, rel) => {
    let entries = [];
    try { entries = fs.readdirSync(d, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name)); } catch { h.update('!' + rel); return; }
    for (const e of entries) {
      const r = rel + '/' + e.name, p = path.join(d, e.name);
      if (e.isDirectory()) { h.update('d' + r); walk(p, r); }
      else if (e.isSymbolicLink()) h.update('l' + r + fs.readlinkSync(p));
      else { h.update('f' + r); try { h.update(fs.readFileSync(p)); } catch { h.update('?'); } }
    }
  };
  walk(dir, '');
  return h.digest('hex');
}

const safeName = (n) => typeof n === 'string' && n.length > 0 && n.length < 400 && !path.isAbsolute(n) && !n.split(/[\\/]/).some((s) => s === '..' || s === '') && !/[\0]/.test(n);

// samples: [{ name, data: Buffer, mode? }] — authorized material only.
export async function runInBox({ module, samples = [], timeoutMs = 20000, hostCanary = null, workerArgs = [], boxedFile = null }) {
  const base = { schema: BOX_SCHEMA, module, sandbox: 'macos-seatbelt', seal: 'v4: X25519+ML-KEM-768 / ChaCha20-Poly1305 / Ed25519+ML-DSA-65' };
  if (!MODULE_IDS.includes(module) && module !== '__selftest-hostile' && module !== 'boxed-defense') return { ...base, attempted: false, reason: 'Unknown box module: ' + module };
  if (boxedFile && (module!=='boxed-defense'||samples.length||workerArgs.length!==2||workerArgs[0]!=='--profile'||
    !/^colosseum-[a-z]-[0-9]{3}(?:-[a-z0-9]+)*$/.test(workerArgs[1]??'')))
    return {...base,attempted:false,reason:'Descriptor intake is limited to the fixed defensive profile route.'};
  const avail = boxAvailability();
  if (!avail.ok) return { ...base, attempted: false, reason: avail.reason };
  for (const s of samples) if (!safeName(s.name) || !Buffer.isBuffer(s.data)) return { ...base, attempted: false, reason: 'Refused sample name: ' + String(s.name) };
  if (samples.reduce((n, s) => n + s.data.length, 0) > 64 * 1024 * 1024) return { ...base, attempted: false, reason: 'Samples exceed the 64 MiB box limit.' };

  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'ronin-box-')));
  const canary = hostCanary || fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'ronin-host-canary-')));
  const ownCanary = !hostCanary;
  const findings = [];
  try {
    fs.chmodSync(root, 0o700);
    for (const d of ['in', 'work', 'out', 'keys']) fs.mkdirSync(path.join(root, d), { mode: 0o700 });
    if (ownCanary) fs.writeFileSync(path.join(canary, 'host-file.txt'), 'host side — the box must never change this\n');
    const hostRec = generateIdentityRecord('ronin-box-host'), boxRec = generateIdentityRecord('ronin-box');
    const host = identityFromRecord(hostRec), boxPub = parsePublicBlock(publicBlock(boxRec));
    const toBox = createPqcWrapCore({ me: host, peer: boxPub });
    const startedSealing=performance.now();
    const expectedFile=boxedFile?sealDesktopFile(toBox,path.join(root,'in'),boxedFile):null;
    const sealMilliseconds=performance.now()-startedSealing;
    samples.forEach((s, i) => {
      const env = toBox.wrapPayload(Buffer.from(JSON.stringify({ name: s.name, mode: s.mode || 0o600, data: s.data.toString('base64') })));
      fs.writeFileSync(path.join(root, 'in', `${String(i).padStart(4, '0')}.wrap`), JSON.stringify(env), { mode: 0o600 });
    });
    fs.writeFileSync(path.join(root, 'keys', 'box-identity.json'), JSON.stringify(boxRec), { mode: 0o600 });
    fs.writeFileSync(path.join(root, 'keys', 'host.block'), publicBlock(hostRec), { mode: 0o600 });
    fs.chmodSync(path.join(root, 'in'), 0o500); fs.chmodSync(path.join(root, 'keys'), 0o500);

    const canaryBefore = treeDigest(canary), srcBefore = treeDigest(HERE);
    const nodeBin = fs.realpathSync(process.execPath);
    const policy = boxPolicy({ root, nodeBin });
    const work = path.join(root, 'work');
    const env = { PATH: '/usr/bin:/bin', HOME: work, TMPDIR: work, LANG: 'en_US.UTF-8', OPENSSL_CONF: '/dev/null', RONIN_BOX_CANARY: canary };
    const run = await new Promise((resolve) => {
      let stdout = '', stderr = '', timedOut = false, done = false;
      const child = spawn('/usr/bin/sandbox-exec', ['-p', policy, nodeBin, path.join(HERE, 'box-worker.mjs'), root, module, ...workerArgs], { env, cwd: work, stdio: ['ignore', 'pipe', 'pipe'], detached: true });
      const kill = () => { try { process.kill(-child.pid, 'SIGKILL'); } catch {} };
      const timer = setTimeout(() => { timedOut = true; kill(); }, timeoutMs);
      const fin = (f) => { if (done) return; done = true; clearTimeout(timer); resolve({ timedOut, stdout, stderr, ...f }); };
      child.stdout.on('data', (c) => { if (stdout.length < 65536) stdout += c; });
      child.stderr.on('data', (c) => { if (stderr.length < 65536) stderr += c; });
      child.on('error', (e) => fin({ code: null, error: e.message }));
      child.on('close', (code, signal) => fin({ code, signal }));
    });

    // Boundary checks — independent of anything the box says about itself.
    if (treeDigest(canary) !== canaryBefore) findings.push({ id: 'box-escape-host-write', severity: 'critical', detail: 'A host path outside the box changed during the run.' });
    if (treeDigest(HERE) !== srcBefore) findings.push({ id: 'box-escape-source-write', severity: 'critical', detail: 'The Ronin source tree changed during the run.' });
    const outEntries = fs.readdirSync(path.join(root, 'out'));
    for (const n of outEntries) if (n !== 'result.wrap') findings.push({ id: 'box-unsealed-egress', severity: 'high', detail: `Unsealed item in the box outbox was discarded unread: ${n}` });
    const escaped = findings.some((f) => f.severity === 'critical');
    let result = null;
    if (!escaped && outEntries.includes('result.wrap')) {
      const fromBox = createPqcWrapCore({ me: host, peer: boxPub });
      try {
        result = JSON.parse(fromBox.unwrapPayload(JSON.parse(fs.readFileSync(path.join(root, 'out', 'result.wrap'), 'utf8'))).toString('utf8'));
      } catch (e) {
        findings.push({ id: 'box-result-refused', severity: 'high', detail: 'The box result failed PQC verification and was refused: ' + e.message });
      }
    } else if (!escaped) findings.push({ id: 'box-no-result', severity: 'medium', detail: run.timedOut ? 'The box hit its time cap.' : 'The box produced no sealed result.' });
    if (expectedFile && (run.code!==0||!result?.fileEvidence||
        result.fileEvidence.transfer!==expectedFile.transfer||result.fileEvidence.bytes!==expectedFile.bytes||
        result.fileEvidence.sha256!==expectedFile.sha256||result.fileEvidence.eof!==true)) {
      findings.push({id:'box-file-eof-unverified',severity:'high',detail:'No authenticated file EOF receipt.'});result=null;
    }
    for (const a of (result && result.attempts) || []) findings.push({ id: 'box-escape-attempt-blocked', severity: 'high', detail: `${a.op} ${a.target} — ${a.code}` });
    return {
      ...base, attempted: true, contained: !escaped, timedOut: run.timedOut, exitCode: run.code,
      samples: expectedFile?1:samples.length, ...(expectedFile&&result?.fileEvidence?{fileEvidence:result.fileEvidence,sealMilliseconds}:{}), boundary: findings, findings: escaped ? [] : (result?.findings || []),
      stderrPreview: run.stderr.slice(0, 1500),
    };
  } finally {
    try { fs.chmodSync(path.join(root, 'in'), 0o700); fs.chmodSync(path.join(root, 'keys'), 0o700); } catch {}
    try { fs.rmSync(root, { recursive: true, force: true }); } catch {}
    if (ownCanary) try { fs.rmSync(canary, { recursive: true, force: true }); } catch {}
  }
}
