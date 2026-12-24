// The sealed box for reading code (host side). Each batch gets a fresh box:
// copies of the files go in sealed (X25519 + ML-KEM-768, ChaCha20-Poly1305,
// Ed25519 + ML-DSA-65), one sealed result comes out, and the box is destroyed.
//
// The wall is the operating system: Seatbelt on macOS, namespaces with a
// private root on Linux. No network, no host files, no writes outside the
// box's own scratch. With neither available nothing runs.
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { generateIdentityRecord, identityFromRecord, publicBlock, parsePublicBlock } from '../../../armor.mjs';
import { createPqcWrapCore } from '../../../pqc-wrap.mjs';
import { runSandboxedCommand } from '../../../sandbox-review-linux.mjs';
import { boxAvailability, boxPolicy, treeDigest } from './scanner-box.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ARMOR = path.resolve(HERE, '..', '..', '..');
const WORKER = 'tools/ronin/scanner-box/code-box-worker.mjs';
const DATA = ['tools/ronin/scanner-box/attack-surface-rules.json', 'tools/ronin/boxed-defense/profiles.json', 'tools/ronin/sudoers-audit/sudoers-rules.json', 'shield-packs/scan-rules-pack.json', 'product.json', 'package.json'];
const OUTPUT_CAP = 64 * 1024 * 1024;
const HEAP = ['--max-old-space-size=512', '--max-semi-space-size=16']; // so an 8 GB Mac stays usable

export function codeBoxAvailability() {
  if (process.platform === 'linux') {
    for (const b of ['unshare', 'setpriv', 'prlimit']) if (!fs.existsSync('/usr/bin/' + b)) return { ok: false, reason: `No sealed box on this system (${b} is missing); nothing was read.` };
    if (process.getuid() !== 0 && !['/usr/bin/newuidmap', '/usr/bin/newgidmap'].every((f) => fs.existsSync(f))) return { ok: false, reason: 'No sealed box for this account: install the “uidmap” package, or run on macOS. Nothing was read.' };
    try { crypto.generateKeyPairSync('ml-kem-768'); } catch { return { ok: false, reason: 'Post-quantum sealing needs Node 24 or newer; nothing was read.' }; }
    return { ok: true };
  }
  return boxAvailability();
}

// Copy only the code the box needs: the worker, everything it imports, its data.
export function stageBoxCode(dir) {
  const root = path.join(dir, 'scripture-armor'), seen = new Set();
  const put = (rel, from = path.join(ARMOR, rel)) => { const to = path.join(root, rel); fs.mkdirSync(path.dirname(to), { recursive: true }); fs.copyFileSync(from, to); };
  const follow = (rel) => {
    if (seen.has(rel)) return; seen.add(rel); put(rel);
    for (const m of fs.readFileSync(path.join(ARMOR, rel), 'utf8').matchAll(/^\s*(?:import|export)\s[^;]*?from\s*['"](\.{1,2}\/[^'"]+)['"]/gm)) follow(path.posix.normalize(path.posix.join(path.posix.dirname(rel), m[1])));
  };
  follow(WORKER);
  for (const f of fs.readdirSync(path.join(HERE, 'modules'))) if (!f.startsWith('__')) follow('tools/ronin/scanner-box/modules/' + f);
  for (const f of DATA) if (fs.existsSync(path.join(ARMOR, f))) put(f);
  // Reading engines that live beside the bundle or at the repository root.
  for (const [f, places] of [['scan-langs.mjs', ['rea/scan-langs.mjs', '../scan-langs.mjs']], ['rea.mjs', ['rea/rea.mjs', '../lib/rea.mjs']], ['rea-rules.mjs', ['rea/rea-rules.mjs', '../lib/rea-rules.mjs']]]) {
    const at = places.map((p) => path.join(ARMOR, p)).find((p) => fs.existsSync(p));
    if (at) put('tools/ronin/scanner-box/engines/' + f, at);
  }
  return root;
}

function macBox({ root, code, upload, scratch, node, timeoutMs, signal }) {
  const env = { PATH: '/usr/bin:/bin', HOME: scratch, TMPDIR: scratch, LANG: 'en_US.UTF-8', OPENSSL_CONF: '/dev/null' };
  return new Promise((resolve, reject) => {
    const child = spawn('/usr/bin/sandbox-exec', ['-p', boxPolicy({ root, nodeBin: node }), node, ...HEAP, path.join(code, WORKER), upload, scratch], { env, cwd: scratch, stdio: ['ignore', 'pipe', 'pipe'], detached: true });
    let stdout = '', stderr = '', done = false;
    const kill = () => { try { process.kill(-child.pid, 'SIGKILL'); } catch { /* gone */ } };
    const end = (err, v) => { if (done) return; done = true; clearTimeout(timer); signal?.removeEventListener('abort', stop); err ? reject(err) : resolve(v); };
    const stop = () => { kill(); end(new Error('Stopped.')); };
    const timer = setTimeout(() => { kill(); end(new Error('The box ran out of time.')); }, timeoutMs);
    if (signal?.aborted) stop(); else signal?.addEventListener('abort', stop, { once: true });
    child.stdout.on('data', (c) => { stdout += c; if (stdout.length > OUTPUT_CAP) { kill(); end(new Error('The box returned too much.')); } });
    child.stderr.on('data', (c) => { if (stderr.length < 16384) stderr += c; });
    try { os.setPriority(child.pid, 10); } catch { /* keep the normal priority */ }
    child.on('error', (e) => end(e));
    child.on('close', (code_) => end(null, { code: code_, stdout, stderr }));
  });
}

// files: [{ name, data: Buffer }]. Returns { ok, result } or { ok: false, reason }.
export async function runCodeBox({ files, job, stage = null, timeoutMs = 45000, signal = null }) {
  const avail = codeBoxAvailability();
  if (!avail.ok) return { ok: false, reason: avail.reason };
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'ronin-code-box-')));
  try {
    fs.chmodSync(root, 0o711);
    const scratch = path.join(root, process.platform === 'linux' ? 'scratch' : 'work'), upload = path.join(root, 'upload');
    fs.mkdirSync(scratch); fs.chmodSync(scratch, process.platform === 'linux' ? 0o777 : 0o700);
    const code = stage && process.platform === 'linux' ? stage : stageBoxCode(path.join(root, 'code'));
    const before = treeDigest(code);
    const hostRec = generateIdentityRecord('ronin-code-host'), boxRec = generateIdentityRecord('ronin-code-box');
    const core = createPqcWrapCore({ me: identityFromRecord(hostRec), peer: parsePublicBlock(publicBlock(boxRec)) });
    const sealed = core.wrapPayload(Buffer.from(JSON.stringify({ job, files: files.map((f) => ({ name: f.name, data: f.data.toString('base64') })) })));
    fs.writeFileSync(upload, JSON.stringify({ box: boxRec, host: publicBlock(hostRec), sealed }), { mode: 0o600 });
    const node = fs.realpathSync(process.execPath);
    let run;
    if (process.platform === 'linux') {
      const inUsr = node.startsWith('/usr/'), prefix = path.dirname(path.dirname(node));
      run = await runSandboxedCommand({
        root, codeRoot: code, readRoots: inUsr ? [] : [prefix], timeoutMs, stdoutCap: OUTPUT_CAP, signal,
        env: { PATH: '/usr/bin:/bin', HOME: '/work/scratch', TMPDIR: '/work/scratch', LANG: 'C.UTF-8' },
        command: [inUsr ? node : `/roots/0/bin/${path.basename(node)}`, ...HEAP, path.posix.join('/armor/scripture-armor', WORKER), '/work/upload', '/work/scratch'],
      });
    } else run = await macBox({ root, code, upload, scratch, node, timeoutMs, signal });
    if (treeDigest(code) !== before) return { ok: false, reason: 'The box changed its own code; its result was refused.' };
    if (run.code !== 0) return { ok: false, reason: `The box failed: ${(run.stderr || `exit ${run.code}`).trim().slice(0, 300)}` };
    return { ok: true, result: JSON.parse(core.unwrapPayload(JSON.parse(run.stdout)).toString('utf8')) };
  } catch (e) {
    return { ok: false, reason: String(e?.message || e) };
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
}
