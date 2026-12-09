// cell.mjs — Closure 2 cell substrate (SPEC §2.2/§2.4). Zero-dependency
// Node >= 22; the only external is the Linux namespace toolchain
// (unshare, pivot_root, setpriv, prlimit, and newuidmap when not real
// root). bwrap is not used. HARD cells use the Firecracker/KVM host
// substrate (the SPACE cage layer) — invoked, never linked.
//
// A cell is born clean from a read-only verified image, lives in RAM,
// and dies completely. This module owns: substrate probing, staging
// lifecycle (image / scratch / egress socket paths / lease marker), the
// SOFT runner, and the HARD dispatcher.
//
// SOFT = Linux user+mount+pid+net namespaces. linux-review-inner.sh
// --cell builds a fresh tmpfs, bind-mounts only /usr read-only, COPIES
// the node binary onto that tmpfs (never a bind of a user-owned
// interpreter directory), bind-mounts the verified image read-only at
// /image, and a size-capped tmpfs scratch. It then pivot_root's into
// that tree, detaches the old root, applies prlimit (cpu, as, nproc),
// a seccomp filter that rejects mount/namespace/ptrace, and setpriv to
// uid 65534 with no capabilities and no_new_privs. A chroot+chdir('..')
// breakout does not reach the host: the host root is gone before the
// payload runs, and the payload cannot mount or chroot. Named limits
// (stated, not hidden): the cell shares the host kernel — SOFT is
// confinement, not a machine boundary. HARD is a machine boundary and
// the activation record always names which class ran.

import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const CELL_INNER = path.join(path.dirname(fileURLToPath(import.meta.url)), 'linux-review-inner.sh');
const DROP_UID = '65534';
const DROP_GID = '65534';

function which(bin) {
  for (const d of (process.env.PATH || '').split(':')) {
    if (!d) continue;
    const p = path.join(d, bin);
    try { fs.accessSync(p, fs.constants.X_OK); return p; } catch {}
  }
  return null;
}

// Probe both substrates. HARD requires /dev/kvm AND a firecracker
// binary; anything missing is named in `missing` — a host that cannot
// serve the required class refuses activations, it never silently
// downgrades (SPEC §2.2).
function subordinateStart(file) {
  let text = '';
  try { text = fs.readFileSync(file, 'utf8'); } catch { return null; }
  const user = os.userInfo().username;
  for (const line of text.split('\n')) {
    const [name, start, count] = line.split(':');
    if (name === user && /^\d+$/.test(start || '') && Number(count) >= 1) return start;
  }
  return null;
}

// Static toolchain the cell boot actually execs. The inner script applies
// seccomp through /usr/bin/python3, so a host without that binary is not
// a working SOFT substrate even when unshare itself runs.
export function softStaticMissing({ exists = fs.existsSync, whichBin = which, uid = process.getuid?.() } = {}) {
  const missing = [];
  if (!whichBin('unshare')) missing.push('unshare');
  if (!whichBin('setpriv')) missing.push('setpriv');
  if (!whichBin('prlimit')) missing.push('prlimit');
  if (!exists('/sbin/pivot_root') && !exists('/usr/sbin/pivot_root')) missing.push('pivot_root');
  if (!exists(CELL_INNER)) missing.push('linux-review-inner.sh');
  if (!exists('/usr/bin/python3')) missing.push('/usr/bin/python3');
  if (uid !== 0) {
    if (!whichBin('newuidmap') || !whichBin('newgidmap')) missing.push('newuidmap');
    if (!subordinateStart('/etc/subuid') || !subordinateStart('/etc/subgid')) missing.push('subuid');
  }
  return missing;
}

// The runner is pivot_root + setpriv, never bubblewrap. Reporting bwrap
// when the binary happens to be installed would claim a wall we do not use.
export function probeCells() {
  const missing = [];
  if (!fs.existsSync('/dev/kvm')) missing.push('/dev/kvm absent (no KVM on this host)');
  const fc = which('firecracker');
  if (!fc) missing.push('firecracker binary not on PATH');
  const hard = { available: missing.length === 0, missing, binary: fc };
  const softMissing = softStaticMissing();
  const root = process.getuid?.() === 0;
  let unshareOk = false;
  if (!softMissing.includes('unshare')) {
    try {
      const args = root ? ['--mount', '--propagation', 'private', 'true'] : ['-Urmpfn', 'true'];
      unshareOk = spawnSync('unshare', args, { timeout: 5000 }).status === 0;
    } catch { unshareOk = false; }
  }
  if (!unshareOk) softMissing.push('namespace probe failed');
  const soft = {
    available: softMissing.length === 0,
    kind: 'unshare+pivot_root',
    binary: which('unshare'),
    missing: softMissing,
  };
  return { hard, soft };
}

// ---------------------------------------------------------------------------
// Staging lifecycle. One directory per activation under the daemon's
// cells root: image/ (payload, made read-only in the cell), scratch/
// (tmpfs mount point — RAM only), egress.sock (the one channel out),
// marker.json (lease + heartbeat + child pid, for the orphan reaper).
// ---------------------------------------------------------------------------

export function createStaging(cellsRoot, activationId) {
  const root = path.join(cellsRoot, activationId);
  const image = path.join(root, 'image');
  const scratch = path.join(root, 'scratch');
  const rootfs = path.join(root, 'rootfs');
  fs.mkdirSync(image, { recursive: true, mode: 0o700 });
  fs.mkdirSync(scratch, { recursive: true, mode: 0o700 });
  fs.mkdirSync(rootfs, { recursive: true, mode: 0o700 });
  try { fs.chmodSync(root, 0o700); } catch {}
  return {
    root, image, scratch, rootfs,
    egressSock: path.join(root, 'egress.sock'),
    markerPath: path.join(root, 'marker.json'),
  };
}

export function stagePayload(staging, relpath, bytes, { executable = false } = {}) {
  const segs = relpath.split('/');
  if (segs.includes('..') || path.isAbsolute(relpath)) throw new Error(`stage: bad relpath ${relpath}`);
  const dest = path.join(staging.image, relpath);
  fs.mkdirSync(path.dirname(dest), { recursive: true, mode: 0o700 });
  fs.writeFileSync(dest, bytes, { mode: executable ? 0o700 : 0o600 });
  return dest;
}

export function writeMarker(staging, marker) {
  const tmp = `${staging.markerPath}.tmp-${process.pid}`;
  fs.writeFileSync(tmp, JSON.stringify(marker, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, staging.markerPath);
}

export function readMarker(markerPath) {
  try { return JSON.parse(fs.readFileSync(markerPath, 'utf8')); } catch { return null; }
}

export function listCellMarkers(cellsRoot) {
  let names = [];
  try { names = fs.readdirSync(cellsRoot); } catch { return []; }
  const out = [];
  for (const name of names) {
    const markerPath = path.join(cellsRoot, name, 'marker.json');
    const marker = readMarker(markerPath);
    if (marker) out.push({ activationId: name, root: path.join(cellsRoot, name), markerPath, marker });
  }
  return out;
}

// Destroy = the staging tree is gone and we can prove it. Returns true
// only when the path no longer exists afterwards (SPEC §2.4 step 7: a
// destroy that cannot be confirmed is an incident, not a footnote).
export function destroyStaging(root) {
  try { fs.rmSync(root, { recursive: true, force: true }); } catch {}
  return !fs.existsSync(root);
}

// ---------------------------------------------------------------------------
// SOFT runner. The payload runs inside the pivot root; its environment
// is minimal and names the cell's three places: SA_IMAGE (read-only),
// SA_SCRATCH (RAM, cwd), SA_EGRESS (the socket that is its only way out).
// The node binary is always /opt/node/bin/node inside the cell — a copy,
// not the host path — so a user-owned execDir is never mounted.
// ---------------------------------------------------------------------------

function namespacedChild(supervisorPid) {
  const deadline = Date.now() + 3000;
  while (Date.now() < deadline) {
    try {
      const txt = fs.readFileSync(`/proc/${supervisorPid}/task/${supervisorPid}/children`, 'utf8').trim();
      const pid = txt.split(/\s+/).filter(Boolean)[0];
      if (pid) return pid;
    } catch { /* supervisor already gone */ }
    spawnSync('sleep', ['0.05']);
  }
  return null;
}

export function runSoftCell({ staging, argv, env = {}, scratchMb = 256, cpuSeconds = 60, wallMs = 300000, onStdout = null, onStderr = null }) {
  const soft = probeCells().soft;
  if (!soft.available) throw new Error('soft-cell-unavailable: ' + (soft.missing || []).join(', '));
  const rootfs = staging.rootfs;
  const toCell = (p) => {
    if (p === process.execPath) return '/opt/node/bin/node';
    if (p === staging.image) return '/image';
    if (typeof p === 'string' && p.startsWith(staging.image + '/')) return `/image/${p.slice(staging.image.length + 1)}`;
    return p;
  };
  const cellArgv = argv.map(toCell);
  const cellEnv = {
    PATH: '/opt/node/bin:/usr/bin:/bin',
    HOME: '/scratch',
    TMPDIR: '/tmp',
    SA_IMAGE: '/image',
    SA_SCRATCH: '/scratch',
    SA_EGRESS: '/cell/egress.sock',
    ...env,
  };
  const envArgs = Object.entries(cellEnv).map(([k, v]) => `${k}=${v}`);
  const scratch = String(Math.max(8, scratchMb));
  const cpu = String(Math.max(1, Math.ceil(cpuSeconds)));
  // V8 reserves a multi-gigabyte code range. 8 GiB is enough for the Node
  // runtime and still a hard cap (prlimit --as), not an unlimited address space.
  const asBytes = String(8 * 1024 * 1024 * 1024);
  const root = process.getuid?.() === 0;
  const unshareArgs = root
    ? ['--mount', '--net', '--pid', '--fork', '--kill-child=SIGKILL', '--propagation', 'private']
    : ['--user', '--mount', '--net', '--pid', '--fork', '--kill-child=SIGKILL', '--propagation', 'private'];
  unshareArgs.push('/bin/sh', CELL_INNER, '--cell', rootfs, staging.image, scratch, cpu, asBytes, '256', staging.egressSock, fs.realpathSync(process.execPath), DROP_UID, DROP_GID, '--', '/usr/bin/env', '-i', ...envArgs, ...cellArgv);
  const child = spawn('unshare', unshareArgs, {
    env: { PATH: '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin' },
    detached: true,
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  if (!root) {
    const nsPid = namespacedChild(child.pid);
    const uidStart = subordinateStart('/etc/subuid');
    const gidStart = subordinateStart('/etc/subgid');
    if (!nsPid || !uidStart || !gidStart) {
      try { process.kill(-child.pid, 'SIGKILL'); } catch { try { child.kill('SIGKILL'); } catch {} }
      throw new Error('soft-cell-unavailable: could not install the uid map');
    }
    const mapUid = spawnSync('newuidmap', [nsPid, '0', String(process.getuid()), '1', DROP_UID, uidStart, '1'], { encoding: 'utf8' });
    const mapGid = spawnSync('newgidmap', [nsPid, '0', String(process.getgid()), '1', DROP_GID, gidStart, '1'], { encoding: 'utf8' });
    if (mapUid.status !== 0 || mapGid.status !== 0) {
      try { process.kill(-child.pid, 'SIGKILL'); } catch { try { child.kill('SIGKILL'); } catch {} }
      throw new Error('soft-cell-unavailable: newuidmap refused the cell map');
    }
  }
  try { child.stdin.end('go\n'); } catch { /* the child may already be gone */ }
  let killedBy = null;
  let stdoutTail = Buffer.alloc(0);
  let stderrTail = Buffer.alloc(0);
  const tail = (buf, chunk) => Buffer.concat([buf, chunk]).subarray(-65536);
  if (child.stdout) child.stdout.on('data', (c) => { stdoutTail = tail(stdoutTail, c); if (onStdout) onStdout(c); });
  if (child.stderr) child.stderr.on('data', (c) => { stderrTail = tail(stderrTail, c); if (onStderr) onStderr(c); });
  const timer = setTimeout(() => { killedBy = 'wall-clock'; killTree(); }, wallMs);
  function killTree() {
    try { process.kill(-child.pid, 'SIGKILL'); } catch { try { child.kill('SIGKILL'); } catch {} }
  }
  const done = new Promise((resolve) => {
    child.on('error', (err) => {
      clearTimeout(timer);
      resolve({ exit: null, signal: null, killedBy: killedBy || `spawn-error: ${err.message}`, stdout: stdoutTail, stderr: stderrTail });
    });
    child.on('close', (code, signal) => {
      clearTimeout(timer);
      resolve({ exit: code, signal, killedBy, stdout: stdoutTail, stderr: stderrTail });
    });
  });
  return {
    pid: child.pid,
    done,
    kill(reason = 'daemon') { if (!killedBy) killedBy = reason; killTree(); },
  };
}

// HARD dispatcher — the same interface, gated on the real substrate.
// The Firecracker host runner is a separate component on the KVM/SPACE
// host (SPEC §2.9); where the substrate is absent this refuses with the
// missing pieces named. It never pretends to have run.
export function runHardCell() {
  const { hard } = probeCells();
  throw new Error(`hard-cell-unavailable: ${hard.missing.join('; ')}`);
}
