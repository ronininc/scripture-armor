#!/usr/bin/env node
// host-capabilities.mjs — the card's deep host probe (card layout v2). `start begin` runs it with the package's VERIFIED
// bundled runtime after the manifest signature and the package sha256 checked out; the file itself is listed (sha256) in
// the signed manifest. It measures what the shell pre-check can only estimate and decides, capability by capability,
// what this session may use. Every capability is enabled only when this host AND this package support it; each
// decision carries its reason. It writes only inside the session runtime dir (host temp) and one short-lived probe file
// on the card, both removed before it exits. Node standard library only; no network.
//
//   node host-capabilities.mjs --card <ScriptureArmor dir> --runtime <private runtime dir> --tier N --features a,b --package P
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';

const arg = (k, d = '') => { const i = process.argv.indexOf(`--${k}`); return i > 0 && process.argv[i + 1] !== undefined ? process.argv[i + 1] : d; };
const card = path.resolve(arg('card', path.dirname(new URL(import.meta.url).pathname)));
const runtime = arg('runtime') ? path.resolve(arg('runtime')) : null;
const tier = Number(arg('tier', '0')) || 0;
const features = arg('features').split(',').filter(Boolean);
const ms = (t0) => Math.round(Number(process.hrtime.bigint() - t0) / 1e4) / 100;

function statfs(p) {
  try { const s = fs.statfsSync(p); return { type: s.type, freeBytes: s.bavail * s.bsize, totalBytes: s.blocks * s.bsize }; } catch (e) { return { error: e.code ?? e.message }; }
}
function sha256Rate() {
  const buf = Buffer.alloc(64 << 20, 7); const t0 = process.hrtime.bigint();
  crypto.createHash('sha256').update(buf).digest(); const t = ms(t0);
  return { mib: 64, ms: t, MBs: Math.round((64 * 1.048576) / (t / 1000)) };
}
function spawnLatency() {
  const t0 = process.hrtime.bigint(); const r = spawnSync(process.execPath, ['-e', '0'], { stdio: 'ignore', env: { ...process.env, NODE_OPTIONS: '' } });
  return { ms: ms(t0), ok: r.status === 0 };
}
function socketProbe(dir) {
  return new Promise((resolve) => {
    if (!dir) return resolve({ ok: false, error: 'no directory' });
    const p = path.join(dir, `cap-probe-${process.pid}.sock`);
    const s = net.createServer();
    s.on('error', (e) => resolve({ ok: false, error: e.code ?? e.message }));
    s.listen(p, () => s.close(() => { try { fs.unlinkSync(p); } catch {} resolve({ ok: true }); }));
  });
}
function cardIo() {
  const f = path.join(card, `.armor-cap-probe-${process.pid}`); const buf = crypto.randomBytes(8 << 20);
  try {
    let t0 = process.hrtime.bigint(); const fd = fs.openSync(f, 'w', 0o600); fs.writeSync(fd, buf); fs.fsyncSync(fd); fs.closeSync(fd); const w = ms(t0);
    t0 = process.hrtime.bigint(); const back = fs.readFileSync(f); const r = ms(t0);
    return { bytes: buf.length, writeFsyncMs: w, writeMBs: Math.round(8.388608 / (w / 1000)), readMs: r, readBackOk: back.equals(buf), note: 'read-back is usually served from the host page cache' };
  } catch (e) { return { error: e.code ?? e.message }; } finally { try { fs.rmSync(f, { force: true }); } catch {} }
}
function gpu() {
  if (process.platform !== 'darwin') { try { return fs.readdirSync('/dev/dri').join(' ') || 'none visible'; } catch { return 'none visible to this OS'; } }
  const r = spawnSync('/usr/sbin/system_profiler', ['SPDisplaysDataType', '-json'], { encoding: 'utf8', timeout: 15000 });
  try { return JSON.parse(r.stdout).SPDisplaysDataType.map((g) => `${g.sppci_model ?? g._name}${g.sppci_cores ? ` (${g.sppci_cores} cores)` : ''}`).join('; '); } catch { return 'unknown'; }
}
function palace() {
  const root = path.join(path.dirname(card), 'Kingmaker');
  try { return fs.readdirSync(root).filter((d) => fs.existsSync(path.join(root, d, 'armor-palace'))).map((d) => `Kingmaker/${d}/armor-palace`); } catch { return []; }
}

const cardFs = statfs(card), rtFs = runtime ? statfs(runtime) : null;
const [rtSock, cardSock] = await Promise.all([socketProbe(runtime), socketProbe(card)]);
const io = cardIo();
const report = {
  schema: 'scripture-armor.host-capabilities/1',
  at: new Date().toISOString(),
  host: { platform: process.platform, arch: process.arch, release: os.release(), version: os.version(), cpus: os.cpus().length, cpuModel: os.cpus()[0]?.model ?? 'unknown',
    totalMemBytes: os.totalmem(), freeMemBytes: os.freemem(), gpu: gpu(), node: process.version, uid: process.getuid?.() },
  measured: { sha256: sha256Rate(), spawn: spawnLatency(), cardIo: io, unixSocketInRuntimeDir: rtSock, unixSocketOnCard: cardSock,
    note: 'a disk image measures the host SSD, not an SD reader' },
  filesystems: { card: cardFs, runtime: rtFs },
  tier, features, package: arg('package'), palace: palace(),
};
const cardWritable = !io.error;
const caps = [
  ['identity', cardWritable, cardWritable ? 'portable identity on the card' : `the card is not writable (${io.error})`],
  ['scan', tier >= 1, tier >= 1 ? 'source rules' : 'below tier 1'],
  ['binary-analysis', tier >= 3 && features.includes('ghidra'), !features.includes('ghidra') ? 'this package carries no analysis runtime' : tier >= 3 ? 'tier 3 host' : `needs tier 3 (host is tier ${tier}); Ghidra needs the memory`],
  ['incidents', cardWritable && (cardFs.freeBytes ?? 0) >= 64 << 20, (cardFs.freeBytes ?? 0) >= 64 << 20 ? 'incident store on the card' : 'the incident store refuses below 64 MiB free on the card'],
  ['protection-daemon', tier >= 2 && features.includes('session-runtime-dir') && rtSock.ok,
    !features.includes('session-runtime-dir') ? `this package's daemon keeps its sockets beside the identity; the card cannot hold sockets (${cardSock.ok ? 'it can here' : cardSock.error})`
      : !rtSock.ok ? `no Unix socket in the runtime dir (${rtSock.error})` : tier < 2 ? 'needs tier 2' : 'sockets and owner token in the private host runtime dir'],
  ['firewall', false, 'changes host network settings and needs an installed, admin-approved service: never done from a card session'],
  ['little-brother', false, 'refused without an entitlement and an admitted toolkit (every toolkit tool is quarantined in this build)'],
  ['palace', report.palace.length > 0, report.palace.length ? `on the card at ${report.palace.join(', ')} (served by the Solomon librarian, not by this package)` : 'no armor-palace folder on this card'],
];
report.capabilities = Object.fromEntries(caps.map(([id, on, why]) => [id, { enabled: Boolean(on), reason: why }]));
const enabled = caps.filter((c) => c[1]).map((c) => c[0]);
// One line the shell can read: keep this exact shape.
const text = JSON.stringify(report, null, 2).replace(/\n}$/, `,\n  "enabled": [${enabled.map((e) => JSON.stringify(e)).join(', ')}]\n}`);
process.stdout.write(`${text}\n`);
