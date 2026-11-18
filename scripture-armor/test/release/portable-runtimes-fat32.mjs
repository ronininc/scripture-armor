// portable-runtimes-fat32.mjs — runtime selector on a DISPOSABLE FAT32 disk image (never the real card), 2026-11-17.
//
//   node test/release/portable-runtimes-fat32.mjs --work <new scratch dir> [--docker]   (run under scratchpad/heavy-run.sh when --docker)
//
// Card A = today's real gate state (every runtime quarantined-awaiting-ack / not-built; nothing admitted, no owner key).
// Card B = a TEST card whose darwin runtimes are "admitted" under an in-memory TEST owner key, with a TEST wrapper as
//          its node (it execs this host's Node) — only to exercise the selector/verifier logic, never portable.
// Scenarios: this Mac as is; this Mac inside test/release/no-homebrew.sb (Homebrew, host python/node hidden, PATH
// stripped — "Mac-like", NOT a stock Mac); with --docker a linux-arm64 container that has openssl but a host
// /usr/local/bin/node (must not be used) and one without openssl. Prints one JSON evidence record; exit 0 when every
// scenario produced its expected exit code.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto, { generateKeyPairSync, sign } from 'node:crypto';
import { spawnSync, execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { assemble, keygen, stageRuntimes } from '../../card/card-manifest.mjs';
import { ADMISSION_SCHEMA, INVENTORY_SCHEMA, canonicalJson, readGateState, INVENTORY_FILE } from '../../lb-supply-gate.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const arg = (k) => { const i = process.argv.indexOf(k); return i > 0 ? process.argv[i + 1] : null; };
const work = path.resolve(arg('--work') ?? fs.mkdtempSync(path.join(os.tmpdir(), 'rt-fat32-')));
if (fs.existsSync(work) && fs.readdirSync(work).length) throw new Error(`--work ${work} must be new/empty`);
fs.mkdirSync(work, { recursive: true });
const docker = process.argv.includes('--docker');
const host = `darwin-${process.arch}`; const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');
const img = path.join(work, 'card.dmg'); const mnt = path.join(work, 'mnt');
const ev = { schema: 'scripture-armor.portable-runtimes-fat32/1', at: new Date().toISOString(), host: `${os.type()} ${os.release()} ${process.arch}`, image: null, cards: {}, scenarios: [] };

execFileSync('/usr/bin/hdiutil', ['create', '-size', '64m', '-fs', 'MS-DOS FAT32', '-volname', 'ARMORRT', '-layout', 'MBRSPUD', img], { stdio: 'pipe' });
fs.mkdirSync(mnt);
execFileSync('/usr/bin/hdiutil', ['attach', '-nobrowse', '-noautoopen', '-mountpoint', mnt, img], { stdio: 'pipe' });
try {
  ev.image = { file: path.basename(img), fs: execFileSync('/sbin/mount', [], { encoding: 'utf8' }).split('\n').find((l) => l.includes(` on ${fs.realpathSync(mnt)} `))?.replace(/^.* \(/, '(') ?? 'unknown' };
  const keys = keygen(path.join(work, 'keys'));
  const pkg = path.join(work, 'pkg.dmg'); fs.writeFileSync(pkg, crypto.randomBytes(4096));
  const inspect = () => ({ version: '1.2.4', features: ['session-runtime-dir'], hostLibs: [], portable: true });

  // Card A: the real gate state.
  const a = path.join(mnt, 'A', 'ScriptureArmor'); fs.mkdirSync(a, { recursive: true });
  const ra = assemble({ out: a, keyFile: keys.priv, packages: [`${host}=${pkg}`], inspect, cardId: 'fat32-A' });
  ev.cards.A = { what: 'real gate state', runtimes: ra.runtimes };

  // Card B: TEST-admitted fixture runtimes for this host.
  const owner = generateKeyPairSync('ed25519'); const ownerPem = owner.publicKey.export({ type: 'spki', format: 'pem' });
  const gate = host;
  const fixture = (name, top, files, tool) => {
    const src = path.join(work, `src-${name}`);
    for (const [rel, f] of Object.entries(files)) { const p = path.join(src, top, rel); fs.mkdirSync(path.dirname(p), { recursive: true }); if (f.link) fs.symlinkSync(f.link, p); else fs.writeFileSync(p, f.text, { mode: f.mode ?? 0o644 }); }
    const archive = path.join(work, `${name}.tar.gz`); execFileSync('/usr/bin/tar', ['-czf', archive, '-C', src, top]);
    const art = sha(fs.readFileSync(archive)); const lic = Object.entries(files).find(([r]) => /LICENSE/.test(r));
    const evidence = [{ path: lic[0], sha256: sha(lic[1].text) }];
    const body = { schema: ADMISSION_SCHEMA, tool, platform: gate, artifact_sha256: art, licence_decision: 'yes', licence_evidence_sha256: [evidence[0].sha256], acknowledged_by: 'TEST OWNER (fixture)', acknowledged_at: ev.at, statement: 'TEST fixture' };
    return { archive, rec: { tool, version: tool === 'node' ? '26.13.1' : '3.15.2+20261110', origin: { sha256: art, file: path.basename(archive) }, checksum: { status: 'verified' }, signatures: [{ kind: 'test', status: 'verified' }], extraction: { problems: [] },
      scans: [{ path: `(archive) ${name}`, sha256: art, scan: { verdict: 'not-applicable' } }, ...Object.entries(files).filter(([, f]) => !f.link).map(([r, f]) => ({ path: `${top}/${r}`, sha256: sha(f.text), scan: { verdict: 'pass' } }))],
      gate: { status: 'admitted' }, licence: { redistribution: 'yes', evidence }, admission: { ...body, signature: sign(null, Buffer.from(canonicalJson(body)), owner.privateKey).toString('base64') } } };
  };
  const nodeFx = fixture('node', `node-v26.13.1-${gate}`, { 'bin/node': { text: `#!/bin/sh\nexec "${process.execPath}" "$@"\n`, mode: 0o755 }, LICENSE: { text: 'Node.js is licensed for use as follows: (TEST)\n' } }, 'node');
  const pyFx = fixture('python', 'python', { 'bin/python3.15': { text: '#!/bin/sh\necho inert\n', mode: 0o755 }, 'bin/python3': { link: 'python3.15' }, 'LICENSE.txt': { text: 'PSF (TEST)\n' } }, 'python-runtime');
  const inventory = { schema: INVENTORY_SCHEMA, tools: { node: { [gate]: nodeFx.rec }, 'python-runtime': { [gate]: pyFx.rec } } };
  const b = path.join(mnt, 'B', 'ScriptureArmor'); fs.mkdirSync(b, { recursive: true });
  const staged = await stageRuntimes(b, [`node:${host}=${nodeFx.archive}`, `python:${host}=${pyFx.archive}`], { inventory, ownerKeyPem: ownerPem });
  const rb = assemble({ out: b, keyFile: keys.priv, packages: [`${host}=${pkg}`], inspect, cardId: 'fat32-B', stagedRuntimes: staged, inventory, ownerKeyPem: ownerPem });
  ev.cards.B = { what: 'TEST-admitted fixture runtimes (TEST owner key, TEST node wrapper)', runtimes: rb.runtimes.filter((r) => r.endsWith('admitted')), symlinksOnCard: execFileSync('/usr/bin/find', [b, '-type', 'l'], { encoding: 'utf8' }).trim().split('\n').filter(Boolean).length };

  const sb = path.join(HERE, 'no-homebrew.sb');
  const run = (name, expect, argv, env = {}, { probe = false } = {}) => {
    const r = spawnSync(argv[0], argv.slice(1), { encoding: 'utf8', timeout: 180000, env: { PATH: '/usr/bin:/bin:/usr/sbin:/sbin', HOME: work, ...env } });
    const out = `${r.stdout}${r.stderr}`;
    const rec = { name, expect, code: r.status, ok: r.status === expect, lines: out.split('\n').filter((l) => probe || /REFUSED|runtime |selected|verifier|host: |no ADMITTED|never falls back|Why:|does not run/.test(l)).slice(0, 14).map((l) => l.slice(0, 260)) };
    rec.usedHostRuntime = !probe && /\/opt\/homebrew\/bin\/(node|python)|\/usr\/local\/bin\/node|\/usr\/bin\/python3/.test(out.replace(/What this host has:[\s\S]*?What is needed/, ''));
    ev.scenarios.push(rec); return rec;
  };
  run('mac: card A (real gate state) start runtimes', 67, ['/bin/sh', path.join(a, 'start'), 'runtimes']);
  run('mac: card B (TEST-admitted) start runtimes', 0, ['/bin/sh', path.join(b, 'start'), 'runtimes']);
  run('mac-like no-homebrew sandbox: host python/node absent', 1, ['/usr/bin/sandbox-exec', '-f', sb, '/bin/sh', '-c', 'command -v node || command -v python3 || /usr/bin/python3 -V || ls /opt/homebrew/bin/node'], {}, { probe: true });
  run('mac-like no-homebrew sandbox: card A start runtimes', 68, ['/usr/bin/sandbox-exec', '-f', sb, '/bin/sh', path.join(a, 'start'), 'runtimes']);
  run('mac-like no-homebrew sandbox: card B (verifier = TEST wrapper around a Homebrew node) start runtimes', 70, ['/usr/bin/sandbox-exec', '-f', sb, '/bin/sh', path.join(b, 'start'), 'runtimes']);
  if (docker) {
    const dk = (name, expect, image, entry) => run(name, expect, ['/usr/local/bin/docker', 'run', '--rm', '--network', 'none', '--platform', 'linux/arm64', '-v', `${fs.realpathSync(path.join(mnt, 'A'))}:/card:ro`, '--entrypoint', 'sh', image, '-c', `${entry}; sh /card/ScriptureArmor/start runtimes`], { PATH: '/usr/bin:/bin:/usr/local/bin' });
    dk('linux-arm64 container (artex: OpenSSL 3, host /usr/local/bin/node present): card A start runtimes', 67, 'artex:latest', 'uname -sm');
    dk('linux-arm64 container (postgres:16-alpine: no openssl, no node, no python): card A start runtimes', 68, 'postgres:16-alpine', 'uname -sm');
  }
} finally {
  // Docker Desktop's file sharing can keep the volume busy for a moment after the containers exit.
  if (spawnSync('/usr/bin/hdiutil', ['detach', '-quiet', mnt]).status !== 0) spawnSync('/usr/bin/hdiutil', ['detach', '-force', '-quiet', mnt]);
  fs.rmSync(img, { force: true });
}
ev.allExpected = ev.scenarios.every((s) => s.ok && !s.usedHostRuntime);
process.stdout.write(`${JSON.stringify(ev, null, 2)}\n`);
process.exitCode = ev.allExpected ? 0 : 1;
