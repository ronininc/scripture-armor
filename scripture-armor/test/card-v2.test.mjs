// Card layout v2: signed manifest, host selection and every refusal the entry point promises. Synthetic packages and
// TEST keys generated here only; plain temp folders stand in for the card (the FAT32 + real-package flow is
// test/release/card-session-e2e.sh). The session runtime-dir transport is unit-checked at the bottom.
//   node --test test/card-v2.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { assemble, keygen, signManifest, verifyManifest, TEST_LABEL } from '../card/card-manifest.mjs';
import { transportFor, sessionRuntimeDir } from '../daemon-transport.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const darwin = process.platform === 'darwin';
const T = fs.mkdtempSync(path.join(os.tmpdir(), 'card-v2-'));
const keys = keygen(path.join(T, 'keys'));
const forger = keygen(path.join(T, 'forger'));
const pkgSrc = path.join(T, 'src', 'ScriptureArmor-test.dmg');
fs.mkdirSync(path.dirname(pkgSrc)); fs.writeFileSync(pkgSrc, crypto.randomBytes(1 << 20));
const host = `${process.platform === 'win32' ? 'windows' : process.platform}-${process.arch}`;
const goodInspect = () => ({ version: '1.2.4', features: ['session-runtime-dir', 'tool-calls'], hostLibs: [], portable: true });

let n = 0;
function card({ id = host, key = keys.priv, inspect = goodInspect, opts = '' } = {}) {
  const out = path.join(T, `card${++n}`, 'ScriptureArmor');
  assemble({ out, keyFile: key, packages: [`${id}=${pkgSrc}${opts}`], inspect, cardId: `card-test${n}` });
  return out;
}
function start(dir, args, env = {}) {
  const r = spawnSync('sh', [path.join(dir, 'start'), ...args], { encoding: 'utf8', env: { ...process.env, ...env }, timeout: 120000 });
  return { code: r.status, out: `${r.stdout}${r.stderr}` };
}
const skip = !darwin || !['arm64', 'x64'].includes(process.arch) ? 'the assembled package kind (dmg) is darwin-only' : false;

test('a good card: signature verified first, host identified, tier measured, matching package selected and sha256-verified', { skip }, () => {
  const c = card();
  assert.equal(verifyManifest(c, fs.readFileSync(keys.pub, 'utf8')), true, 'Node-side verification agrees');
  const r = start(c, ['check']);
  assert.equal(r.code, 0, r.out);
  const order = ['manifest signature verified', 'performance tier', `selected: ${host}`, 'package sha256 verified', 'check passed'].map((s) => r.out.indexOf(s));
  assert.ok(order.every((i, k) => i >= 0 && (k === 0 || i > order[k - 1])), `order: ${order} in\n${r.out}`);
  assert.match(r.out, new RegExp(TEST_LABEL));
  assert.match(r.out, /card filesystem/);
  const m = JSON.parse(fs.readFileSync(path.join(c, 'manifest.json'), 'utf8'));
  for (const p of m.packages.filter((x) => x.id && !x.id.startsWith('component:') && !x.id.startsWith('runtime:'))) assert.ok(['verified', 'quarantined-not-shipped', 'not-built'].includes(p.status), p.id);
  // Runtime rows (2026-11-17) have their own status set; nothing is admitted while no owner key exists.
  for (const p of m.packages.filter((x) => x.id?.startsWith('runtime:'))) assert.ok(['quarantined-awaiting-ack', 'not-built'].includes(p.status), `${p.id}: ${p.status}`);
  assert.ok(m.packages.some((p) => p.status === 'quarantined-not-shipped'));
  assert.ok(m.files.some((f) => f.file === 'host-capabilities.mjs' && /^[0-9a-f]{64}$/.test(f.sha256)));
});

test('tampered manifest: refused before anything else is read', { skip }, () => {
  const c = card(); const f = path.join(c, 'manifest.json');
  fs.writeFileSync(f, fs.readFileSync(f, 'utf8').replace('"minTier":"1"', '"minTier":"0"'));
  const r = start(c, ['check']);
  assert.equal(r.code, 65, r.out); assert.match(r.out, /signature does NOT verify/); assert.doesNotMatch(r.out, /selected:/);
});

test('unsigned manifest (manifest.sig removed) and a truncated signature: refused', { skip }, () => {
  const c = card(); fs.rmSync(path.join(c, 'manifest.sig'));
  let r = start(c, ['check']); assert.equal(r.code, 65, r.out); assert.match(r.out, /manifest\.sig is missing/);
  fs.writeFileSync(path.join(c, 'manifest.sig'), Buffer.alloc(10));
  r = start(c, ['check']); assert.equal(r.code, 65, r.out); assert.match(r.out, /not a 64-byte Ed25519 signature/);
});

test('forged signature (manifest re-signed by another key): refused', { skip }, () => {
  const c = card(); signManifest(c, fs.readFileSync(forger.priv, 'utf8'));
  const r = start(c, ['check']); assert.equal(r.code, 65, r.out); assert.match(r.out, /different key/);
});

test('wrong architecture: a card whose only build is for another CPU refuses and names what it has', { skip }, () => {
  const other = host.endsWith('arm64') ? host.replace('arm64', 'x64') : host.replace('x64', 'arm64');
  const c = card({ id: other });
  const r = start(c, ['begin']);
  assert.equal(r.code, 67, r.out);
  assert.match(r.out, new RegExp(`the ${host} package is "not-built"`)); assert.match(r.out, new RegExp(`${other}: verified`));
  assert.match(r.out, /will not run another platform's build/);
  assert.equal(fs.existsSync(path.join(c, 'portable', 'ACTIVE-SESSION')), false);
});

test('missing package: refused with the exact file, hash and size to restore; nothing downloaded', { skip }, () => {
  const c = card(); fs.rmSync(path.join(c, 'platform', host, 'ScriptureArmor-test.dmg'));
  const r = start(c, ['check']); assert.equal(r.code, 66, r.out); assert.match(r.out, /listed but missing/); assert.match(r.out, /sha256 [0-9a-f]{64}, 1048576 bytes/); assert.match(r.out, /Nothing will be downloaded/);
});

test('damaged or replaced package (same size, and different size): refused at the sha256/size check', { skip }, () => {
  const c = card(); const f = path.join(c, 'platform', host, 'ScriptureArmor-test.dmg');
  const b = fs.readFileSync(f); b[1000] ^= 1; fs.writeFileSync(f, b);
  let r = start(c, ['check']); assert.equal(r.code, 72, r.out); assert.match(r.out, /sha256 [0-9a-f]+ does not match the signed manifest/);
  fs.appendFileSync(f, 'x'); r = start(c, ['check']); assert.equal(r.code, 72, r.out); assert.match(r.out, /size \d+ differs/);
});

test('a changed card support file (host-capabilities.mjs) is refused', { skip }, () => {
  const c = card(); fs.appendFileSync(path.join(c, 'host-capabilities.mjs'), '\n// changed\n');
  const r = start(c, ['check']); assert.equal(r.code, 72, r.out); assert.match(r.out, /host-capabilities\.mjs does not match the signed manifest/);
});

test('host requirements: missing host libraries, a higher tier, and the quarantine attribute are each explained', { skip }, () => {
  let c = card({ inspect: () => ({ ...goodInspect(), hostLibs: ['/nonexistent/armor-test/libx.dylib'], portable: false }) });
  let r = start(c, ['check']); assert.equal(r.code, 67, r.out); assert.match(r.out, /not self-contained[\s\S]*\/nonexistent\/armor-test\/libx\.dylib/);
  c = card({ opts: ',minTier=4' });
  r = start(c, ['check']); assert.equal(r.code, 67, r.out); assert.match(r.out, /needs performance tier 4/);
  c = card();
  const x = spawnSync('xattr', ['-w', 'com.apple.quarantine', '0081;00000000;test;', path.join(c, 'platform', host, 'ScriptureArmor-test.dmg')]);
  assert.equal(x.status, 0);
  r = start(c, ['check']); assert.equal(r.code, 67, r.out); assert.match(r.out, /quarantine attribute[\s\S]*xattr -d com\.apple\.quarantine/); assert.match(r.out, /does not remove it/);
});

test('read-only card: begin refuses with what to do; check still works', { skip: skip || (process.getuid?.() === 0 && 'root ignores modes') }, () => {
  const c = card();
  spawnSync('chmod', ['-R', 'a-w', c]);
  try {
    let r = start(c, ['begin']); assert.equal(r.code, 69, r.out); assert.match(r.out, /card is read-only/);
    r = start(c, ['check']); assert.equal(r.code, 0, r.out);
  } finally { spawnSync('chmod', ['-R', 'u+w', c]); }
});

test('wrong card: portable data from another card is not mixed in', { skip }, () => {
  const c = card(); fs.writeFileSync(path.join(c, 'portable', 'CARD-ID'), 'card-someoneelse');
  const r = start(c, ['begin']); assert.equal(r.code, 71, r.out); assert.match(r.out, /belongs to card card-someoneelse/);
});

test('no Ed25519 verifier: refuses and lists exactly what the host has', { skip }, () => {
  const c = card();
  let r = start(c, ['check'], { ARMOR_OPENSSL: '/usr/bin/openssl' });
  assert.equal(r.code, 68, r.out); assert.match(r.out, /\/usr\/bin\/openssl: (LibreSSL|OpenSSL)[^\n]*no working Ed25519/); assert.match(r.out, /OpenSSL 1\.1\.1 or newer/);
  const fake = path.join(T, 'fake-openssl'); fs.writeFileSync(fake, '#!/bin/sh\ncase "$1" in version) echo "OpenSSL 9.9 (fake)";; base64) /opt/homebrew/bin/openssl "$@";; *) exit 0;; esac\n', { mode: 0o755 });
  r = start(c, ['check'], { ARMOR_OPENSSL: fake });
  assert.equal(r.code, 68, r.out); assert.match(r.out, /ACCEPTS A WRONG SIGNATURE/);
});

test('the entry script survives losing its own file mid-run (the card is pulled): parsed up front, it completes or fails visibly', { skip }, async () => {
  const c = card();
  const slow = path.join(T, 'slow-openssl'); fs.writeFileSync(slow, '#!/bin/sh\ncase "$1" in speed) sleep 2;; esac\nexec /opt/homebrew/bin/openssl "$@"\n', { mode: 0o755 });
  const { spawn } = await import('node:child_process');
  const p = spawn('sh', [path.join(c, 'start'), 'check'], { env: { ...process.env, ARMOR_OPENSSL: slow } });
  let out = ''; p.stderr.on('data', (d) => { out += d; }); p.stdout.on('data', (d) => { out += d; });
  await new Promise((r) => setTimeout(r, 800));
  fs.truncateSync(path.join(c, 'start'), 0); // the file the shell is reading disappears from under it
  const code = await new Promise((r) => p.on('close', r));
  assert.equal(code, 0, out); assert.match(out, /check passed/);
});

test('an unstamped entry script (the repo template) refuses to verify anything', () => {
  const r = spawnSync('sh', [path.join(HERE, '..', 'card', 'start'), 'check'], { encoding: 'utf8' });
  assert.equal(r.status, 68, r.stderr); assert.match(r.stderr, /never stamped/);
});

test('backward compatibility: the v1 loader runs on a v2 card (finds and sha256-checks the platform package); start explains a v1 card', { skip }, () => {
  const c = card();
  assert.match(fs.readFileSync(path.join(c, 'platform', 'SHA256SUMS'), 'utf8'), new RegExp(`^[0-9a-f]{64}  ${host}/ScriptureArmor-test\\.dmg$`, 'm'));
  const f = path.join(c, 'platform', host, 'ScriptureArmor-test.dmg');
  // intact: the v1 loader passes its sha256 check and only then tries to attach (our synthetic bytes are not a disk image)
  let r = spawnSync('sh', [path.join(c, 'armor'), 'load'], { encoding: 'utf8' });
  assert.match(r.stderr, /verifying platform image/); assert.match(r.stderr, /could not attach/); assert.doesNotMatch(r.stderr, /does not match/);
  const b = fs.readFileSync(f); b[0] ^= 1; fs.writeFileSync(f, b);
  r = spawnSync('sh', [path.join(c, 'armor'), 'load'], { encoding: 'utf8' });
  assert.equal(r.status, 70); assert.match(r.stderr, /does not match platform\/SHA256SUMS/);
  // a v1 card (flat layout, no manifest) given to the v2 entry point
  const v1 = path.join(T, 'v1card', 'ScriptureArmor'); fs.mkdirSync(path.join(v1, 'platform'), { recursive: true });
  fs.copyFileSync(path.join(c, 'start'), path.join(v1, 'start')); fs.copyFileSync(pkgSrc, path.join(v1, 'platform', 'x.dmg'));
  fs.writeFileSync(path.join(v1, 'platform', 'SHA256SUMS'), `${crypto.createHash('sha256').update(fs.readFileSync(pkgSrc)).digest('hex')}  x.dmg\n`);
  r = start(v1, ['check']); assert.equal(r.code, 65, r.out); assert.match(r.out, /version-1 flat layout/); assert.match(r.out, /\.\/armor load/);
});

test('assemble refuses a key label that does not say what the key is, and manifest values that could break the format', () => {
  assert.throws(() => assemble({ out: path.join(T, 'bad', 'ScriptureArmor'), keyFile: keys.priv, label: 'my key', packages: [] }), /TEST KEY or PRODUCTION KEY/);
  assert.throws(() => assemble({ out: path.join(T, 'bad2', 'ScriptureArmor'), keyFile: keys.priv, packages: [`${host}=${pkgSrc},build=a"b`], inspect: goodInspect }), /forbidden character/);
});

// ---- session runtime dir (daemon-transport) ----
test('session runtime dir: endpoints and owner files move to a private host dir; anything not private is refused', () => {
  const id = '/Volumes/CARD/ScriptureArmor/portable/identity';
  const legacy = transportFor(id, 'darwin', {});
  assert.equal(legacy.socket, `${id}/vaultd.sock`); assert.equal(legacy.ownerSocket, `${id}/owner/vaultd.sock.owner`);
  const rt = fs.mkdtempSync('/tmp/armor-rt-test-'); fs.chmodSync(rt, 0o700);
  try {
    const t = transportFor(id, 'darwin', { ARMOR_RUNTIME_DIR: rt });
    for (const p of [t.socket, t.ownerSocket, t.ownerTokenPath, t.ownerConfirmPath('x')]) assert.ok(p.startsWith(fs.realpathSync(rt) + '/') || p.startsWith(rt + '/'), p);
    assert.ok(Buffer.byteLength(t.ownerSocket) <= 104, `${t.ownerSocket} fits sun_path`);
    assert.notEqual(transportFor('/other/identity', 'darwin', { ARMOR_RUNTIME_DIR: rt }).socket, t.socket, 'identities do not share endpoints');
    assert.equal(transportFor(id, 'win32', { ARMOR_RUNTIME_DIR: rt }).isPipe, true, 'win32 keeps its pipes');
    fs.chmodSync(rt, 0o755); assert.throws(() => transportFor(id, 'darwin', { ARMOR_RUNTIME_DIR: rt }), /not private/);
    fs.chmodSync(rt, 0o700);
    const link = `${rt}-link`; fs.symlinkSync(rt, link);
    try { assert.throws(() => sessionRuntimeDir({ ARMOR_RUNTIME_DIR: link }), /not a real directory/); } finally { fs.rmSync(link); }
    assert.throws(() => sessionRuntimeDir({ ARMOR_RUNTIME_DIR: 'relative/dir' }), /not an absolute path/);
    assert.throws(() => sessionRuntimeDir({ ARMOR_RUNTIME_DIR: `${rt}/absent` }), /does not exist/);
    assert.equal(sessionRuntimeDir({}), null);
  } finally { fs.rmSync(rt, { recursive: true, force: true }); }
});

test.after(() => { spawnSync('chmod', ['-R', 'u+w', T]); fs.rmSync(T, { recursive: true, force: true }); });
