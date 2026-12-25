// The commands behind the SEAL and OPEN buttons, run as the app runs them, against a real vault.
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { armorDecode, armorEncode, registerIssuances } from '../armor.mjs';
import { daemonSocketFor } from '../daemon-transport.mjs';
import { realVault } from './helpers/real-vault.mjs';

const ARMOR = path.join(path.dirname(path.dirname(fileURLToPath(import.meta.url))), 'armor.mjs');
const sum = (b) => crypto.createHash('sha256').update(b).digest('hex');
const every = (dir) => fs.readdirSync(dir, { recursive: true, withFileTypes: true }).filter((e) => e.isFile()).map((e) => path.relative(dir, path.join(e.parentPath, e.name))).sort();
function command(v, args, onLine = () => {}) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [ARMOR, ...args, '--identity-dir', v.identityDir, '--json'], { stdio: ['ignore', 'pipe', 'pipe'] });
    let buf = '', err = ''; const said = [];
    child.stdout.on('data', (d) => { buf += d; let i; while ((i = buf.indexOf('\n')) >= 0) { const m = JSON.parse(buf.slice(0, i)); buf = buf.slice(i + 1); said.push(m); onLine(m); } });
    child.stderr.on('data', (d) => { err += d; });
    child.on('exit', (code) => resolve({ code, said, last: said.at(-1), err }));
  });
}
const saysYes = (v) => { const yes = []; return { yes, on: (m) => { if (m.asking) { yes.push(m.asking); v.owner({ cmd: 'approve', id: m.asking }); } } }; };

test('the glyph text of a sealed file is the same as ever, letter for letter', () => {
  const seed = Buffer.from('000102030405060708090a0b0c0d0e0f', 'hex');
  for (const [n, length, digest] of [
    [0, 0, 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'], [1, 2, 'f7ffeb52aaa44be1632275af905861ade66776f793a4c11735e75c8a5633bdd6'],
    [47, 78, 'd9847a198bce3865fd297388028857b0772e1c9da8607efc11cb59abd42e2505'], [48, 80, '4d5ae307ec98d9e0708da34e558ecb0eaf4541cf7d34be291f650a48ba06f068'],
    [49, 83, '3319fdfb094fcca7ce0f56567ae2fad916f18184fc9967d6d304f2dd0e92a186'], [96, 155, '4171834240e143db47a52f55e2f557e866ad53fea8fe820e0d17e7a0f63edb13'],
    [5000, 7631, '27515cfe945e50f1a75189a8129325e69444d1a274e88dca19660b97cd5d841a'],
  ]) {
    const bytes = Buffer.from(Array.from({ length: n }, (_, i) => (i * 37 + (i >> 5)) & 255)), text = armorEncode(bytes, seed);
    assert.equal(text.length, length); assert.equal(sum(Buffer.from(text, 'utf8')), digest); assert.deepEqual(armorDecode(text, seed), bytes);
  }
  // More than one block: the seam between two blocks must be a line end like any other.
  const big = crypto.randomBytes(48 * 1024 * 2 + 5), text = armorEncode(big, seed);
  assert.deepEqual(armorDecode(text, seed), big); assert.ok(text.split('\n').slice(0, -1).every((l) => [...l].length === 48));
  assert.throws(() => armorDecode(text + 'x', seed), /foreign glyph/);
});

test('a sealed copy goes where it was told, never over another file, and the original stays as it was', async (t) => {
  const v = await realVault(t), name = "Brief an Oma – für dich (2) 手紙 'x'.txt", src = path.join(v.dir, name), out = path.join(v.dir, 'kept', name + '.scripture');
  fs.writeFileSync(src, 'Liebe Oma'); fs.mkdirSync(path.dirname(out));
  const before = fs.statSync(src), done = await command(v, ['wrap', src, '--to-self', '--out', out]);
  assert.equal(done.code, 0, done.err); assert.equal(done.last.sealed, out); assert.equal(done.last.sha256, sum('Liebe Oma')); assert.equal(done.last.queued, 0); assert.equal(done.last.expires, null);
  assert.equal(fs.readFileSync(src, 'utf8'), 'Liebe Oma'); assert.equal(fs.statSync(src).mtimeMs, before.mtimeMs); assert.deepEqual(fs.readdirSync(v.dir).sort(), [name, 'i', 'kept'].sort());
  const first = fs.readFileSync(out), again = await command(v, ['wrap', src, '--to-self', '--out', out]);
  assert.equal(again.code, 1); assert.match(again.last.error, /EEXIST/); assert.deepEqual(fs.readFileSync(out), first, 'the file that was there is still the same');
});

test('one yes brings a whole folder back byte for byte, and the sealed folder can be opened again', async (t) => {
  const v = await realVault(t), src = path.join(v.dir, 'Steuer 2026'), sealed = path.join(v.dir, 'Steuer 2026 (sealed)');
  const files = { 'leer.txt': Buffer.alloc(0), 'a b/ümläut – 手紙.txt': Buffer.from('eins'), ['lang/' + 'n'.repeat(230) + '.txt']: Buffer.from('zwei'), 'groß.bin': crypto.randomBytes(9 * 1024 * 1024) };
  for (const [name, bytes] of Object.entries(files)) { fs.mkdirSync(path.dirname(path.join(src, name)), { recursive: true }); fs.writeFileSync(path.join(src, name), bytes); }
  for (const left of ['.git', 'node_modules']) { fs.mkdirSync(path.join(src, left)); fs.writeFileSync(path.join(src, left, 'x'), 'x'); }
  fs.symlinkSync('leer.txt', path.join(src, 'link'));
  const done = await command(v, ['wrap-repo', src, '--to-self', '--out', sealed]);
  assert.equal(done.code, 0, done.err); assert.equal(done.last.files, 4); assert.equal(done.last.parts, 5); assert.equal(done.last.queued + done.last.not_listed, 0);
  assert.deepEqual(done.last.left_out.sort(), ['.git', 'link', 'node_modules'], 'what is not in the sealed copy is said, not kept quiet');
  for (const round of ['eins', 'zwei']) {
    const into = path.join(v.dir, round), answer = saysYes(v), back = await command(v, ['unwrap-repo', sealed, '--into', into, '--keep'], answer.on);
    assert.equal(back.code, 0, back.err); assert.equal(answer.yes.length, 1, 'asked once for the folder, not once per file');
    assert.deepEqual([back.last.opened, back.last.files, back.last.of, back.last.missing_count], [into, 4, 4, 0]);
    assert.deepEqual(every(into), Object.keys(files).map((n) => path.normalize(n)).sort());
    for (const [name, bytes] of Object.entries(files)) assert.equal(sum(fs.readFileSync(path.join(into, name))), sum(bytes), name);
  }
  assert.deepEqual(fs.readdirSync(path.join(v.identityDir, 'out')), [], 'no opened file is left lying in the vault');
});

test('a changed, a missing and an outdated part are named and left out; nothing half-written, the rest comes back', async (t) => {
  const v = await realVault(t), src = path.join(v.dir, 's'), sealed = path.join(v.dir, 's.sealed'); fs.mkdirSync(src);
  for (const n of ['a', 'b', 'c', 'd']) fs.writeFileSync(path.join(src, n + '.txt'), 'file ' + n);
  fs.writeFileSync(path.join(src, 'tool.js'), 'eval(atob("YWxlcnQoMSk="))\n');
  const done = await command(v, ['wrap-repo', src, '--to-self', '--out', sealed]);
  assert.equal(done.last.expiring, 1); assert.ok(Date.parse(done.last.expires) > Date.now() + 6 * 864e5, 'whoever seals code is told that it opens for a week only');
  await v.later(8);
  const part = (n) => path.join(sealed, every(sealed).find((f) => path.basename(f).startsWith(n + '.txt')));
  const glyphs = [...fs.readFileSync(part('b'), 'utf8')], at = glyphs.length - 6; [glyphs[at], glyphs[at - 1]] = [glyphs[at - 1], glyphs[at]];
  fs.writeFileSync(part('b'), glyphs.join('')); fs.rmSync(part('c'));
  const into = path.join(v.dir, 'back'), back = await command(v, ['unwrap-repo', sealed, '--into', into, '--keep'], saysYes(v).on);
  assert.equal(back.code, 1); assert.deepEqual([back.last.files, back.last.of, back.last.missing_count], [2, 5, 3]);
  assert.deepEqual(back.last.missing.map((m) => [m.path, m.why.replace(/ package .*/, '')]), [['b.txt', 'beacon: bad-frame-signature'], ['c.txt', 'missing'], ['tool.js', 'expired']]);
  assert.deepEqual(every(into), ['a.txt', 'd.txt']); assert.deepEqual(fs.readdirSync(path.join(v.identityDir, 'out')), []);
});

test('a folder of thousands of files is entered in the vault completely', async (t) => {
  const v = await realVault(t);
  const frames = Array.from({ length: 2100 }, () => ({ v: 4, canary: crypto.randomUUID(), commit: crypto.randomBytes(32).toString('hex'), recipient_seal_fp: v.me.sealFp, sender_sign_fp: v.me.signFp, created: new Date().toISOString(), expiry: null }));
  assert.deepEqual(await registerIssuances(v.identityDir, daemonSocketFor(v.identityDir), frames), { synced: 2100, queued: 0, refused: [] });
  const known = JSON.parse(fs.readFileSync(path.join(v.identityDir, 'registry.json'), 'utf8')).entries; assert.ok(frames.every((f) => known[f.canary]));
});
