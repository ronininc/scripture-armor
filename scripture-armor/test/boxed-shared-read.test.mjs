// A batch of files is read once and shared by all analyzers, with the same
// answers as when each of them reads every file again.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { analyzeBoxedTree, openTree, PROFILES } from '../tools/ronin/boxed-defense/analyze.mjs';

const ids = PROFILES.profiles.map((p) => p.id), mark = (n) => PROFILES.profiles[n].stringIndicators[0];
const folder = (t, files) => { const d = fs.mkdtempSync(path.join(os.tmpdir(), 'shared-')); t.after(() => fs.rmSync(d, { recursive: true, force: true })); for (const [n, x] of Object.entries(files)) { fs.mkdirSync(path.dirname(path.join(d, n)), { recursive: true }); fs.writeFileSync(path.join(d, n), x); } return d; };

const same = (d, which) => { const tree = openTree(d); for (const id of which) assert.deepEqual(analyzeBoxedTree(d, id, tree), analyzeBoxedTree(d, id), id); };
test('every analyzer gives the same answer on a shared read as on its own', (t) => same(folder(t, {
  'a.txt': `x ${mark(0)} y ${mark(7).toUpperCase()}\npassword = "x1234567"\n`, 'src/key.pem': '-----BEGIN PRIVATE ' + 'KEY-----\nabc\n', 'etc/sudoers': 'bob ALL=(ALL) NOPASSWD: ALL\n', 'schema.graphql': 'type Query { a: Int }\n', 'dump.dmp': Buffer.concat([Buffer.from('MDMP'), Buffer.alloc(300)]), 'empty.txt': '', 'conf/snmpd.conf': 'rocommunity public\r\n', 'vpn/ipsec.conf': 'conn office\n', 'edge.log': 'a'.repeat(262144 - 3) + mark(5) + 'b'.repeat(9),
}), ids));
test('the same on files over one megabyte, for one analyzer of each kind', (t) => {
  const big = 'ordinary text, nothing to see é\r\n'.repeat(32000), one = new Map(PROFILES.profiles.map((p) => [p.kind, p.id]));
  same(folder(t, { 'one.log': big + mark(3) + '\n', 'edge.log': 'a'.repeat(262144 - 3) + mark(5) + 'b'.repeat(1048576), 'sudoers': `${'# note\n'.repeat(150000)}eve ALL=(ALL) NOPASSWD: ALL\n`, 'secret.txt': `${big}api_key = Example-Passw0rd-1\n` }), [...one.values(), ids[3], ids[5]]);
});
test('the same where letters are odd: other alphabets, halves of words, words without a gap, and in capitals', (t) => {
  const words = PROFILES.profiles.flatMap((p) => p.stringIndicators), odd = (f) => words.map(f).join('\n');
  same(folder(t, {
    'kelvin.txt': odd((w) => w.replace(/k/gi, '\u212a')), 'dotted.txt': odd((w) => w.replace(/i/gi, '\u0130')), 'long-s.txt': odd((w) => w.replace(/s/gi, '\u017f')), 'capitals.txt': odd((w) => w.toUpperCase()), 'halves.txt': odd((w) => w.slice(0, -1)), 'no-gap.txt': words.join(''), 'wide.txt': Buffer.from(`\ufeff${words.join('\n')}`, 'utf16le'),
    'token.txt': 'to\u212aen = abc', 'joined.repo': 'rt', 'mix.yaml': 'attack_technique: T1059.001\napi-key : 1\nAKIAABCDEFGHIJKLMNOP\nrwcommunity x\ntype\n Query\nconn a\nLsass Finding\n', 'edge.txt': `${'a'.repeat(262144 - 2)}${words[40]}${'b'.repeat(262144 - 4)}${words[90]}`,
  }), ids);
});
test('all analyzers together go through a file a few times, not once each', (t) => {
  const text = 'const value = compute(first, second); // token, report, type\n'.repeat(4000), d = folder(t, { 'a.js': text }), tree = openTree(d); let letters = 0;
  for (const [of, names] of [[String.prototype, ['includes', 'indexOf', 'toLowerCase']], [RegExp.prototype, ['test']]]) for (const name of names) { const real = of[name]; of[name] = function (x) { letters += of === String.prototype ? this.length : String(x).length; return real.call(this, x); }; t.after(() => { of[name] = real; }); }
  for (const id of ids) analyzeBoxedTree(d, id, tree); assert.ok(letters < 60 * text.length, `each letter was looked at ${Math.round(letters / text.length)} times`);
});
test('a file that cannot be read is reported by every analyzer, not skipped', { skip: process.platform === 'win32' }, (t) => {
  const d = folder(t, { 'a.txt': 'x', 'b.txt': 'y' }), tree = openTree(d); fs.rmSync(path.join(d, 'a.txt')); fs.symlinkSync('/etc/hostname', path.join(d, 'a.txt'));
  for (const id of ids.slice(0, 3)) assert.ok(analyzeBoxedTree(d, id, tree).some((f) => f.id === 'boxed-content-not-verified' && f.file === 'a.txt'), id);
});
test('all analyzers together stay quick on a full batch', (t) => {
  const d = folder(t, Object.fromEntries(Array.from({ length: 120 }, (_, i) => [`f${i}.js`, 'const value = compute(first, second);\n'.repeat(200)]))), tree = openTree(d), t0 = performance.now();
  for (const id of ids) analyzeBoxedTree(d, id, tree); assert.ok(performance.now() - t0 < 2500, `${Math.round(performance.now() - t0)} ms`);
});
