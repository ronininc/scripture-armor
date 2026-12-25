// The phone's copy of the reading tools: up to date, the same answers as the Mac's, and boxed in.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';
import { planTools } from '../code-scan-loop.mjs';
import { runCodeTools } from '../tools/ronin/scanner-box/code-tools.mjs';
import { FAMILIES } from '../tools/ronin/tool-flaws/index.mjs';
import { samplesOf } from './helpers/tool-flaws.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..'), at = (...p) => path.join(ROOT, ...p);
const js = fs.readFileSync(at('scripture-armor/mobile/mobile-tools.js')), list = JSON.parse(fs.readFileSync(at('scripture-armor/mobile/mobile-tools.json')));
// A bare engine, like the phone's: no Node, no code from strings.
const engine = () => { const c = vm.createContext(Object.create(null), { codeGeneration: { strings: false, wasm: false } }); vm.runInContext(js.toString(), c); return c; };
const plain = (v) => JSON.parse(JSON.stringify(v)), keys = (r) => r.findings.map((f) => JSON.stringify(f)).sort();

test('the committed pack is built from the current tools, and its list matches it', () => {
  const r = spawnSync(process.execPath, [at('android/companion/tools/build-mobile-tools.mjs'), '--check'], { encoding: 'utf8' }); assert.equal(r.status, 0, r.stderr);
  assert.equal(crypto.createHash('sha256').update(js).digest('hex'), list.sha256); assert.equal(js.length, list.bytes); assert.equal(list.tools.length, 271);
});

test('the phone finds exactly what the Mac finds', async (t) => {
  const files = []; const add = (d, p = '') => { for (const e of fs.readdirSync(d, { withFileTypes: true })) e.isDirectory() ? add(path.join(d, e.name), p + e.name + '/') : files.push({ name: p + e.name, data: fs.readFileSync(path.join(d, e.name)) }); };
  add(at('test/fixtures-lang/bad')); const planted = files.length;
  for (const family of Object.keys(FAMILIES)) for (const [id, { bad }] of Object.entries(await samplesOf(family))) bad.forEach(([name, text], i) => files.push({ name: `${id}/${i}/${name}`, data: Buffer.from(text) }));
  files.push({ name: 'odd.bin', data: Buffer.from([0xff, 0xfe, 0, 1, 0xe2, 0x82]) }, { name: 'wide-le.js', data: Buffer.from('\ufeffeval(req.query.x) // ü 漢\n', 'utf16le') }, { name: 'wide-be.js', data: Buffer.from('\ufeffeval(req.query.x) // ü 漢\n', 'utf16le').swap16() }, { name: 'text ü.js', data: Buffer.from('eval(req.query.x) // ü 漢 \u{1F600}\n') });
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'mt-w-')), engines = fs.mkdtempSync(path.join(os.tmpdir(), 'mt-e-')); t.after(() => { for (const d of [work, engines]) fs.rmSync(d, { recursive: true, force: true }); });
  for (const f of files) { fs.mkdirSync(path.dirname(path.join(work, f.name)), { recursive: true }); fs.writeFileSync(path.join(work, f.name), f.data, { mode: 0o600 }); } // the phone is handed a file's text, never its permissions, so the Mac reads them as private files too
  for (const f of ['scan-langs.mjs', 'lib/rea.mjs', 'lib/rea-rules.mjs']) fs.copyFileSync(at(f), path.join(engines, path.basename(f)));
  const p = planTools(JSON.parse(fs.readFileSync(at('scripture-armor/tool-registry.json'))).tools);
  const mac = plain(await runCodeTools({ root: work, enginesDir: engines, rules: JSON.parse(fs.readFileSync(at('scripture-armor/tools/ronin/scanner-box/attack-surface-rules.json'))), job: { natives: p.natives.filter((n) => n !== 'format-inspection'), profiles: p.profiles, modules: p.modules, depth: 2, window: 48, names: files.map((f) => f.name) } }));
  const phone = plain(await engine().armorRead(files));
  assert.ok(mac.findings.length > 100 + files.length - planted); assert.deepEqual(keys(phone), keys(mac)); assert.deepEqual(phone.failed, []); assert.equal(phone.ran.length, 271); assert.deepEqual(phone.traces, mac.traces);
});

// The phone's engine takes at most 255 alternatives in a pattern with named groups, so the pack asks for longer ones by number.
test('a pattern asked for by number finds exactly what it finds by name', () => {
  const numbered = vm.runInNewContext(`${/^const numbered = [\s\S]*?^};/m.exec(fs.readFileSync(at('android/companion/tools/runtime.js'), 'utf8'))[0]}\nnumbered`);
  const same = (source, texts, flags = '') => { const byNumber = numbered(source); assert.doesNotMatch(byNumber.replace(/\\.|\[(?:\\.|[^\]\\])*\]/g, ''), /\(\?<[\w$]/, source); for (const text of texts) { const [a, b] = [new RegExp(source, flags), new RegExp(byNumber, flags)].map((r) => { const m = r.exec(text); return m && [m.index, ...m]; }); assert.deepEqual(b, a, `${source} on ${text}`); } };
  same('(?<q>["\'])a\\k<q>', ['"a"', '\'a\'', '"a\'', 'a']);
  same('(?<q>["\'])a\\k<q>|(?<q>[`])b\\k<q>', ['"a"', '`b`', '"a`', '`b"', 'x`b`']); // one name in two alternatives
  same('(?:(?<q>")|(?<q>\'))x\\k<q>y', ['"x"y', '\'x\'y', '"x\'y', '\'x"y']); // and asked for after both
  same('(?<a>x)\\k<a>1', ['xx1', 'x1', 'xx']); same('(?<a>x)(?:\\k<a>)?0', ['xx0', 'x0']); // a digit right behind it
  same('(?<=a)(?<!ba)(?<n>c)\\k<n>', ['acc', 'bacc', 'cc', 'ac']); // looking back is not a name
  same('[(?<n>|)](?<n>z)\\k<n>', ['<zz', '(zz', '|z', 'zz']); same('\\(\\?<n>(?<n>z)[\\]\\\\]\\k<n>', ['(?<n>z]z', '(?<n>z\\z', 'z]z']); // nor is one in a set or behind a stroke
  same('((?<a>x)|(?<b>y))(?<c>z)\\k<a>\\k<b>\\k<c>', ['xzxz', 'yzyz', 'xzyz', 'xzz']); same('(p)(?<a>x)(?:(q)|(?<b>y))\\k<b>\\1\\k<a>', ['pxyypx', 'pxqpx', 'pxyyp']); // numbers count every group
  same('(?<a>é+)\\k<a>|(?<a>\u{1F600})\\k<a>', ['éé', '\u{1F600}\u{1F600}', 'é'], 'iu');
  const long = `(?<q>["'])(?:${Array.from({ length: 300 }, (_, i) => `word${i}`).join('|')})\\k<q>`; same(long, ['say "word299" now', "'word7'", '"word7\'', '"word300"'], 'i');
});

test('one check cannot see the files of the one before it', async () => {
  const c = engine(), file = { name: '../../etc/a.js', data: Buffer.from('eval(req.query.x)') };
  assert.ok((await c.armorRead([file])).findings.length); assert.equal((await c.armorRead([{ name: 'b.txt', data: Buffer.from('hello') }])).findings.length, 0);
});

test('sudo rules are applied to sudo files only', async () => {
  const c = engine(), hits = async (name, text) => (await c.armorRead([{ name, data: Buffer.from(text) }])).findings.filter((f) => f.rule.startsWith('boxed-sudoers-')).length;
  assert.equal(await hits('notes.txt', 'hello\n'), 0); assert.ok(await hits('sudoers', 'bob ALL=(ALL) NOPASSWD: ALL\n') > 0); assert.ok(await hits('policy.conf', 'bob ALL=(ALL) NOPASSWD: ALL\n') > 0);
});

test('the pack asks its engine for nothing that could reach out', () => {
  const runtime = fs.readFileSync(at('android/companion/tools/runtime.js'), 'utf8');
  assert.doesNotMatch(runtime, /\bfetch\b|XMLHttpRequest|WebSocket|child_process|node:net|node:http|\beval\b|new Function|importScripts/);
  assert.deepEqual(vm.runInContext('[typeof fetch, typeof require, typeof process, typeof Buffer, typeof WebAssembly === "object" && 0]', engine()).slice(0, 4).join(), 'undefined,undefined,undefined,undefined');
});
