// The engine compiled into the companion, built here from the same C files, against the Mac's engine.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..'), APP = path.join(ROOT, 'android/companion/app/src'), CPP = path.join(APP, 'main/cpp');
const cc = ['cc', 'gcc', 'clang'].find((c) => spawnSync(c, ['--version']).status === 0), skip = cc && process.platform !== 'win32' ? false : 'no C compiler here';
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-engine-')), bin = path.join(dir, 'run'); test.after(() => fs.rmSync(dir, { recursive: true, force: true }));
const run = (tools, seconds, folder, names) => spawnSync(bin, [tools, String(seconds), folder, ...names], { encoding: 'utf8', maxBuffer: 64e6 });
const hostile = (js, seconds = 10) => { const f = path.join(dir, 'x.js'); fs.writeFileSync(f, js); return run(f, seconds, dir, []); };

test('the engine source is only the language: no files, network, programs or timers', () => {
  assert.deepEqual(fs.readdirSync(path.join(CPP, 'quickjs')).filter((f) => f.endsWith('.c')).sort(), ['dtoa.c', 'libregexp.c', 'libunicode.c', 'quickjs.c']);
  for (const f of ['engine.c', 'quickjs/quickjs.c', 'quickjs/libregexp.c', 'quickjs/libunicode.c', 'quickjs/dtoa.c']) assert.doesNotMatch(fs.readFileSync(path.join(CPP, f), 'utf8'), /\b(?:fopen|socket|connect|execve?|popen|system|fork|dlopen)\s*\(/, f);
});

test('it builds, and answers exactly as the Mac does', { skip }, async () => {
  const q = ['quickjs', 'dtoa', 'libregexp', 'libunicode'].map((f) => path.join(CPP, 'quickjs', f + '.c'));
  const built = spawnSync(cc, ['-O2', '-D_GNU_SOURCE', '-std=gnu11', '-w', '-o', bin, path.join(APP, 'test/cpp/run-engine.c'), path.join(CPP, 'engine.c'), ...q, '-lm', '-lpthread'], { encoding: 'utf8' }); assert.equal(built.status, 0, built.stderr);
  const tools = path.join(ROOT, 'scripture-armor/mobile/mobile-tools.js'), bad = path.join(ROOT, 'test/fixtures-lang/bad');
  const names = fs.readdirSync(bad, { recursive: true }).filter((n) => fs.statSync(path.join(bad, n)).isFile());
  const phone = run(tools, 60, bad, names); assert.equal(phone.status, 0, phone.stdout.slice(0, 300));
  const c = vm.createContext(Object.create(null)); vm.runInContext(fs.readFileSync(tools, 'utf8'), c);
  const mac = await c.armorRead(names.map((name) => ({ name, data: fs.readFileSync(path.join(bad, name)) })));
  assert.ok(mac.findings.length > 100); assert.equal(phone.stdout.trim(), JSON.stringify(mac));
});

test('a hostile tool gets no way out, no endless run and no endless memory', { skip }, () => {
  const r = hostile("globalThis.armorRead=async()=>['fetch','require','process','std','os','XMLHttpRequest','WebSocket','setTimeout','Worker','console'].map((k)=>typeof globalThis[k])");
  assert.deepEqual([...new Set(JSON.parse(r.stdout))], ['undefined']);
  const loop = hostile('globalThis.armorRead=async()=>{for(;;);}', 1); assert.equal(loop.status, 1); assert.match(loop.stdout, /too long/);
  const caught = hostile('globalThis.armorRead=async()=>{for(;;){try{for(;;);}catch{}}}', 1); assert.equal(caught.status, 1);
  const mem = hostile('globalThis.armorRead=async()=>{const a=[];for(;;)a.push(new Uint8Array(1e7).fill(1));}'); assert.equal(mem.status, 1, String(mem.signal));
  const deep = hostile('globalThis.armorRead=async()=>{const f=()=>f()+1;return f();}'); assert.equal(deep.status, 1, String(deep.signal));
});
