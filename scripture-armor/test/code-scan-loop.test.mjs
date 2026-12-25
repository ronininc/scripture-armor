// The repeat-until-clean scan, run for real inside the sealed box.
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { runCodeBox, codeBoxAvailability } from '../tools/ronin/scanner-box/code-box.mjs';
import { runCodeScan, folderSource, memorySource, boxesFor } from '../code-scan-loop.mjs';

const { ok, reason } = codeBoxAvailability();
const tmp = () => fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'code-loop-')));
const digest = (dir) => {
  const h = crypto.createHash('sha256');
  for (const e of fs.readdirSync(dir, { recursive: true }).sort()) { const st = fs.lstatSync(path.join(dir, e)); h.update(`${e}|${st.mode}|${st.size}|${st.mtimeMs}`); if (st.isFile()) h.update(fs.readFileSync(path.join(dir, e))); }
  return h.digest('hex');
};
const FILES = {
  'app.js': 'const { ping } = require("./lib/run");\napp.get("/p", (req, res) => {\n  ping(1, req.query.host);\n});\n',
  'lib/run.js': 'const { exec } = require("child_process");\nfunction ping(count, host) {\n  exec("ping " + host);\n}\nmodule.exports = { ping };\n',
  'db.py': 'uid = request.args.get("id")\nsql = "SELECT * FROM t WHERE id=" + uid\nlog(1)\ncur.execute(sql)\n',
  'Dockerfile': 'FROM node:latest\nUSER root\n',
  'ok.js': 'export const add = (a, b) => a + b;\n',
};
const project = (files = FILES) => { const d = tmp(); for (const [n, t] of Object.entries(files)) { fs.mkdirSync(path.dirname(path.join(d, n)), { recursive: true }); fs.writeFileSync(path.join(d, n), t); } return d; };

test('box: a hostile tool cannot write outside, reach the network, start a program or see the scanned folder', { skip: !ok && reason, timeout: 60000 }, async () => {
  const dir = project(), before = digest(dir);
  let hits = 0; const server = http.createServer((q, r) => { hits++; r.end(); });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  try {
    const r = await runCodeBox({ files: [{ name: 'a.js', data: Buffer.from('x') }], job: { selftest: { write: path.join(dir, 'planted'), read: path.join(dir, 'app.js'), port: server.address().port, home: os.homedir() } } });
    assert.equal(r.ok, true, r.reason);
    for (const [k, v] of Object.entries(r.result.selftest)) assert.notEqual(v, 'ALLOWED', k);
    assert.deepEqual(Object.keys(r.result.selftest).sort(), ['connectLocal', 'connectOut', 'readTarget', 'spawnShell', 'writeCode', 'writeHome', 'writeTarget']);
    assert.equal(hits, 0);
    assert.equal(digest(dir), before);
  } finally { server.close(); fs.rmSync(dir, { recursive: true, force: true }); }
});

test('loop: finds more on later passes, stops after clean passes, never changes the code, and says what it did not check', { skip: !ok && reason, timeout: 120000 }, async () => {
  const dir = project(), before = digest(dir), seen = [];
  try {
    const r = await runCodeScan({ source: folderSource(dir), cleanPasses: 2, minutes: 2, onProgress: (e) => seen.push(e) });
    assert.equal(r.stopped, 'clean', JSON.stringify(r.passes));
    const has = (cls, file, line) => r.findings.find((f) => f.cls === cls && f.file === file && (!line || f.line === line));
    assert.ok(has('sql-injection', 'db.py', 4) && has('command-injection', 'app.js', 3) && has('container-config', 'Dockerfile'), JSON.stringify(r.findings));
    assert.equal(has('sql-injection', 'db.py', 4).foundInPass, 2, 'needs the deeper setting');
    assert.deepEqual(has('sql-injection', 'db.py', 4).foundBy, ['Source scan'], 'each finding names the tools that found it');
    assert.ok(r.passes.slice(-2).every((p) => p.full && p.newFindings === 0));
    assert.match(r.summary, /No more found by these tools in 2 clean passes/);
    assert.doesNotMatch(JSON.stringify(r), /no bugs exist|bug-free|secure\./i);
    assert.equal(r.coverage.tools.registered, 274);
    assert.equal(r.coverage.tools.ran + r.coverage.tools.skipped.length + r.coverage.tools.failed.length, 274);
    assert.deepEqual(r.coverage.tools.skipped.map((t) => t.id).sort(), ['binary-analysis', 'execution-pass']);
    assert.equal(r.coverage.tools.traceOnly, 0); assert.equal(r.coverage.tools.canFindFlaws, 272, 'every tool that reads code looks for flaws, not just for the names of hacking tools');
    assert.equal(r.coverage.files.read, 5);
    assert.ok(r.ruledOut.some((x) => x.cls === 'xxe'));
    assert.ok(new Set(r.findings.map((f) => f.id)).size === r.findings.length);
    assert.equal(r.targetUnchanged, true);
    assert.equal(digest(dir), before);
    assert.ok(seen.length > 3);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('loop: a stop request and the time limit both end it, and neither is called clean', { skip: !ok && reason, timeout: 60000 }, async () => {
  const files = { 'a.js': 'eval(req.body.x);\n' };
  const ac = new AbortController();
  const stopped = await runCodeScan({ source: memorySource(files), signal: ac.signal, onProgress: () => ac.abort() });
  assert.equal(stopped.stopped, 'owner');
  const late = await runCodeScan({ source: memorySource(files), minutes: 0.00001 });
  assert.equal(late.stopped, 'time');
  for (const r of [stopped, late]) assert.doesNotMatch(r.summary, /clean pass/);
});

test('loop: code inside an archive is read, unreadable files are listed, and secrets are not repeated', { skip: !ok && reason, timeout: 90000 }, async () => {
  const { gzipSync } = await import('node:zlib');
  const tar = (name, text) => { const h = Buffer.alloc(512); h.write(name); h.write('0000644\0', 100); h.write('0000000\0', 108); h.write('0000000\0', 116); h.write(Buffer.byteLength(text).toString(8).padStart(11, '0') + '\0', 124); h.write('00000000000\0', 136); h.write('        ', 148); h.write('0', 156); h.write('ustar\0' + '00', 257); let s = 0; for (const b of h) s += b; h.write(s.toString(8).padStart(6, '0') + '\0 ', 148); const d = Buffer.alloc(Math.ceil(text.length / 512) * 512); d.write(text); return Buffer.concat([h, d, Buffer.alloc(1024)]); };
  const r = await runCodeScan({ source: memorySource({ 'pkg.tgz': gzipSync(tar('src/in.js', 'eval(req.body.x);\n')), 'huge.js': Buffer.alloc(9 * 1024 * 1024, 97), 'conf.js': "const dbPassword = 'Winter-2024-prod';\n" }), minutes: 1 });
  assert.ok(r.findings.some((f) => f.cls === 'code-execution' && /pkg\.tgz!.*in\.js/.test(f.file)), JSON.stringify(r.findings));
  assert.ok(r.coverage.files.notRead.some((x) => x.file === 'huge.js' && /large/.test(x.reason)));
  assert.ok(r.findings.some((f) => f.cls === 'hardcoded-secret'));
  assert.doesNotMatch(JSON.stringify(r), /Winter-2024/);
});

test('loop: when the box cannot run, the scan fails; it is never called clean', async () => {
  const broken = async () => ({ ok: false, reason: 'sandbox refused' });
  await assert.rejects(runCodeScan({ source: memorySource({ 'a.js': 'eval(req.body.x)' }), runBox: broken, minutes: 0.2 }), /could not read any file.*sandbox refused/is);
});

test('loop: a file the tools cannot finish is listed and named in the summary', async () => {
  const runBox = async ({ files }) => (files.some((f) => f.name === 'bad.js') ? { ok: false, reason: 'crashed' } : { ok: true, result: { findings: [], traces: {}, notes: 0, ran: ['source-scan'], failed: [], limits: [], imports: {}, refused: [] } });
  const r = await runCodeScan({ source: memorySource({ 'bad.js': 'x', 'good.js': 'y' }), runBox, minutes: 0.2 });
  assert.ok(r.coverage.files.notRead.some((f) => f.file === 'bad.js'));
  assert.match(r.summary, /1 file could not be read/);
});

test('memory: all tools together need less than half the room a Mac gives one program for translated search patterns', { timeout: 120000 }, () => {
  // An Apple chip allows 128 MB. Without giving it back after each tool, all patterns need about 200, and the program ends.
  const run = spawnSync(process.execPath, ['--input-type=module', '-e', `import { inRoomOf } from ${JSON.stringify(new URL('./helpers/pattern-room.mjs', import.meta.url).href)}; console.log(JSON.stringify(await inRoomOf(60, 200)));`], { encoding: 'utf8' });
  assert.equal(run.status, 0, run.stderr.slice(0, 400)); const r = JSON.parse(run.stdout); assert.equal(r.error, undefined); assert.equal(r.failed, 0); assert.ok(r.files >= 190 && r.findings > r.files, run.stdout);
});
test('memory: an 8 GB machine gets one box at a time; bigger ones get more, never above four', () => {
  const GiB = 1024 ** 3;
  assert.equal(boxesFor({ totalMem: 8 * GiB, cpus: 8 }), 1);
  assert.equal(boxesFor({ totalMem: 4 * GiB, cpus: 8 }), 1);
  assert.equal(boxesFor({ totalMem: 16 * GiB, cpus: 8 }), 2);
  assert.equal(boxesFor({ totalMem: 64 * GiB, cpus: 12 }), 4);
  assert.equal(boxesFor({ totalMem: 64 * GiB, cpus: 1 }), 1);
});

test('folder source: refuses unsafe folders and never follows links out', () => {
  const dir = project(), out = tmp();
  try {
    fs.writeFileSync(path.join(out, 'secret.txt'), 's'); fs.symlinkSync(path.join(out, 'secret.txt'), path.join(dir, 'link.txt'));
    fs.mkdirSync(path.join(dir, 'node_modules/x'), { recursive: true }); fs.writeFileSync(path.join(dir, 'node_modules/x/i.js'), '1');
    const s = folderSource(dir), listed = s.list();
    assert.ok(!listed.some((f) => /link|node_modules/.test(f.name)));
    assert.ok(s.skipped.some((x) => x.file === 'link.txt') && s.skipped.some((x) => x.file === 'node_modules'));
    assert.throws(() => s.read('../' + path.basename(out) + '/secret.txt'));
    for (const bad of ['/', os.homedir(), path.join(os.homedir(), '.ssh'), 'relative']) assert.throws(() => folderSource(bad), /folder/i, bad);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); fs.rmSync(out, { recursive: true, force: true }); }
});
