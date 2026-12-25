// "Format inspection" looks for real flaws in files that are not plain text:
// key stores, certificates, archives, documents, pictures, databases, dumps,
// saved models and compiled files. It only reads them, from memory.
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { FORMAT_CLASSES, formatFlaws, zipList } from '../tools/ronin/format-flaws/format-flaws.mjs';
import { CLASSES } from '../tools/ronin/code-flaws/code-flaws.mjs';
import { codeBoxAvailability, runCodeBox } from '../tools/ronin/scanner-box/code-box.mjs';
import { lintClass } from './helpers/tool-flaws.mjs';
import { bad, good, zip } from './helpers/binary-samples.mjs';

test('each planted file is found, and named for what is wrong with it', () => {
  for (const [name, data, cls, line = 0] of bad()) { const got = formatFlaws(Buffer.from(data), name); assert.deepEqual([...new Set(got.map((f) => f.cls))], [cls], `${name}: ${JSON.stringify(got)}`); assert.equal(got[0].line, line, name); }
});
test('safe look-alikes and broken files stay quiet', () => { for (const [name, data] of good()) assert.deepEqual(formatFlaws(Buffer.from(data), name), [], name); });
test('findings are in plain words, repeat no secret, and each kind can be reported', () => {
  for (const [name, data] of bad()) for (const f of formatFlaws(Buffer.from(data), name)) {
    assert.ok(f.detail.length >= 40 && f.detail.length <= 260 && f.detail.endsWith('.') && f.fix.length >= 10 && f.fix.length <= 200 && f.fix.endsWith('.'), `${name}: ${f.detail.length} ${f.fix.length}`);
    assert.doesNotMatch(JSON.stringify(f), /Example-Passw0rd|QQQQ7777|MIIEp|YWRtaW4/); assert.ok(FORMAT_CLASSES[f.cls] || CLASSES.includes(f.cls), f.cls);
  }
  assert.deepEqual(Object.entries(FORMAT_CLASSES).flatMap(([c, i]) => lintClass(c, i)), []);
});
test('hostile files end quickly: random bytes, cut-off files, and an archive that grows without end', () => {
  const t0 = Date.now(), all = bad(); for (const [name, data] of all) { const b = Buffer.from(data); for (const cut of [1, 5, 13, b.length >> 1, b.length - 3]) formatFlaws(b.subarray(0, Math.max(1, cut)), name); }
  for (let i = 0; i < 60; i++) { const [name, data] = all[i % all.length], b = Buffer.from(data); for (let k = 0; k < 20; k++) b[crypto.randomInt(b.length)] = crypto.randomInt(256); formatFlaws(b, name); }
  // An archive that lies about its sizes gets no more room than an honest one.
  const lies = zip(Array.from({ length: 12 }, (_, i) => [`${i}.pkl`, '\0'.repeat(4_000_000)])); for (let i = 0; i + 46 < lies.length; i++) if (lies.readUInt32LE(i) === 0x02014b50) lies.writeUInt32LE(0, i + 24);
  assert.ok(zipList(lies).reduce((n, e) => n + e.data().length, 0) <= 24 * 1024 * 1024); const twice = zipList(zip([['a', 'x'.repeat(3_000_000)]]))[0]; for (let i = 0; i < 20; i++) assert.equal(twice.data().length, 3_000_000, 'read again, counted once');
  formatFlaws(zip(Array.from({ length: 40 }, (_, i) => [`${i}.class`, '\0'.repeat(4_000_000)])), 'bomb.jar'); assert.ok(Date.now() - t0 < 8000, `${Date.now() - t0} ms`);
});
const { ok, reason } = codeBoxAvailability();
test('in the sealed box, Format inspection reports each planted file under its own name', { skip: !ok && reason, timeout: 60000 }, async () => {
  const files = bad().map(([name, data], i) => ({ name: `${i}/${name}`, data: Buffer.from(data) })), r = await runCodeBox({ files, job: { natives: ['format-inspection'], depth: 2 } });
  assert.equal(r.ok, true, r.reason); assert.deepEqual(r.result.failed, []);
  assert.deepEqual(files.filter((f) => !r.result.findings.some((x) => x.tool === 'format-inspection' && x.file === f.name)).map((f) => f.name), []);
});
