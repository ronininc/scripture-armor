// PR #23 review P1 (2026-12-08): the deep-content lane's printable-suffix
// split must be linear time on adversarial input.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { streamInspectFile, printableSuffixStart, STREAM_CHUNK_BYTES } from '../repository-stream.mjs';

test('printableSuffixStart matches the old /[\\x20-\\x7e]+$/ split on varied input', () => {
  const old = (t) => { const m = /[\x20-\x7e]+$/.exec(t); return t.length - (m ? m[0].length : 0); };
  let seed = 7;
  const next = () => (seed = (seed * 1103515245 + 12345) % 2147483648);
  const cases = ['', 'A', '\x00', 'abc\x00', '\x00abc', 'ab\x7fcd', 'ab\x1fcd ', '\xff\xfe~', ' '.repeat(10)];
  for (let i = 0; i < 500; i++) { let s = ''; const n = next() % 40; for (let j = 0; j < n; j++) s += String.fromCharCode(next() % 256); cases.push(s); }
  for (const t of cases) assert.equal(printableSuffixStart(t), old(t), JSON.stringify(t));
});

test('a long printable run ending in one non-printable byte per chunk scans in linear time', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-redos-'));
  try {
    const file = path.join(dir, 'weights.bin');
    const chunk = Buffer.alloc(STREAM_CHUNK_BYTES, 0x41);
    chunk[0] = 0x00; // opaque from the first byte: the deep lane runs
    chunk[chunk.length - 1] = 0x01;
    fs.writeFileSync(file, Buffer.concat([chunk, chunk, chunk, chunk]));
    const started = process.hrtime.bigint();
    const r = await streamInspectFile(file, 'weights.bin');
    const ms = Number(process.hrtime.bigint() - started) / 1e6;
    const cov = r.coverage.deepContentScan;
    assert.equal(cov.ran, true);
    assert.equal(cov.complete, true);
    assert.equal(cov.bytesScanned, 4 * STREAM_CHUNK_BYTES);
    assert.equal(cov.stringsExamined, 4);
    // The old regex needed ~28 s per chunk here (~2 min total); linear is milliseconds.
    assert.ok(ms < 3000, `deep scan took ${ms.toFixed(0)} ms`);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});
