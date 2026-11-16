import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { ghidraHomesIn } from '../scan.mjs';
// Pen-test F11: discovery matched only ghidra_*; build-standalone ships <app>/tools/ghidra.
test('Ghidra discovery accepts the bundled `ghidra` dir and versioned homes, prefers versioned, rejects look-alikes', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-ghidra-discovery-'));
  try {
    for (const name of ['ghidra', 'ghidra_12.2_PUBLIC', 'ghidra-evil', 'ghidrax', 'not-ghidra', 'jdk']) fs.mkdirSync(path.join(dir, name));
    assert.deepEqual(ghidraHomesIn(dir).map(p => path.basename(p)), ['ghidra_12.2_PUBLIC', 'ghidra']);
    fs.rmSync(path.join(dir, 'ghidra_12.2_PUBLIC'), { recursive: true });
    assert.deepEqual(ghidraHomesIn(dir).map(p => path.basename(p)), ['ghidra']);
    assert.deepEqual(ghidraHomesIn(path.join(dir, 'missing')), []);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});
