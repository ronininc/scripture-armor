import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs'; import os from 'node:os'; import path from 'node:path';
import { buildEvidenceBundle, verifyEvidenceBundle, bundleFromLoopChain, writeBundleDir, verifyBundleDir, evidenceBundleRecord, EVIDENCE_SCHEMA } from '../evidence-bundle.mjs';

const arts = () => ([
  { name: 'prove-receipt.txt', kind: 'extraction-proof', content: 'marker ARMOR-PROVE-abc echoed', at: 1000 },
  { name: 'prove-chain-log.json', kind: 'chain-log', content: JSON.stringify(['planted', 'included', 'readback']), at: 1001 },
]);

test('build + verify: clean bundle passes', () => {
  const b = buildEvidenceBundle({ engagementId: 'eng-1', findingId: 'find-1', artifacts: arts(), createdAt: 1000 });
  assert.equal(b.manifest.schema, EVIDENCE_SCHEMA);
  assert.equal(b.manifest.artifacts.length, 2);
  assert.equal(b.seal.alg, 'sha256');
  assert.deepEqual(verifyEvidenceBundle(b), { ok: true, problems: [] });
});
test('duplicate artifact names refuse', () => {
  assert.throws(() => buildEvidenceBundle({ artifacts: [{ name: 'x', content: 'a' }, { name: 'x', content: 'b' }] }), /duplicate artifact/);
});
test('tamper: flipping an artifact byte is caught by sha256', () => {
  const b = buildEvidenceBundle({ artifacts: arts(), createdAt: 1000 });
  b.blobs.set('prove-receipt.txt', Buffer.from('marker ARMOR-PROVE-abd echoed')); // same length, one byte flipped
  const v = verifyEvidenceBundle(b);
  assert.equal(v.ok, false); assert.ok(v.problems.some((p) => /sha256 mismatch: prove-receipt/.test(p)));
});
test('tamper: altering the manifest is caught by the seal', () => {
  const b = buildEvidenceBundle({ artifacts: arts(), createdAt: 1000 });
  b.manifest.findingId = 'find-SWAPPED';
  const v = verifyEvidenceBundle(b);
  assert.equal(v.ok, false); assert.ok(v.problems.some((p) => /seal mismatch/.test(p)));
});
test('bundleFromLoopChain: turns a prove->plug->retest chain into artifacts', () => {
  const chain = { outcome: 'SHIELDED', shipped: true, headline: 'SHIPPED', steps: [
    { step: 'PROVE', outcome: 'PROVEN', receipt: 'marker echoed', chainLog: ['planted', 'included'] },
    { step: 'PLUG', purged: ['poisoned-session'], sealed: ['config'], at: 1100 },
    { step: 'RETEST', outcome: 'SHIELDED', control: 'enabled=0', chainLog: ['race', 'nothing'] },
  ] };
  const b = bundleFromLoopChain(chain, { engagementId: 'eng-1', findingId: 'find-1' });
  const names = b.manifest.artifacts.map((a) => a.name);
  assert.ok(names.includes('prove-receipt.txt'));
  assert.ok(names.includes('plug-receipt.json'));
  assert.ok(names.includes('retest-receipt.txt') || names.includes('retest-control.txt'));
  assert.ok(names.includes('chain-outcome.json'));
  assert.equal(verifyEvidenceBundle(b).ok, true);
});
test('disk round-trip: write then independently verify from disk', () => {
  const b = buildEvidenceBundle({ artifacts: arts(), createdAt: 1000 });
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ev-'));
  writeBundleDir(dir, b);
  assert.ok(fs.existsSync(path.join(dir, 'MANIFEST.json')));
  assert.ok(fs.existsSync(path.join(dir, 'SEAL.json')));
  assert.ok(fs.existsSync(path.join(dir, 'artifacts', 'prove-receipt.txt')));
  assert.equal(verifyBundleDir(dir).ok, true);
  // tamper a file on disk -> caught
  fs.writeFileSync(path.join(dir, 'artifacts', 'prove-receipt.txt'), 'TAMPERED');
  assert.equal(verifyBundleDir(dir).ok, false);
  fs.rmSync(dir, { recursive: true, force: true });
});
test('two-layer record', () => {
  const b = buildEvidenceBundle({ artifacts: arts(), createdAt: 1000, bundleId: 'ev-fixed' });
  const r = evidenceBundleRecord(b);
  assert.match(r.plain, /ev-fixed/); assert.match(r.plain, /SHA-256 alone/);
  assert.equal(r.technical.schema, EVIDENCE_SCHEMA); assert.equal(r.technical.artifacts.length, 2);
});
