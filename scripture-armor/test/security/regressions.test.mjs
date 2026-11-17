// Regression tests for the defects fixed on build/armor-security-review (security review 2026-11-17).
//   F-1/F-2 refit-net: see armor-level.test.mjs (direction keys, sealed-frame chain).
//   F-6 vault: concurrent writers must never brick the vault or drop an acknowledged write.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { createVault, openVault } from '../../vault/vault.mjs';
import { createFileCheckpoint } from '../../vault/checkpoint.mjs';
import { KDF_PROFILES } from '../../vault/primitives.mjs';
import { generateIdentityRecord, identityFromRecord } from '../../armor.mjs';
import { Flow } from '../../refit-net.mjs';

const WORKER = path.join(path.dirname(fileURLToPath(import.meta.url)), 'vault-worker.mjs');
const PASS = 'synthetic passphrase for regression';

test('F-6: two processes committing to one vault at once: vault stays openable, every acknowledged write is present', { timeout: 120000 }, async () => {
  for (let t = 0; t < 6; t++) {
    const R = fs.mkdtempSync(path.join(os.tmpdir(), 'sec-f6-'));
    try {
      fs.writeFileSync(path.join(R, 'state.json'), JSON.stringify({ passphrase: PASS, secret: 'SYNTHETIC' }));
      createVault({ dir: path.join(R, 'vault'), checkpoint: createFileCheckpoint(path.join(R, 'checkpoint', 'cp.json')), passphrase: PASS, kdf: KDF_PROFILES.test });
      const run = (id) => new Promise((res) => { const p = spawn(process.execPath, [WORKER, 'add', R, 'test', JSON.stringify({ id, secret: `S-${id}` })]); let o = ''; p.stdout.on('data', (d) => { o += d; }); p.on('close', () => res(JSON.parse(o.trim().split('\n').at(-1)))); });
      const rs = await Promise.all([run('a-tok'), run('b-tok')]);
      const s = openVault({ dir: path.join(R, 'vault'), checkpoint: createFileCheckpoint(path.join(R, 'checkpoint', 'cp.json')) }).unlock({ passphrase: PASS });
      const ids = s.list().map((e) => e.id); s.lock();
      for (const [i, id] of [[0, 'a-tok'], [1, 'b-tok']]) {
        if (rs[i].ok) assert.ok(ids.includes(id), `acknowledged write ${id} lost`);
        else assert.match(rs[i].error, /vault-stale|checkpoint-stale|vault-busy/);
      }
      assert.ok(fs.existsSync(path.join(R, 'vault', '.commit.lock')) === false, 'lock left behind');
    } finally { fs.rmSync(R, { recursive: true, force: true }); }
  }
});

test('F-1: refit-net directions use distinct keys (same counter, same plaintext -> different ciphertext); echo still round-trips', () => {
  const A = identityFromRecord(generateIdentityRecord('TEST-ONLY a')), B = identityFromRecord(generateIdentityRecord('TEST-ONLY b'));
  const a = new Flow(A, B.signFp), b = new Flow(B, A.signFp);
  assert.ok(b.acceptHello(a.hello()).ok); assert.ok(a.acceptHello(b.hello()).ok);
  const p = Buffer.from('same bytes both ways');
  const fa = a.send(p).frame, fb = b.send(p).frame;
  assert.equal(fa.counter, fb.counter);
  assert.notEqual(fa.body_b64, fb.body_b64);
  assert.deepEqual(b.receive(fa).plaintext, p); assert.deepEqual(a.receive(fb).plaintext, p);
  assert.equal(a.verifyReceipt(b.receipt()).ok, true); assert.equal(b.verifyReceipt(a.receipt()).ok, true);
  // a frame reflected back to its sender must not open (direction binding)
  const a2 = new Flow(A, B.signFp), b2 = new Flow(B, A.signFp); b2.acceptHello(a2.hello()); a2.acceptHello(b2.hello());
  const f = a2.send(Buffer.from('x')).frame; assert.equal(a2.receive(f).ok, false);
});
