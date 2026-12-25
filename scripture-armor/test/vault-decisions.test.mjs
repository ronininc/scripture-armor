// The owner's decisions at a real vault: yes, no, too late, and one yes for a whole folder.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { registerIssuances, sealPlaintext } from '../armor.mjs';
import { daemonSocketFor } from '../daemon-transport.mjs';
import { realVault, until } from './helpers/real-vault.mjs';

async function sealed(v, name, bytes = Buffer.from('private: ' + name), extra = {}) {
  const { frame, text } = sealPlaintext(bytes, v.me, v.me), file = path.join(v.dir, name + '.scripture');
  fs.writeFileSync(file, text);
  assert.equal((await registerIssuances(v.identityDir, daemonSocketFor(v.identityDir), [frame], { [frame.canary]: extra })).synced, 1);
  return { file, canary: frame.canary, bytes };
}
const waiting = async (v) => (await v.owner({ cmd: 'pending' }));

test('REFUSE ends a waiting request at once, tells the one who asked, and the file can be asked for again', async (t) => {
  const v = await realVault(t), f = await sealed(v, 'letter.txt');
  const asked = v.ask({ cmd: 'unwrap', path: f.file, out: 'a.txt' }), p = await asked.next('pending-approval');
  assert.match(p.note, /APPROVE in the Scripture Armor app/, 'the app comes first, not a terminal');
  const [w] = (await waiting(v)).pending; assert.equal(w.id, p.id); assert.ok(w.left_s > 100 && w.left_s <= 120, 'the time left is known: ' + w.left_s);
  assert.equal((await v.owner({ cmd: 'refuse', id: 'no-such-request' })).ok, false);
  assert.deepEqual(await v.owner({ cmd: 'refuse', id: p.id }), { ok: true, refused: p.id, canary: f.canary });
  const told = await asked.next((m) => m.ok === false); assert.equal(told.error, 'approval-refused');
  const after = await waiting(v); assert.deepEqual(after.pending, []); assert.deepEqual(after.ended.map((e) => [e.id, e.how]), [[p.id, 'refused']]);
  assert.ok(v.log().some((e) => e.event === 'approve' && e.result === 'refused-by-owner' && e.canary === f.canary), 'it is written down');
  assert.equal((await v.owner({ cmd: 'approve', id: p.id })).ok, false, 'a refused request cannot be approved afterwards');
  assert.equal(fs.existsSync(path.join(v.identityDir, 'out', 'a.txt')), false);
  const again = v.ask({ cmd: 'unwrap', path: f.file, out: 'a.txt' }), p2 = await again.next('pending-approval');
  await v.owner({ cmd: 'approve', id: p2.id }); await again.next('unwrapped');
  assert.deepEqual(fs.readFileSync(path.join(v.identityDir, 'out', 'a.txt')), f.bytes);
});

test('only the owner channel can refuse, and only it learns how earlier requests ended', async (t) => {
  const v = await realVault(t), f = await sealed(v, 'letter.txt');
  const asked = v.ask({ cmd: 'unwrap', path: f.file, out: 'a.txt' }), p = await asked.next('pending-approval');
  const other = v.ask({ cmd: 'refuse', id: p.id }); assert.match((await other.next((m) => m.ok === false)).error, /owner-channel-required/);
  const seen = await v.ask({ cmd: 'pending' }).next((m) => m.pending); assert.equal(seen.pending.length, 1); assert.equal('ended' in seen, false);
});

test('a request nobody answered says that it ran out', async (t) => {
  const v = await realVault(t, '--approval-window-ms', '1000'), f = await sealed(v, 'letter.txt');
  const asked = v.ask({ cmd: 'unwrap', path: f.file, out: 'a.txt' }), p = await asked.next('pending-approval');
  assert.equal((await asked.next((m) => m.ok === false)).error, 'approval-timeout');
  const { pending, ended } = await waiting(v); assert.deepEqual(pending, []);
  assert.equal(ended[0].id, p.id); assert.equal(ended[0].how, 'ran-out'); assert.equal(ended[0].file, f.file);
});

test('an opening that keeps the sealed file needs its own yes every time and arms nothing', async (t) => {
  const v = await realVault(t), f = await sealed(v, 'letter.txt');
  for (const round of [1, 2]) {
    const asked = v.ask({ cmd: 'verify-open', path: f.file, out: `k${round}.txt`, keep: true }), p = await asked.next('pending-approval');
    await v.owner({ cmd: 'approve', id: p.id }); await asked.next('verified-open');
    assert.deepEqual(fs.readFileSync(path.join(v.identityDir, 'out', `k${round}.txt`)), f.bytes);
  }
  // Without `keep` the restore command relies on one yes for look and take; with it nothing may be left open behind the owner's back.
  const take = v.ask({ cmd: 'unwrap', path: f.file, out: 'taken.txt' }); await take.next('pending-approval');
  assert.equal(fs.existsSync(path.join(v.identityDir, 'out', 'taken.txt')), false);
});

test('one yes opens the parts of exactly that folder, on that connection only, and uses nothing up', async (t) => {
  const v = await realVault(t), index = await sealed(v, 'MANIFEST'), a = await sealed(v, 'a', undefined, { repo: index.canary }), b = await sealed(v, 'b', undefined, { repo: index.canary }), stranger = await sealed(v, 'c');
  const line = v.ask({ cmd: 'verify-open', path: index.file, out: 'm', folder: true, keep: true }), p = await line.next('pending-approval');
  const [w] = (await waiting(v)).pending; assert.deepEqual([w.kind, w.folder], ['verify-open', { parts: 2 }]);
  await v.owner({ cmd: 'approve', id: p.id }); await line.next((m) => m.state === 'verified-open' && m.canary === index.canary);
  for (const [f, name] of [[a, 'pa'], [b, 'pb'], [a, 'pa2']]) { line.send({ cmd: 'verify-open', path: f.file, out: name, keep: true }); await line.next((m) => m.state === 'verified-open' && m.out?.endsWith(name)); assert.deepEqual(fs.readFileSync(path.join(v.identityDir, 'out', name)), f.bytes); }
  assert.equal(v.log().filter((e) => e.event === 'approve' && e.result === 'approved').length, 1, 'one yes, written down once');
  line.send({ cmd: 'verify-open', path: stranger.file, out: 'pc', keep: true }); await line.next((m) => m.state === 'pending-approval' && m.canary === stranger.canary);
  const elsewhere = v.ask({ cmd: 'verify-open', path: a.file, out: 'pd', keep: true }); await elsewhere.next('pending-approval');
  for (const n of ['pc', 'pd']) assert.equal(fs.existsSync(path.join(v.identityDir, 'out', n)), false, n);
  line.close(); elsewhere.close(); await until('both requests to end with their connection', async () => !(await waiting(v)).pending.length);
});

test('a folder with a part that needs two decisions asks twice, for the folder', async (t) => {
  const v = await realVault(t), index = await sealed(v, 'MANIFEST');
  const { frame, text } = sealPlaintext(Buffer.from('eval'), v.me, v.me, { expires: new Date(Date.now() + 3600e3), scan: { verdict: 'critical', digest: 'd', reportCanary: null, override: { by_sign_fp: v.me.signFp, reason: 'owner', at: new Date().toISOString() }, tier: 2 } });
  fs.writeFileSync(path.join(v.dir, 'bad.scripture'), text);
  await registerIssuances(v.identityDir, daemonSocketFor(v.identityDir), [frame], { [frame.canary]: { repo: index.canary, tierParams: { dual_approval: true } } });
  const line = v.ask({ cmd: 'verify-open', path: index.file, out: 'm', folder: true, keep: true }), p = await line.next('pending-approval');
  assert.equal(p.approvals_required, 2);
  assert.equal((await v.owner({ cmd: 'approve', id: p.id })).approved_stage, 1);
  assert.equal(line.said.some((m) => m.state === 'verified-open'), false);
});
