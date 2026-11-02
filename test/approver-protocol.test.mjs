import test from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  enroll, totpAt, counterNow, verifyCode, witness, verifyWitness,
  dispatchApproverRequest, attachApproverConnection, awaitWitnessAcknowledgement, approverWitness, APPROVER_LOCK_MS,
} from '../approverd.mjs';

function fixture(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'approver-protocol-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const enrollment = enroll(dir, 'synthetic test fixture');
  return { dir, ...enrollment };
}
class Connection extends EventEmitter {
  responses = []; destroyed = false;
  setTimeout(ms, callback) { this.timeoutMs = ms; this.idle = callback; return this; }
  end(data) { this.responses.push(JSON.parse(data)); }
  destroy() { this.destroyed = true; this.emit('close'); }
  send(data) { this.emit('data', Buffer.from(data)); }
}
function connected(dir) { const c = new Connection(); attachApproverConnection(c, dir); return c; }
const frame = value => JSON.stringify(value) + '\n';

test('existing JSON verify protocol consumes a genuine code once and rejects replay', t => {
  const f = fixture(t); const code = totpAt(f.secret, counterNow());
  const first = connected(f.dir); first.send(frame({ cmd: 'verify', code, bind: 'approve|fixture|canary|' }));
  assert.equal(first.responses[0].ok, true);
  assert.equal(typeof first.responses[0].counter, 'number');
  const replay = connected(f.dir); replay.send(frame({ cmd: 'verify', code, bind: 'revoke|other||' }));
  assert.equal(replay.responses[0].ok, false); assert.match(replay.responses[0].error, /replayed/);
});

test('five bad codes still lock for 15 minutes and valid code cannot bypass the lock', t => {
  const f = fixture(t); const now = Date.now();
  for (let i = 0; i < 5; i++) assert.equal(verifyCode(f.dir, 'not-a-code', 'fixture', now).ok, false);
  assert.equal(APPROVER_LOCK_MS, 15 * 60 * 1000);
  const locked = verifyCode(f.dir, totpAt(f.secret, counterNow(now)), 'fixture', now);
  assert.equal(locked.ok, false); assert.match(locked.error, /locked/);
  const later = now + APPROVER_LOCK_MS + 1;
  assert.equal(verifyCode(f.dir, totpAt(f.secret, counterNow(later)), 'fixture', later).ok, true);
});

test('unknown/read/export/enroll/reset commands cannot return or change approval secrets', t => {
  const f = fixture(t); const before = fs.readFileSync(path.join(f.dir, 'approver.json'));
  for (const cmd of ['read', 'export', 'enroll', 'reset', 'status', 'approve']) {
    const result = dispatchApproverRequest(f.dir, { cmd });
    assert.equal(result.ok, false); assert.equal(result.error, 'unknown command');
    assert.ok(!JSON.stringify(result).includes(f.secret));
  }
  assert.deepEqual(fs.readFileSync(path.join(f.dir, 'approver.json')), before);
});

test('ping exposes only protocol identity, never enrollment or secret state', t => {
  const f = fixture(t); const response = dispatchApproverRequest(f.dir, { cmd: 'ping' });
  assert.deepEqual(response, { ok: true, approver: 'scripture-armor-approver/1' });
});

test('append-only witness protocol preserves verifiable chain and does not return records', t => {
  const f = fixture(t);
  const one = dispatchApproverRequest(f.dir, { cmd: 'witness', record: { event: 'test-one' } });
  const two = dispatchApproverRequest(f.dir, { cmd: 'witness', record: { event: 'test-two' } });
  assert.deepEqual(Object.keys(one).sort(), ['h', 'ok']); assert.equal(two.ok, true);
  assert.deepEqual(verifyWitness(f.dir), { ok: true, records: 2 });
});

test('oversized witness records are rejected, never truncated into invalid JSON or persisted', t => {
  const f = fixture(t); const result = witness(f.dir, { data: 'é'.repeat(2000) });
  assert.deepEqual(result, { ok: false, error: 'approver-witness-too-large' });
  assert.equal(fs.existsSync(path.join(f.dir, 'witness.log')), false);
});

test('malformed JSON, null, arrays and primitives fail without crashing or touching state', t => {
  const f = fixture(t); const before = fs.readFileSync(path.join(f.dir, 'approver.json'));
  for (const input of ['{bad\n', 'null\n', '[]\n', 'false\n', '123\n']) {
    const conn = connected(f.dir); conn.send(input);
    assert.deepEqual(conn.responses, [{ ok: false, error: 'bad-json' }]);
  }
  assert.deepEqual(fs.readFileSync(path.join(f.dir, 'approver.json')), before);
});

test('partial frames buffer until newline; only one request can mutate state per connection', t => {
  const f = fixture(t); const conn = connected(f.dir);
  const request = frame({ cmd: 'witness', record: { event: 'single' } });
  conn.send(request.slice(0, 10)); assert.deepEqual(conn.responses, []);
  conn.send(request.slice(10)); conn.send(request);
  assert.equal(conn.responses.length, 1); assert.deepEqual(verifyWitness(f.dir), { ok: true, records: 1 });
});

test('frame limit counts bytes, rejects oversized complete/incomplete frames before dispatch', t => {
  const f = fixture(t);
  for (const input of ['x'.repeat(4097), frame({ cmd: 'witness', record: 'é'.repeat(2200) })]) {
    const conn = connected(f.dir); conn.send(input);
    assert.equal(conn.destroyed, true); assert.deepEqual(conn.responses, []);
  }
  assert.equal(fs.existsSync(path.join(f.dir, 'witness.log')), false);
});

test('idle incomplete request is bounded and cannot resume after timeout', t => {
  const f = fixture(t); const conn = connected(f.dir);
  conn.send('{'); assert.equal(conn.timeoutMs, 5000); conn.idle();
  conn.send(frame({ cmd: 'ping' })); assert.equal(conn.destroyed, true); assert.deepEqual(conn.responses, []);
});

test('state failures return a generic fail-closed error without filesystem/secret disclosure', t => {
  const f = fixture(t); fs.writeFileSync(path.join(f.dir, 'approver.json'), 'not json ' + f.secret);
  const conn = connected(f.dir); conn.send(frame({ cmd: 'verify', code: '123456' }));
  assert.deepEqual(conn.responses, [{ ok: false, error: 'approver-operation-failed' }]);
  assert.ok(!JSON.stringify(conn.responses).includes(f.secret));
});

function witnessLoop(dir, record) {
  const client = new Connection(); const server = connected(dir);
  client.write = bytes => server.send(bytes);
  server.end = bytes => { server.responses.push(JSON.parse(bytes)); client.emit('data', Buffer.from(bytes)); };
  const promise = awaitWitnessAcknowledgement(client, record, 1000);
  client.emit('connect');
  return promise;
}

test('witness client confirms a real append only after a valid hash acknowledgement', async t => {
  const f = fixture(t); const result = await witnessLoop(f.dir, { event: 'accepted' });
  assert.equal(result.ok, true); assert.match(result.h, /^[a-f0-9]{64}$/);
  assert.deepEqual(verifyWitness(f.dir), { ok: true, records: 1 });
});

test('witness refusal within the request frame cap is not falsely reported as success', async t => {
  const f = fixture(t); const record = 'x'.repeat(4001);
  assert.ok(Buffer.byteLength(frame({ cmd: 'witness', record })) < 4096);
  const result = await witnessLoop(f.dir, record);
  assert.deepEqual(result, { ok: false, error: 'approver-witness-too-large' });
  assert.equal(fs.existsSync(path.join(f.dir, 'witness.log')), false);
});

test('witness client rejects malformed, incomplete and oversized success acknowledgements', async () => {
  for (const data of ['not-json\n', '{"ok":true}\n', '{"ok":true,"h":"bad"}\n', 'x'.repeat(4097)]) {
    const client = new Connection(); const response = awaitWitnessAcknowledgement(client, {}, 1000);
    client.emit('data', Buffer.from(data));
    assert.equal((await response).ok, false); assert.equal(client.destroyed, true);
  }
});

test('witness client does not resolve success before a complete acknowledgement and handles early close', async () => {
  const client = new Connection(); let finished = false;
  const response = awaitWitnessAcknowledgement(client, {}, 1000).then(result => { finished = true; return result; });
  client.emit('data', Buffer.from('{"ok":true'));
  await Promise.resolve(); assert.equal(finished, false);
  client.emit('close'); assert.equal((await response).ok, false);
});

test('witness client preserves Promise rejection for invalid endpoint arguments', { skip: process.platform === 'win32' ? 'Windows transport is intentionally unsupported' : false }, async () => {
  await assert.rejects(approverWitness(Symbol('invalid endpoint'), {}));
});
