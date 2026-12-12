// Sentinel must-fix: unmarked/unverified responses to wrapped exchanges are refused.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { generateIdentityRecord, identityFromRecord, publicBlock, parsePublicBlock } from '../armor.mjs';
import { createPqcWrapCore, createPqcWrappedFetch, openExchange, sealExchange, PQC_WRAP_HEADER, PQC_WRAP_REQUEST_HEADER, PQC_WRAP_SCHEMA } from '../pqc-wrap.mjs';
import { createPqcServer, createMemoryReplayStore, createFileReplayStore, createReplayCache } from '../pqc-server.mjs';

const a = generateIdentityRecord('a'), b = generateIdentityRecord('b');
const meA = identityFromRecord(a), meB = identityFromRecord(b);
const coreA = createPqcWrapCore({ me: meA, peer: parsePublicBlock(publicBlock(b)) });
const coreB = createPqcWrapCore({ me: meB, peer: parsePublicBlock(publicBlock(a)) });
const URL_ = 'https://www.ronininc.org/x';

test('sealed request + plaintext answer is refused', async () => {
  const f = createPqcWrappedFetch({ core: coreA, fetchImpl: async () => new Response('{"ok":true}') });
  await assert.rejects(f(URL_, { method: 'POST', body: '{"q":1}' }), /unmarked, unverified/);
});
test('requireWrappedResponses refuses unmarked answers even to body-less requests', async () => {
  const f = createPqcWrappedFetch({ core: coreA, fetchImpl: async () => new Response('{}') });
  await assert.rejects(f(URL_), /unmarked, unverified/);
});
test('a properly sealed answer opens; a tampered one is refused', async () => {
  const good = async (_url, init) => {
    const req = openExchange(coreB, JSON.parse(init.body));
    const sealed = sealExchange(coreB, Buffer.from('{"ok":1}'), { id: req.id });
    return new Response(JSON.stringify(sealed.envelope), { headers: { [PQC_WRAP_HEADER]: PQC_WRAP_SCHEMA } });
  };
  const f = createPqcWrappedFetch({ core: coreA, fetchImpl: good });
  assert.equal(await (await f(URL_, { method: 'POST', body: 'x' })).text(), '{"ok":1}');
  const bad = async () => { const e = coreB.wrapPayload(Buffer.from('{"ok":1}')); const p = Buffer.from(e.payload, 'base64'); p[0] ^= 1; e.payload = p.toString('base64'); return new Response(JSON.stringify(e), { headers: { [PQC_WRAP_HEADER]: PQC_WRAP_SCHEMA } }); };
  await assert.rejects(createPqcWrappedFetch({ core: coreA, fetchImpl: bad })(URL_, { method: 'POST', body: 'x' }));
});
test('a v3 frame is refused by the wrap', () => {
  assert.throws(() => coreA.unwrapPayload({ schema: PQC_WRAP_SCHEMA, frame: { v: 3, kem_ct: 'aa', sig_pq: 'bb', kem_alg: 'ML-KEM-768' }, payload: 'aa' }), /not v4|classical/);
  assert.throws(() => coreA.unwrapPayload({ schema: PQC_WRAP_SCHEMA, frame: { v: 4, kem_alg: 'X25519' }, payload: 'aa' }), /ML-KEM-768/);
});
test('replay, stale timestamp, and a mismatched response id are refused', async () => {
  const server = createPqcServer({ me: meB, clients: [parsePublicBlock(publicBlock(a))] });
  const fresh = sealExchange(coreA, Buffer.from('{"paid":true}'));
  const opened = server.unwrapRequest(fresh.envelope);
  assert.equal(opened.requestId, fresh.id);
  assert.throws(() => server.unwrapRequest(fresh.envelope), /replayed/);
  const stale = sealExchange(coreA, Buffer.from('x'), { ts: Date.now() - 60 * 60 * 1000 });
  assert.throws(() => server.unwrapRequest(stale.envelope), /stale/);
  const mismatch = async (_url, init) => {
    const req = openExchange(coreB, JSON.parse(init.body));
    const sealed = sealExchange(coreB, Buffer.from('{"ok":1}'), { id: req.id + '-other' });
    return new Response(JSON.stringify(sealed.envelope), { headers: { [PQC_WRAP_HEADER]: PQC_WRAP_SCHEMA } });
  };
  await assert.rejects(createPqcWrappedFetch({ core: coreA, fetchImpl: mismatch })(URL_, { method: 'POST', body: 'x' }), /response id/);
  const store = createMemoryReplayStore();
  const cache = createReplayCache({ max: 2, store });
  const now = Date.now();
  cache.check('client-a', 'id-1', now, now);
  cache.check('client-b', 'id-1', now, now);
  assert.throws(() => cache.check('client-a', 'id-1', now, now), /replayed/);
  assert.throws(() => cache.check('client-a', 'id-2', now, now), /full/);
  const file = path.join(os.tmpdir(), `armor-replay-${process.pid}.json`);
  const disk = createFileReplayStore(file);
  const durable = createReplayCache({ max: 2, store: disk });
  durable.check('client-a', 'kept', now, now);
  const again = createReplayCache({ max: 2, store: createFileReplayStore(file) });
  assert.throws(() => again.check('client-a', 'kept', now, now), /replayed/);
  fs.rmSync(file, { force: true });
  const bad = path.join(os.tmpdir(), `armor-replay-bad-${process.pid}.json`);
  fs.writeFileSync(bad, '{not json');
  assert.throws(() => createFileReplayStore(bad).has('x'), /cannot be parsed/);
  fs.rmSync(bad, { force: true });
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-replay-dir-'));
  assert.throws(() => createFileReplayStore(dir).has('x'), /cannot be read/);
  fs.rmSync(dir, { recursive: true, force: true });
});
test('GET carries the sealed exchange in a header and has no body', async () => {
  const f = createPqcWrappedFetch({ core: coreA, fetchImpl: async (_url, init) => {
    assert.equal(String(init.method).toUpperCase(), 'GET');
    assert.equal(init.body, undefined);
    const req = openExchange(coreB, JSON.parse(init.headers.get(PQC_WRAP_REQUEST_HEADER)));
    const sealed = sealExchange(coreB, Buffer.from('{"me":1}'), { id: req.id });
    return new Response(JSON.stringify(sealed.envelope), { headers: { [PQC_WRAP_HEADER]: PQC_WRAP_SCHEMA } });
  } });
  assert.equal(await (await f(URL_, { method: 'GET' })).text(), '{"me":1}');
  await assert.rejects(f(URL_, { method: 'GET', body: 'x' }), /GET/);
});
test('other origins pass through untouched', async () => {
  const f = createPqcWrappedFetch({ core: coreA, fetchImpl: async () => new Response('plain') });
  assert.equal(await (await f('https://example.com/')).text(), 'plain');
});
