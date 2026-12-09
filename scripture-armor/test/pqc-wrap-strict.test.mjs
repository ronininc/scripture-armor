// Sentinel must-fix: unmarked/unverified responses to wrapped exchanges are refused.
import test from 'node:test';
import assert from 'node:assert/strict';
import { generateIdentityRecord, identityFromRecord, publicBlock, parsePublicBlock } from '../armor.mjs';
import { createPqcWrapCore, createPqcWrappedFetch, PQC_WRAP_HEADER, PQC_WRAP_SCHEMA } from '../pqc-wrap.mjs';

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
  const f = createPqcWrappedFetch({ core: coreA, requireWrappedResponses: true, fetchImpl: async () => new Response('{}') });
  await assert.rejects(f(URL_), /unmarked, unverified/);
});
test('a properly sealed answer opens; a tampered one is refused', async () => {
  const good = async () => new Response(JSON.stringify(coreB.wrapPayload(Buffer.from('{"ok":1}'))), { headers: { [PQC_WRAP_HEADER]: PQC_WRAP_SCHEMA } });
  const f = createPqcWrappedFetch({ core: coreA, fetchImpl: good });
  assert.equal(await (await f(URL_, { method: 'POST', body: 'x' })).text(), '{"ok":1}');
  const bad = async () => { const e = coreB.wrapPayload(Buffer.from('{"ok":1}')); const p = Buffer.from(e.payload, 'base64'); p[0] ^= 1; e.payload = p.toString('base64'); return new Response(JSON.stringify(e), { headers: { [PQC_WRAP_HEADER]: PQC_WRAP_SCHEMA } }); };
  await assert.rejects(createPqcWrappedFetch({ core: coreA, fetchImpl: bad })(URL_, { method: 'POST', body: 'x' }));
});
test('other origins pass through untouched', async () => {
  const f = createPqcWrappedFetch({ core: coreA, requireWrappedResponses: true, fetchImpl: async () => new Response('plain') });
  assert.equal(await (await f('https://example.com/')).text(), 'plain');
});
