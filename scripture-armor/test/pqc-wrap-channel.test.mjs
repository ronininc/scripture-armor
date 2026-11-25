import assert from 'node:assert/strict';
import http from 'node:http';
import test from 'node:test';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const app = process.env.ARMOR_REVIEW_APP;
const bundle = app ? pathToFileURL(path.join(app, 'Contents', 'Resources', 'armor') + path.sep) : new URL('../', import.meta.url);
const { generateIdentityRecord, identityFromRecord } = await import(new URL('armor.mjs', bundle));
const { createPqcWrapCore, createPqcWrappedFetch, loadPqcWrapConfig, PQC_WRAP_CONTENT_TYPE } = await import(new URL('pqc-wrap.mjs', bundle));

test('opt-in PQ envelopes work over loopback and reject tampering, downgrade and redirect', async () => {
  const client = identityFromRecord(generateIdentityRecord('Disposable client'));
  const server = identityFromRecord(generateIdentityRecord('Disposable peer'));
  const clientCore = createPqcWrapCore({ me: client, peer: server });
  const serverCore = createPqcWrapCore({ me: server, peer: client });
  assert.deepEqual(loadPqcWrapConfig({ env: {} }), { enabled: false });

  const seen = [];
  const peer = http.createServer(async (request, response) => {
    seen.push(request.url);
    if (request.url === '/redirect') {
      response.writeHead(302, { location: '/unexpected' }).end();
      return;
    }
    if (request.url === '/plain') {
      response.writeHead(200, { 'content-type': 'application/json' }).end('{}');
      return;
    }
    if (request.method === 'POST') {
      let text = '';
      for await (const chunk of request) text += chunk;
      assert.equal(request.headers['content-type'], PQC_WRAP_CONTENT_TYPE);
      assert.equal(serverCore.unwrapPayload(JSON.parse(text)).toString(), '{"fixture":"hello"}');
    }
    const envelope = serverCore.wrapPayload('{"fixture":"received"}');
    if (request.url === '/tampered') envelope.payload = Buffer.from('changed').toString('base64');
    if (request.url === '/downgrade') envelope.frame.v = 3;
    response.writeHead(200, { 'content-type': PQC_WRAP_CONTENT_TYPE }).end(JSON.stringify(envelope));
  });
  await new Promise(resolve => peer.listen(0, '127.0.0.1', resolve));
  const origin = 'http://127.0.0.1:' + peer.address().port;
  try {
    const transport = createPqcWrappedFetch({ core: clientCore, peerOrigin: origin });
    const reply = await transport(origin + '/exchange', { method: 'POST', body: '{"fixture":"hello"}' });
    assert.deepEqual(await reply.json(), { fixture: 'received' });
    assert.deepEqual(await (await transport(origin + '/get')).json(), { fixture: 'received' });
    await assert.rejects(transport(origin + '/plain'), /unwrapped response/);
    await assert.rejects(transport(origin + '/tampered'), /signature verification failed/);
    await assert.rejects(transport(origin + '/downgrade'), /unsupported envelope version/);
    await assert.rejects(transport(origin + '/redirect'), /fetch failed/);
    assert.ok(!seen.includes('/unexpected'));
  } finally {
    peer.closeAllConnections();
    await new Promise(resolve => peer.close(resolve));
  }
});
