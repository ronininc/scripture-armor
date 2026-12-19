import test from 'node:test';
import assert from 'node:assert/strict';
import {
  validateCustomHeaders,
  sanitizeUserAgent,
  parseRpsCap,
  normalizeRunControls,
  headersForDestination,
  createRateLimiter,
  redactHeadersForLog,
  DEFAULT_USER_AGENT,
} from '../run-program-controls.mjs';

test('X-Intigriti-Username and other safe custom headers are accepted', () => {
  const headers = validateCustomHeaders({ 'X-Intigriti-Username': 'researcher-one' });
  assert.equal(headers['X-Intigriti-Username'], 'researcher-one');
  const fromText = validateCustomHeaders('X-Intigriti-Username: researcher-one\nX-Bug-Bounty: true');
  assert.equal(fromText['X-Bug-Bounty'], 'true');
});

test('header injection, forbidden headers, and control characters fail closed', () => {
  assert.throws(() => validateCustomHeaders({ Host: 'evil.example' }), /not allowed/);
  assert.throws(() => validateCustomHeaders({ 'Content-Length': '12' }), /not allowed/);
  assert.throws(() => validateCustomHeaders({ 'Transfer-Encoding': 'chunked' }), /not allowed/);
  assert.throws(() => validateCustomHeaders({ Connection: 'keep-alive' }), /not allowed/);
  assert.throws(() => validateCustomHeaders({ 'Proxy-Authorization': 'secret' }), /not allowed/);
  assert.throws(() => validateCustomHeaders({ 'X-Test': 'ok\r\nX-Injected: 1' }), /control characters/);
  assert.throws(() => validateCustomHeaders({ 'X-Test\n': 'ok' }), /invalid/);
  assert.throws(() => validateCustomHeaders('not-a-header'), /Name: value/);
});

test('custom User-Agent is optional and rejects CRLF or control characters', () => {
  assert.equal(sanitizeUserAgent(''), DEFAULT_USER_AGENT);
  assert.equal(sanitizeUserAgent('Intigriti-Researcher/1.0'), 'Intigriti-Researcher/1.0');
  assert.throws(() => sanitizeUserAgent('Bad\r\nAgent'), /control characters/);
  assert.throws(() => sanitizeUserAgent('Bad\nAgent'), /control characters/);
  assert.throws(() => sanitizeUserAgent('x'.repeat(300)), /too long/);
});

test('custom headers stay on in-scope same-origin destinations and never leak cross-origin', () => {
  const custom = { 'X-Intigriti-Username': 'researcher-one' };
  const same = headersForDestination({
    customHeaders: custom,
    destination: 'https://app.example/docs',
    inScopeHosts: ['app.example'],
    requestOrigin: 'https://app.example/start',
  });
  assert.equal(same['X-Intigriti-Username'], 'researcher-one');
  const cross = headersForDestination({
    customHeaders: custom,
    destination: 'https://cdn.example/asset',
    inScopeHosts: ['app.example', 'cdn.example'],
    requestOrigin: 'https://app.example/start',
  });
  assert.deepEqual(cross, {});
  const foreign = headersForDestination({
    customHeaders: custom,
    destination: 'https://evil.example/',
    inScopeHosts: ['app.example'],
    requestOrigin: 'https://app.example/start',
  });
  assert.deepEqual(foreign, {});
});

test('header values are redacted for logs and RPS caps fail closed', () => {
  const controls = normalizeRunControls({ headers: { 'X-Intigriti-Username': 'secret-handle' }, userAgent: 'ProgramUA/1', rps: 3 });
  assert.deepEqual(controls.headerLog, ['X-Intigriti-Username: [redacted]']);
  assert.equal(JSON.stringify(controls.headerLog).includes('secret-handle'), false);
  assert.equal(redactHeadersForLog(controls.headers)[0].includes('secret-handle'), false);
  assert.equal(parseRpsCap(''), null);
  assert.equal(parseRpsCap(2.5), 2.5);
  assert.throws(() => parseRpsCap(-1), /Requests-per-second/);
  assert.throws(() => parseRpsCap(21), /Requests-per-second/);
});

test('strict RPS limiter never admits more than the cap inside one second', async () => {
  let now = 0;
  const sleeps = [];
  const limiter = createRateLimiter({
    rps: 2,
    now: () => now,
    sleep: async (ms) => { sleeps.push(ms); now += ms; },
  });
  const admitted = [];
  for (let i = 0; i < 5; i++) {
    await limiter.acquire();
    admitted.push(now);
  }
  assert.equal(admitted.length, 5);
  for (let i = 0; i < admitted.length; i++) {
    const windowCount = admitted.filter((t) => t > admitted[i] - 1000 && t <= admitted[i]).length;
    assert.ok(windowCount <= 2, 'window at ' + admitted[i] + ' had ' + windowCount);
  }
  assert.ok(sleeps.length >= 1);
});
