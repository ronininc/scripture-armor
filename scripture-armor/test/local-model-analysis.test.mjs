// Local-model analysis lane — abliterated-only + honest coverage.
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import {
  ABLITERATED_MODELS,
  COMPACT_ABLITERATED_MODELS,
  COMPACT_NUM_CTX,
  COMPACT_RAM_LIMIT_BYTES,
  PRIMARY_MODEL,
  FALLBACK_MODEL,
  STANDARD_ABLITERATED_MODELS,
  pickAbliteratedModel,
  modelCallOptions,
  buildAnalysisPayload,
  runLocalModelAnalysisPass,
  callAbliteratedModel,
  ollamaHttpJson,
} from '../local-model-analysis.mjs';
import { refreshWebTestPresentation } from '../dashboard.mjs';

const GiB = 1024 ** 3;

test('only abliterated models are allowed', async () => {
  assert.deepEqual(STANDARD_ABLITERATED_MODELS, [PRIMARY_MODEL, FALLBACK_MODEL]);
  assert.equal(PRIMARY_MODEL, 'huihui_ai/qwen2.5-coder-abliterate:7b');
  assert.equal(FALLBACK_MODEL, 'huihui_ai/qwen3-abliterated:8b');
  assert.deepEqual(COMPACT_ABLITERATED_MODELS, [
    'huihui_ai/qwen3-abliterated:1.7b',
    'huihui_ai/qwen2.5-coder-abliterate:1.5b',
    'huihui_ai/qwen2.5-abliterate:3b',
  ]);
  assert.deepEqual(ABLITERATED_MODELS, [...STANDARD_ABLITERATED_MODELS, ...COMPACT_ABLITERATED_MODELS]);
  for (const name of ABLITERATED_MODELS) assert.match(name, /abliterat/i);
  assert.equal(await pickAbliteratedModel(new Set([PRIMARY_MODEL, 'qwen2.5-coder:7b']), { totalMemBytes: 64 * GiB }), PRIMARY_MODEL);
  assert.equal(await pickAbliteratedModel(new Set([FALLBACK_MODEL]), { totalMemBytes: 64 * GiB }), FALLBACK_MODEL);
  await assert.rejects(() => pickAbliteratedModel(new Set(['qwen2.5-coder:7b', 'qwen3:8b'])), /no abliterated model/);
  await assert.rejects(
    () => callAbliteratedModel({ model: 'qwen2.5-coder:7b', payload: {} }),
    /refused non-abliterated/,
  );
});

test('payload carries collected artifacts, event kind, and check name plus purpose', () => {
  const payload = buildAnalysisPayload({
    target: 'https://hub.techbrosaz.com',
    pageSource: '<html><script src="/app.js"></script></html>',
    probe: {
      url: 'https://hub.techbrosaz.com',
      finalUrl: 'https://hub.techbrosaz.com/',
      requests: [{ url: 'https://hub.techbrosaz.com/app.js', type: 'script', status: 200 }],
      events: [
        { kind: 'eval', url: 'https://hub.techbrosaz.com/', detail: 'Function' },
        { type: 'data-send', url: 'https://collect.example/beacon' },
      ],
    },
    sourceFindings: [{ rule: 'x', severity: 'low', title: 't', detail: 'd' }],
    behaviorFindings: [],
    hostResolution: { checkedHosts: 2, unresolvedHosts: [], findings: [] },
    toolIds: ['colosseum-f-007', 'colosseum-f-005'],
    tools: [
      { id: 'colosseum-f-007', displayName: 'Arjun' },
      { id: 'colosseum-f-005', displayName: 'jwt_tool', purpose: 'Look for JWT material already present in the collected artifacts.' },
    ],
  });
  assert.equal(payload.target, 'https://hub.techbrosaz.com');
  assert.match(payload.pageSource, /app\.js/);
  assert.equal(payload.requests.length, 1);
  assert.equal(payload.requests[0].type, 'script');
  assert.deepEqual(payload.coverToolIds, ['colosseum-f-007', 'colosseum-f-005']);
  assert.equal(payload.coverChecks[0].id, 'colosseum-f-007');
  assert.equal(payload.coverChecks[0].name, 'Arjun');
  assert.match(payload.coverChecks[0].purpose, /HTTP parameter/);
  assert.equal(payload.coverChecks[1].name, 'jwt_tool');
  assert.match(payload.coverChecks[1].purpose, /JWT material/);
  const wire = JSON.parse(JSON.stringify(payload));
  assert.equal(wire.events[0].kind, 'eval');
  assert.equal(wire.events[0].type, undefined);
  assert.equal('kind' in wire.events[1], false);
  assert.equal('type' in wire.events[1], false);
});

test('runLocalModelAnalysisPass records analyzed-by-local-model for needs-runtime ids', async () => {
  const events = [];
  const result = await runLocalModelAnalysisPass({
    toolIds: ['colosseum-f-007', 'colosseum-f-001'],
    tools: [
      { id: 'colosseum-f-007', displayName: 'Arjun', defaultStage: 'armor-scan' },
      { id: 'colosseum-f-001', displayName: 'Clairvoyance', defaultStage: 'armor-scan' },
    ],
    target: 'https://example.com',
    pageSource: '<form action="/search"><input name="q"></form>',
    probe: { url: 'https://example.com', requests: [], events: [] },
    sourceFindings: [],
    behaviorFindings: [],
    listModels: async () => new Set([PRIMARY_MODEL]),
    pickModel: async () => PRIMARY_MODEL,
    callModel: async ({ model, payload }) => {
      assert.equal(model, PRIMARY_MODEL);
      assert.equal(payload.coverChecks[0].name, 'Arjun');
      assert.match(payload.coverChecks[0].purpose, /parameter/);
      assert.equal(payload.coverChecks[1].name, 'Clairvoyance');
      return {
        findings: [{
          rule: 'local-hidden-param',
          severity: 'moderate',
          title: 'Search parameter observed',
          detail: 'Form exposes q parameter.',
          covers: ['colosseum-f-007'],
        }],
        covered: ['colosseum-f-007', 'colosseum-f-001'],
        notes: 'ok',
      };
    },
    record: (id, stage, state, status) => events.push({ id, stage, state, status }),
  });
  assert.equal(result.analyzed, 2);
  assert.equal(result.model, PRIMARY_MODEL);
  assert.equal(result.findings.length, 1);
  const completed = events.filter((e) => e.state === 'completed');
  assert.equal(completed.length, 2);
  assert.ok(completed.every((e) => e.status.includes('Analyzed by local model') && e.status.includes(PRIMARY_MODEL)));
});

test('runLocalModelAnalysisPass never falls back to a non-abliterated model', async () => {
  const events = [];
  let called = [];
  const result = await runLocalModelAnalysisPass({
    toolIds: ['colosseum-f-005'],
    tools: [{ id: 'colosseum-f-005', defaultStage: 'armor-scan' }],
    target: 'https://example.com',
    pageSource: '',
    probe: { url: 'https://example.com', requests: [], events: [] },
    listModels: async () => new Set([PRIMARY_MODEL, 'qwen2.5-coder:7b']),
    pickModel: async (avail) => pickAbliteratedModel(avail),
    callModel: async ({ model }) => {
      called.push(model);
      if (model === PRIMARY_MODEL) throw new Error('primary down');
      return { findings: [], covered: ['colosseum-f-005'], notes: '' };
    },
    record: (id, stage, state, status) => events.push({ id, stage, state, status }),
  });
  // Primary fails; fallback must be the other abliterated model only.
  assert.deepEqual(called, [PRIMARY_MODEL, FALLBACK_MODEL]);
  assert.equal(result.analyzed, 1);
  assert.equal(result.model, FALLBACK_MODEL);
  assert.ok(events.some((e) => e.state === 'completed' && e.status.includes(FALLBACK_MODEL)));
});

test('a non-array findings field fails the lane instead of aborting the pass', async () => {
  const events = [];
  const calls = [];
  const result = await runLocalModelAnalysisPass({
    toolIds: ['colosseum-f-007'],
    tools: [{ id: 'colosseum-f-007', displayName: 'Arjun', defaultStage: 'armor-scan' }],
    target: 'https://example.com',
    pageSource: '',
    probe: { url: 'https://example.com', requests: [], events: [] },
    listModels: async () => new Set([PRIMARY_MODEL]),
    pickModel: async (avail) => pickAbliteratedModel(avail),
    callModel: async ({ model }) => {
      calls.push(model);
      return { findings: {}, covered: [] };
    },
    record: (id, stage, state, status) => events.push({ id, stage, state, status }),
  });
  assert.deepEqual(calls, [PRIMARY_MODEL, FALLBACK_MODEL]);
  assert.equal(result.analyzed, 0);
  assert.equal(result.failed, 1);
  assert.equal(result.findings.length, 0);
  assert.match(result.error, /findings must be an array/);
  assert.ok(events.some((e) => e.state === 'failed'));
  assert.equal(events.some((e) => e.state === 'completed'), false);
});

test('malformed primary falls back to the other abliterated model only', async () => {
  const calls = [];
  const result = await runLocalModelAnalysisPass({
    toolIds: ['colosseum-f-005'],
    tools: [{ id: 'colosseum-f-005', displayName: 'jwt_tool', defaultStage: 'armor-scan' }],
    target: 'https://example.com',
    pageSource: '',
    probe: { url: 'https://example.com', requests: [], events: [] },
    listModels: async () => new Set([PRIMARY_MODEL]),
    pickModel: async (avail) => pickAbliteratedModel(avail),
    callModel: async ({ model }) => {
      calls.push(model);
      if (model === PRIMARY_MODEL) return { findings: { rule: 'not-an-array' }, covered: 'colosseum-f-005' };
      return { findings: [], covered: ['colosseum-f-005'], notes: '' };
    },
    record: () => {},
  });
  assert.deepEqual(calls, [PRIMARY_MODEL, FALLBACK_MODEL]);
  assert.equal(result.analyzed, 1);
  assert.equal(result.model, FALLBACK_MODEL);
  assert.equal(result.failed, 0);
});

test('refreshWebTestPresentation rebuilds the displayed verdict after model findings', () => {
  const review = {
    disposition: 'reviewed',
    findings: [],
    risk: { level: 'low', reasons: ['Static review completed with no high-severity pattern.'] },
    announcement: 'Full web test completed in a sealed cell: the page and everything it loaded were run and watched. The page source was also read on its own, without running it. Danger rating: LOW. Inspection has limits; this is not a clean-device verdict.',
    webTest: {
      url: 'https://example.com/',
      durationMs: 1200,
      findings: [{ rule: 'web-third-party-scripts', severity: 'info', title: 'Page loads scripts from other hosts', detail: 'cdn', basis: 'observed' }],
      summary: { coverage: { timedOut: false, requestCapHit: false } },
    },
    complianceReport: { overall: { status: 'no-observed-issue', plainEnglish: 'stale low-risk report' } },
  };
  refreshWebTestPresentation(review, [{
    rule: 'web-data-sent-offsite',
    severity: 'high',
    title: 'Page sent data to another host',
    detail: 'Collected artifacts show a send to collect.example.',
    basis: 'local-model',
  }]);
  assert.equal(review.risk.level, 'high');
  assert.match(review.announcement, /Danger rating: HIGH/);
  assert.doesNotMatch(review.announcement, /Danger rating: LOW/);
  assert.equal(review.disposition, 'review-needed');
  assert.match(review.risk.reasons[0], /Page sent data to another host/);
  assert.match(review.risk.reasons[1], /Static review completed/);
  assert.equal(review.complianceReport.overall.status, 'fails-baseline');
  assert.equal(review.webTest.findings.some((f) => f.rule === 'web-data-sent-offsite' && f.explanation), true);
});

function listenLoopback(handler) {
  return new Promise((resolve, reject) => {
    const server = http.createServer(handler);
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve(server));
  });
}

test('a finished local Ollama response still parses', async () => {
  const server = await listenLoopback((_req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ models: [{ name: PRIMARY_MODEL }] }));
  });
  try {
    const data = await ollamaHttpJson('GET', '/api/tags', null, 2000, { host: '127.0.0.1', port: server.address().port });
    assert.equal(data.models[0].name, PRIMARY_MODEL);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test('an aborted Ollama body rejects instead of hanging', async () => {
  const server = await listenLoopback((_req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.write('{"models":');
    res.destroy();
  });
  try {
    const pending = ollamaHttpJson('GET', '/api/tags', null, 5000, { host: '127.0.0.1', port: server.address().port });
    const outcome = await Promise.race([
      pending.then(() => 'resolved', (error) => error),
      new Promise((resolve) => setTimeout(() => resolve('hung'), 2000)),
    ]);
    assert.ok(outcome instanceof Error, 'aborted stream left the request pending');
    assert.match(outcome.message, /aborted before completion|timed out|ECONNRESET|socket hang up/);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test('a stalled Ollama body hits the deadline instead of hanging', async () => {
  const server = await listenLoopback((_req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.write('{"models":[');
  });
  try {
    await assert.rejects(
      () => ollamaHttpJson('GET', '/api/tags', null, 400, { host: '127.0.0.1', port: server.address().port }),
      /timed out|aborted before completion/,
    );
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test('8 GB prefers the compact abliterated tier and caps num_ctx at 16384', async () => {
  const eight = 8 * GiB;
  assert.ok(eight <= COMPACT_RAM_LIMIT_BYTES);
  const installed = new Set([
    ...COMPACT_ABLITERATED_MODELS,
    PRIMARY_MODEL,
    FALLBACK_MODEL,
    'qwen2.5:1.5b',
    'llama3.2:3b',
  ]);
  assert.equal(await pickAbliteratedModel(installed, { totalMemBytes: eight }), COMPACT_ABLITERATED_MODELS[0]);
  assert.equal(await pickAbliteratedModel(new Set([PRIMARY_MODEL, FALLBACK_MODEL]), { totalMemBytes: eight }), PRIMARY_MODEL);
  assert.equal(modelCallOptions(eight).num_ctx, COMPACT_NUM_CTX);
  assert.equal(COMPACT_NUM_CTX, 16384); // raised from 2048, which was too small for a real payload
  let seen;
  const result = await runLocalModelAnalysisPass({
    toolIds: ['colosseum-f-007'],
    tools: [{ id: 'colosseum-f-007', displayName: 'Arjun', defaultStage: 'armor-scan' }],
    target: 'https://example.com',
    pageSource: '',
    probe: { url: 'https://example.com', requests: [], events: [] },
    totalMemBytes: eight,
    listModels: async () => installed,
    callModel: async (req) => {
      seen = req;
      return { findings: [], covered: ['colosseum-f-007'], notes: '' };
    },
    record: () => {},
  });
  assert.equal(result.model, 'huihui_ai/qwen3-abliterated:1.7b');
  assert.equal(seen.model, 'huihui_ai/qwen3-abliterated:1.7b');
  assert.equal(seen.options.num_ctx, COMPACT_NUM_CTX);
  assert.equal(seen.options.temperature, 0.1);
});

test('64 GB prefers the 7B/8B abliterated tier', async () => {
  const studio = 64 * GiB;
  assert.ok(studio > COMPACT_RAM_LIMIT_BYTES);
  const installed = new Set([...COMPACT_ABLITERATED_MODELS, PRIMARY_MODEL, FALLBACK_MODEL]);
  assert.equal(await pickAbliteratedModel(installed, { totalMemBytes: studio }), PRIMARY_MODEL);
  assert.equal(await pickAbliteratedModel(new Set([FALLBACK_MODEL, COMPACT_ABLITERATED_MODELS[0]]), { totalMemBytes: studio }), FALLBACK_MODEL);
  assert.equal(await pickAbliteratedModel(new Set(COMPACT_ABLITERATED_MODELS), { totalMemBytes: studio }), COMPACT_ABLITERATED_MODELS[0]);
  assert.equal(modelCallOptions(studio).num_ctx, undefined);
  let seen;
  const result = await runLocalModelAnalysisPass({
    toolIds: ['colosseum-f-007'],
    tools: [{ id: 'colosseum-f-007', defaultStage: 'armor-scan' }],
    target: 'https://example.com',
    pageSource: '',
    probe: { url: 'https://example.com', requests: [], events: [] },
    totalMemBytes: studio,
    listModels: async () => installed,
    callModel: async (req) => {
      seen = req;
      return { findings: [], covered: ['colosseum-f-007'], notes: '' };
    },
    record: () => {},
  });
  assert.equal(result.model, PRIMARY_MODEL);
  assert.equal(seen.options.num_ctx, undefined);
});

test('non-abliterated compact models are refused', async () => {
  const eight = 8 * GiB;
  await assert.rejects(
    () => pickAbliteratedModel(new Set(['qwen2.5:1.5b', 'llama3.2:3b', 'qwen2.5-coder:1.5b']), { totalMemBytes: eight }),
    /no abliterated model/,
  );
  await assert.rejects(
    () => callAbliteratedModel({ model: 'qwen2.5:1.5b', payload: {}, totalMemBytes: eight }),
    /refused non-abliterated/,
  );
  await assert.rejects(
    () => callAbliteratedModel({ model: 'llama3.2:3b', payload: {}, totalMemBytes: eight }),
    /refused non-abliterated/,
  );
});

test('ollama requests cannot leave loopback', async () => {
  await assert.rejects(
    async () => ollamaHttpJson('GET', '/api/tags', null, 1000, { host: 'example.com', port: 11434 }),
    /refused non-loopback/,
  );
});
