// Local-model analysis lane — abliterated-only + honest coverage.
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  ABLITERATED_MODELS,
  PRIMARY_MODEL,
  FALLBACK_MODEL,
  pickAbliteratedModel,
  buildAnalysisPayload,
  runLocalModelAnalysisPass,
  callAbliteratedModel,
} from '../local-model-analysis.mjs';

test('only abliterated models are allowed', async () => {
  assert.deepEqual(ABLITERATED_MODELS, [PRIMARY_MODEL, FALLBACK_MODEL]);
  assert.equal(PRIMARY_MODEL, 'huihui_ai/qwen2.5-coder-abliterate:7b');
  assert.equal(FALLBACK_MODEL, 'huihui_ai/qwen3-abliterated:8b');
  assert.equal(await pickAbliteratedModel(new Set([PRIMARY_MODEL, 'qwen2.5-coder:7b'])), PRIMARY_MODEL);
  assert.equal(await pickAbliteratedModel(new Set([FALLBACK_MODEL])), FALLBACK_MODEL);
  await assert.rejects(() => pickAbliteratedModel(new Set(['qwen2.5-coder:7b', 'qwen3:8b'])), /no abliterated model/);
  await assert.rejects(
    () => callAbliteratedModel({ model: 'qwen2.5-coder:7b', payload: {} }),
    /refused non-abliterated/,
  );
});

test('payload carries collected artifacts and cover ids', () => {
  const payload = buildAnalysisPayload({
    target: 'https://hub.techbrosaz.com',
    pageSource: '<html><script src="/app.js"></script></html>',
    probe: {
      url: 'https://hub.techbrosaz.com',
      finalUrl: 'https://hub.techbrosaz.com/',
      requests: [{ url: 'https://hub.techbrosaz.com/app.js', type: 'script', status: 200 }],
      events: [{ type: 'eval', url: 'https://hub.techbrosaz.com/', detail: 'Function' }],
    },
    sourceFindings: [{ rule: 'x', severity: 'low', title: 't', detail: 'd' }],
    behaviorFindings: [],
    hostResolution: { checkedHosts: 2, unresolvedHosts: [], findings: [] },
    toolIds: ['colosseum-f-007', 'colosseum-f-005'],
  });
  assert.equal(payload.target, 'https://hub.techbrosaz.com');
  assert.match(payload.pageSource, /app\.js/);
  assert.equal(payload.requests.length, 1);
  assert.deepEqual(payload.coverToolIds, ['colosseum-f-007', 'colosseum-f-005']);
});

test('runLocalModelAnalysisPass records analyzed-by-local-model for needs-runtime ids', async () => {
  const events = [];
  const result = await runLocalModelAnalysisPass({
    toolIds: ['colosseum-f-007', 'colosseum-f-001'],
    tools: [
      { id: 'colosseum-f-007', defaultStage: 'armor-scan' },
      { id: 'colosseum-f-001', defaultStage: 'armor-scan' },
    ],
    target: 'https://example.com',
    pageSource: '<form action="/search"><input name="q"></form>',
    probe: { url: 'https://example.com', requests: [], events: [] },
    sourceFindings: [],
    behaviorFindings: [],
    listModels: async () => new Set([PRIMARY_MODEL]),
    pickModel: async () => PRIMARY_MODEL,
    callModel: async ({ model }) => {
      assert.equal(model, PRIMARY_MODEL);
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
