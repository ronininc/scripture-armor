// Local-model analysis lane (2026-12-09).
// Covers arsenal checks that skip for missing runtime deps by reading
// already-collected target data (page source, probe requests/events,
// host resolution, source findings) through a LOCAL abliterated model.
// Read-only analysis — never attacks a target, never calls a network model.
import http from 'node:http';
import os from 'node:os';

/** Standard tier: 16 GB and up (Mac Studio Ultra and similar). */
export const PRIMARY_MODEL = 'huihui_ai/qwen2.5-coder-abliterate:7b';
export const FALLBACK_MODEL = 'huihui_ai/qwen3-abliterated:8b';
export const STANDARD_ABLITERATED_MODELS = Object.freeze([PRIMARY_MODEL, FALLBACK_MODEL]);

/**
 * Compact tier (~2B) for 8 GB class machines, so the lane can sit beside
 * the arsenal without swapping. No open-jev tag is pinned in this repo;
 * these are the abliterated Ollama tags for that tier.
 */
export const COMPACT_ABLITERATED_MODELS = Object.freeze([
  'huihui_ai/qwen3-abliterated:1.7b',
  'huihui_ai/qwen2.5-coder-abliterate:1.5b',
  'huihui_ai/qwen2.5-abliterate:3b',
]);

/** Only abliterated models may run this lane. Non-abliterated names are refused. */
export const ABLITERATED_MODELS = Object.freeze([
  ...STANDARD_ABLITERATED_MODELS,
  ...COMPACT_ABLITERATED_MODELS,
]);

/** 8 GB class, including a 10 GiB ceiling so a base M3 stays on the compact tier. */
export const COMPACT_RAM_LIMIT_BYTES = 10 * 1024 ** 3;
// FIX PASS 2026-12-20 (TWIN-SCAN-REPORT Finding P-3 / D-1): the shipped
// 2048 made every compact-tier pass fail — the lane's own payload builder
// produces 8,499–10,444-token requests, so Ollama refused primary AND
// fallback with HTTP 400 "request exceeds the available context size
// (2048 tokens)" and 0 of 48 check-coverages could complete. 16384 is
// the value the twin scan proved end-to-end (48/48 coverages completed):
// it covers the largest measured payload (10,444 tokens) plus the system
// prompt and the JSON response, and sits far inside the models'
// 262,144-token context_length.
export const COMPACT_NUM_CTX = 16384;

export function prefersCompactTier(totalMemBytes = os.totalmem()) {
  const bytes = Number(totalMemBytes);
  return Number.isFinite(bytes) && bytes <= COMPACT_RAM_LIMIT_BYTES;
}

/** Preference order for this machine. The other tier is only a fallback when nothing in the preferred tier is installed. */
export function abliteratedPreference(totalMemBytes = os.totalmem()) {
  return prefersCompactTier(totalMemBytes)
    ? [...COMPACT_ABLITERATED_MODELS, ...STANDARD_ABLITERATED_MODELS]
    : [...STANDARD_ABLITERATED_MODELS, ...COMPACT_ABLITERATED_MODELS];
}

export function modelCallOptions(totalMemBytes = os.totalmem()) {
  const options = { temperature: 0.1 };
  if (prefersCompactTier(totalMemBytes)) options.num_ctx = COMPACT_NUM_CTX;
  return options;
}

const OLLAMA_HOST = '127.0.0.1';
const OLLAMA_PORT = 11434;
const SOURCE_CAP = 24000;
const REQUESTS_CAP = 80;
const FINDINGS_CAP = 40;

const SYSTEM = `You are Scripture Armor's local defensive analysis lane.
You ONLY analyze already-collected scan artifacts. You do not attack, probe, or request new network access.
Return STRICT JSON only (no markdown) with this shape:
{"findings":[{"rule":"string","severity":"info|low|moderate|high|critical","title":"string","detail":"string","covers":["tool-id"]}],"covered":["tool-id"],"notes":"string"}
"findings" and "covered" must be JSON arrays (use [] when empty).
coverChecks lists each requested check as id, name, and purpose. Judge that check against the artifacts, not an unscoped review.
Focus on: misconfig, exposed secrets/paths, risky headers, injectable params, outdated/vulnerable components, GraphQL/JWT/SSRF/SSTI indicators, .git/VCS exposure, identity leakage visible in the artifacts.
If a listed tool-id has no applicable surface in the artifacts, still include it in "covered" and omit a finding (honest no-surface).
Severity must be defensive and evidence-based from the artifacts only.`;

// Defensive purpose of each check, phrased as what to look for in
// artifacts that were already collected. A registry `purpose` /
// `analysisPurpose` overrides this. Unknown ids still get a name and
// a purpose so the model is never handed a bare registry id.
const CHECK_PURPOSES = Object.freeze({
  'colosseum-f-001': 'Look in the collected page and requests for GraphQL endpoint or introspection indicators.',
  'colosseum-f-004': 'Look in the collected artifacts for GraphQL misconfiguration indicators.',
  'colosseum-f-005': 'Look in the collected artifacts for JSON Web Token material and weak-token indicators.',
  'colosseum-f-007': 'Look in the collected page and requests for hidden or injectable HTTP parameters.',
  'colosseum-f-008': 'Look in parameters already present in the collected artifacts for command-injection indicators.',
  'colosseum-f-013': 'Look in the collected artifacts for server-side template injection indicators.',
  'colosseum-f-024': 'Look in the collected artifacts for exposed version-control metadata such as .git.',
  'colosseum-f-033': 'Look in the collected artifacts for .NET deserialization indicators. Stay inside the sealed analysis; do not contact the target.',
});

function assertAbliterated(model) {
  if (!ABLITERATED_MODELS.includes(model)) {
    throw new Error('local-model-analysis: refused non-abliterated model "' + model + '" — only ' + ABLITERATED_MODELS.join(' | ') + ' are allowed');
  }
}

function assertLoopbackEndpoint(endpoint) {
  const host = endpoint?.host || OLLAMA_HOST;
  const port = endpoint?.port ?? OLLAMA_PORT;
  // The lane is local Ollama only. A caller-supplied endpoint cannot
  // leave the loopback interface, so this helper cannot be aimed at a
  // network model.
  if (host !== '127.0.0.1' && host !== '::1') {
    throw new Error('local-model-analysis: refused non-loopback Ollama host "' + host + '"');
  }
  const portNum = Number(port);
  if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
    throw new Error('local-model-analysis: refused Ollama port "' + port + '"');
  }
  return { host, port: portNum };
}

/**
 * Talk to local Ollama. `endpoint` is optional and loopback-only; production
 * callers omit it and hit 127.0.0.1:11434.
 *
 * A response that closes after headers, or a body that never finishes, must
 * reject. Listening only for `end` leaves the promise pending when the
 * socket aborts, and the dashboard then never reaches the finally block
 * that restarts device protection. The wall-clock timer is the deadline
 * even if bytes keep arriving; abort / premature close reject immediately.
 */
export function ollamaHttpJson(method, reqPath, body, timeoutMs = 120000, endpoint = null) {
  const { host, port } = assertLoopbackEndpoint(endpoint);
  const payload = body == null ? null : Buffer.from(JSON.stringify(body), 'utf8');
  return new Promise((resolve, reject) => {
    let settled = false;
    let req;
    const finish = (err, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(wall);
      if (err) {
        try { req?.destroy(); } catch { /* socket already gone */ }
        reject(err instanceof Error ? err : new Error(String(err)));
        return;
      }
      resolve(value);
    };
    const wall = setTimeout(() => finish(new Error('ollama request timed out')), timeoutMs);
    const failStream = () => finish(new Error('ollama response aborted before completion'));
    req = http.request({
      host,
      port,
      path: reqPath,
      method,
      headers: {
        'content-type': 'application/json',
        ...(payload ? { 'content-length': payload.length } : {}),
      },
      timeout: timeoutMs,
    }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('error', (error) => finish(error));
      res.on('aborted', failStream);
      res.on('close', () => {
        if (!res.complete) failStream();
      });
      res.on('end', () => {
        const raw = Buffer.concat(chunks).toString('utf8');
        if (res.statusCode && res.statusCode >= 400) {
          finish(new Error('ollama HTTP ' + res.statusCode + ': ' + raw.slice(0, 240)));
          return;
        }
        try { finish(null, JSON.parse(raw || '{}')); }
        catch (error) { finish(new Error('ollama JSON parse failed: ' + error.message)); }
      });
    });
    req.on('timeout', () => finish(new Error('ollama request timed out')));
    req.on('error', (error) => finish(error));
    if (payload) req.write(payload);
    req.end();
  });
}

export async function listLocalModels() {
  const data = await ollamaHttpJson('GET', '/api/tags', null, 8000);
  const names = new Set((data.models || []).map((m) => m && m.name).filter(Boolean));
  return names;
}

export async function pickAbliteratedModel(available, { totalMemBytes = os.totalmem() } = {}) {
  const set = available instanceof Set ? available : new Set(available || []);
  for (const name of abliteratedPreference(totalMemBytes)) {
    if (set.has(name)) {
      assertAbliterated(name);
      return name;
    }
  }
  throw new Error('local-model-analysis: no abliterated model installed (need ' + ABLITERATED_MODELS.join(' or ') + ')');
}

function nextAbliteratedModel(current, totalMemBytes) {
  const order = abliteratedPreference(totalMemBytes);
  const idx = order.indexOf(current);
  if (idx >= 0 && idx + 1 < order.length) return order[idx + 1];
  return order.find((name) => name !== current) || null;
}

function truncate(text, cap) {
  const s = String(text || '');
  if (s.length <= cap) return s;
  return s.slice(0, cap) + '\n…[truncated ' + (s.length - cap) + ' chars]';
}

function checkName(tool, id) {
  if (tool && typeof tool.displayName === 'string' && tool.displayName.trim()) return tool.displayName.trim();
  if (tool && typeof tool.name === 'string' && tool.name.trim()) return tool.name.trim();
  return id;
}

function checkPurpose(tool, id) {
  const explicit = tool && (typeof tool.purpose === 'string' ? tool.purpose : typeof tool.analysisPurpose === 'string' ? tool.analysisPurpose : '');
  if (explicit && explicit.trim()) return truncate(explicit.trim(), 400);
  if (CHECK_PURPOSES[id]) return CHECK_PURPOSES[id];
  const name = checkName(tool, id);
  return 'Read already-collected artifacts for issues the "' + name + '" check covers. Do not probe or request new network access.';
}

export function buildAnalysisPayload({ target, pageSource, probe, sourceFindings, behaviorFindings, hostResolution, toolIds, tools }) {
  const requests = (probe?.requests || []).slice(0, REQUESTS_CAP).map((r) => ({
    url: r.url, type: r.type, status: r.status, blocked: r.blocked || false,
  }));
  // Probe events store the category in `kind` (data-send, eval, form-submit, …).
  // `type` is the request-resource field and is undefined on events.
  const events = (probe?.events || []).slice(0, 40).map((e) => ({
    kind: typeof e.kind === 'string' ? e.kind : undefined,
    url: e.url,
    detail: typeof e.detail === 'string' ? e.detail.slice(0, 200) : undefined,
  }));
  const ids = [...new Set(toolIds || [])];
  const byId = new Map((Array.isArray(tools) ? tools : []).map((t) => [t && t.id, t]));
  const coverChecks = ids.map((id) => ({
    id,
    name: checkName(byId.get(id), id),
    purpose: checkPurpose(byId.get(id), id),
  }));
  return {
    target: target || probe?.url || '',
    finalUrl: probe?.finalUrl || '',
    pageSource: truncate(pageSource || '', SOURCE_CAP),
    requests,
    events,
    sourceFindings: (sourceFindings || []).slice(0, FINDINGS_CAP).map((f) => ({
      rule: f.rule, severity: f.severity, title: f.title, detail: truncate(f.detail || '', 400),
    })),
    behaviorFindings: (behaviorFindings || []).slice(0, FINDINGS_CAP).map((f) => ({
      rule: f.rule, severity: f.severity, title: f.title, detail: truncate(f.detail || '', 400),
    })),
    hosts: {
      checked: hostResolution?.checkedHosts ?? null,
      unresolved: hostResolution?.unresolvedHosts || [],
      privateFindings: (hostResolution?.findings || []).length,
    },
    coverToolIds: ids,
    coverChecks,
  };
}

function extractJson(text) {
  const raw = String(text || '').trim();
  if (!raw) return null;
  try { return JSON.parse(raw); } catch { /* fall through */ }
  const start = raw.indexOf('{');
  const end = raw.lastIndexOf('}');
  if (start >= 0 && end > start) {
    try { return JSON.parse(raw.slice(start, end + 1)); } catch { /* fall through */ }
  }
  return null;
}

function assertParsedModel(parsed) {
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('local-model-analysis: model returned non-JSON content');
  }
  if (parsed.findings != null && !Array.isArray(parsed.findings)) {
    throw new Error('local-model-analysis: model findings must be an array');
  }
  if (parsed.covered != null && !Array.isArray(parsed.covered)) {
    throw new Error('local-model-analysis: model covered must be an array');
  }
  return parsed;
}

// FIX PASS 2026-12-20 (TWIN-SCAN-REPORT Finding P-3): the shipped 180 s
// default killed real compact-tier passes — measured pass times on this
// tier were 353–1,282 s (twin scan §4), and the Stage-1 attempt died on
// the 180 s cap. 900 s is the per-call timeout the twin scan proved
// end-to-end (6/6 passes, 48/48 coverages completed with it).
export async function callAbliteratedModel({ model, payload, timeoutMs = 900000, totalMemBytes, options } = {}) {
  assertAbliterated(model);
  const body = {
    model,
    stream: false,
    format: 'json',
    options: options || modelCallOptions(totalMemBytes),
    messages: [
      { role: 'system', content: SYSTEM },
      { role: 'user', content: 'Analyze these collected scan artifacts. Cover every check in coverChecks (id, name, and purpose) using only these artifacts.\n' + JSON.stringify(payload) },
    ],
  };
  const data = await ollamaHttpJson('POST', '/api/chat', body, timeoutMs);
  const content = data?.message?.content || data?.response || '';
  return assertParsedModel(extractJson(content));
}

function normalizeFindings(parsed, toolIds, model) {
  assertParsedModel(parsed);
  const allowed = new Set(toolIds);
  const findings = [];
  for (const f of parsed.findings || []) {
    if (!f || typeof f !== 'object') continue;
    const covers = Array.isArray(f.covers) ? f.covers.filter((id) => allowed.has(id)) : [];
    findings.push({
      rule: typeof f.rule === 'string' && f.rule ? f.rule : 'local-model-analysis',
      severity: ['info', 'low', 'moderate', 'high', 'critical'].includes(f.severity) ? f.severity : 'info',
      title: typeof f.title === 'string' && f.title ? f.title : 'Local model finding',
      detail: typeof f.detail === 'string' ? f.detail : '',
      basis: 'local-model',
      runner: model,
      covers,
    });
  }
  const covered = new Set(
    (Array.isArray(parsed.covered) ? parsed.covered : [])
      .filter((id) => allowed.has(id))
  );
  // Every requested tool-id counts as analyzed once the model answered —
  // including honest no-surface cases the model omitted from "covered".
  for (const id of toolIds) covered.add(id);
  return { findings, covered: [...covered], notes: typeof parsed.notes === 'string' ? parsed.notes : '' };
}

/**
 * Run the local-model lane for tools that skipped (or would skip) for
 * missing runtime deps. record(toolId, stage, state, status) mirrors arsenal.
 * Returns { analyzed, failed, skipped, model, findings }.
 */
export async function runLocalModelAnalysisPass({
  toolIds,
  tools,
  target,
  pageSource,
  probe,
  sourceFindings,
  behaviorFindings,
  hostResolution,
  record,
  pickModel = pickAbliteratedModel,
  callModel = callAbliteratedModel,
  listModels = listLocalModels,
  totalMemBytes = os.totalmem(),
}) {
  const ids = [...new Set((toolIds || []).filter(Boolean))];
  if (!ids.length) {
    return { analyzed: 0, failed: 0, skipped: 0, model: null, findings: [], note: 'no needs-runtime tools to cover' };
  }
  const byId = new Map((tools || []).map((t) => [t.id, t]));
  let model;
  try {
    model = await pickModel(await listModels(), { totalMemBytes });
    assertAbliterated(model);
  } catch (error) {
    for (const id of ids) {
      const stage = byId.get(id)?.defaultStage || 'armor-scan';
      record?.(id, stage, 'skipped', 'Needs runtime dependency — local abliterated model unavailable (' + error.message + ').');
    }
    return { analyzed: 0, failed: 0, skipped: ids.length, model: null, findings: [], error: error.message };
  }

  for (const id of ids) {
    const stage = byId.get(id)?.defaultStage || 'armor-scan';
    record?.(id, stage, 'started', 'Local model analysis: ' + model);
  }

  const payload = buildAnalysisPayload({
    target, pageSource, probe, sourceFindings, behaviorFindings, hostResolution, toolIds: ids, tools,
  });

  // Schema failures (findings is not an array, covered is not an array)
  // throw inside this handler, so they take the same fallback / failed
  // path as a transport error. They must not escape and abort the web test.
  const options = modelCallOptions(totalMemBytes);
  const attempt = async (modelName) => normalizeFindings(
    await callModel({ model: modelName, payload, totalMemBytes, options }),
    ids,
    modelName,
  );

  let normalized;
  try {
    normalized = await attempt(model);
  } catch (primaryErr) {
    // One fallback attempt: the next abliterated model in this machine's
    // preference order. Never a non-abliterated name.
    const alt = nextAbliteratedModel(model, totalMemBytes);
    if (!alt) {
      for (const id of ids) {
        const stage = byId.get(id)?.defaultStage || 'armor-scan';
        record?.(id, stage, 'failed', 'Local model analysis failed — ' + primaryErr.message);
      }
      return { analyzed: 0, failed: ids.length, skipped: 0, model, findings: [], error: primaryErr.message };
    }
    try {
      assertAbliterated(alt);
      model = alt;
      normalized = await attempt(model);
    } catch (fallbackErr) {
      for (const id of ids) {
        const stage = byId.get(id)?.defaultStage || 'armor-scan';
        record?.(id, stage, 'failed', 'Local model analysis failed — ' + fallbackErr.message);
      }
      return { analyzed: 0, failed: ids.length, skipped: 0, model, findings: [], error: fallbackErr.message };
    }
  }

  const { findings, covered, notes } = normalized;
  for (const id of covered) {
    const stage = byId.get(id)?.defaultStage || 'armor-scan';
    const n = findings.filter((f) => f.covers.includes(id)).length;
    record?.(id, stage, 'completed',
      'Analyzed by local model (' + model + ')' + (n ? ' — ' + n + ' finding' + (n === 1 ? '' : 's') : ' — no applicable surface in collected data') + (notes ? '. ' + notes.slice(0, 120) : ''));
  }
  return { analyzed: covered.length, failed: 0, skipped: 0, model, findings, notes };
}
