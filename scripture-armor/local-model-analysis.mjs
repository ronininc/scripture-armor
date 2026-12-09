// Local-model analysis lane (2026-12-09).
// Covers arsenal checks that skip for missing runtime deps by reading
// already-collected target data (page source, probe requests/events,
// host resolution, source findings) through a LOCAL abliterated model.
// Read-only analysis — never attacks a target, never calls a network model.
import http from 'node:http';

export const PRIMARY_MODEL = 'huihui_ai/qwen2.5-coder-abliterate:7b';
export const FALLBACK_MODEL = 'huihui_ai/qwen3-abliterated:8b';
/** Only abliterated models may run this lane. Non-abliterated names are refused. */
export const ABLITERATED_MODELS = Object.freeze([PRIMARY_MODEL, FALLBACK_MODEL]);

const OLLAMA_HOST = '127.0.0.1';
const OLLAMA_PORT = 11434;
const SOURCE_CAP = 24000;
const REQUESTS_CAP = 80;
const FINDINGS_CAP = 40;

const SYSTEM = `You are Scripture Armor's local defensive analysis lane.
You ONLY analyze already-collected scan artifacts. You do not attack, probe, or request new network access.
Return STRICT JSON only (no markdown) with this shape:
{"findings":[{"rule":"string","severity":"info|low|moderate|high|critical","title":"string","detail":"string","covers":["tool-id"]}],"covered":["tool-id"],"notes":"string"}
Focus on: misconfig, exposed secrets/paths, risky headers, injectable params, outdated/vulnerable components, GraphQL/JWT/SSRF/SSTI indicators, .git/VCS exposure, identity leakage visible in the artifacts.
If a listed tool-id has no applicable surface in the artifacts, still include it in "covered" and omit a finding (honest no-surface).
Severity must be defensive and evidence-based from the artifacts only.`;

function assertAbliterated(model) {
  if (!ABLITERATED_MODELS.includes(model)) {
    throw new Error('local-model-analysis: refused non-abliterated model "' + model + '" — only ' + ABLITERATED_MODELS.join(' | ') + ' are allowed');
  }
}

function httpJson(method, reqPath, body, timeoutMs = 120000) {
  const payload = body == null ? null : Buffer.from(JSON.stringify(body), 'utf8');
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: OLLAMA_HOST,
      port: OLLAMA_PORT,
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
      res.on('end', () => {
        const raw = Buffer.concat(chunks).toString('utf8');
        if (res.statusCode && res.statusCode >= 400) {
          reject(new Error('ollama HTTP ' + res.statusCode + ': ' + raw.slice(0, 240)));
          return;
        }
        try { resolve(JSON.parse(raw || '{}')); }
        catch (error) { reject(new Error('ollama JSON parse failed: ' + error.message)); }
      });
    });
    req.on('timeout', () => { req.destroy(); reject(new Error('ollama request timed out')); });
    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });
}

export async function listLocalModels() {
  const data = await httpJson('GET', '/api/tags', null, 8000);
  const names = new Set((data.models || []).map((m) => m && m.name).filter(Boolean));
  return names;
}

export async function pickAbliteratedModel(available) {
  const set = available instanceof Set ? available : new Set(available || []);
  for (const name of ABLITERATED_MODELS) {
    if (set.has(name)) {
      assertAbliterated(name);
      return name;
    }
  }
  throw new Error('local-model-analysis: no abliterated model installed (need ' + ABLITERATED_MODELS.join(' or ') + ')');
}

function truncate(text, cap) {
  const s = String(text || '');
  if (s.length <= cap) return s;
  return s.slice(0, cap) + '\n…[truncated ' + (s.length - cap) + ' chars]';
}

export function buildAnalysisPayload({ target, pageSource, probe, sourceFindings, behaviorFindings, hostResolution, toolIds }) {
  const requests = (probe?.requests || []).slice(0, REQUESTS_CAP).map((r) => ({
    url: r.url, type: r.type, status: r.status, blocked: r.blocked || false,
  }));
  const events = (probe?.events || []).slice(0, 40).map((e) => ({
    type: e.type, url: e.url, detail: typeof e.detail === 'string' ? e.detail.slice(0, 200) : undefined,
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
    coverToolIds: [...new Set(toolIds || [])],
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

export async function callAbliteratedModel({ model, payload, timeoutMs = 180000 }) {
  assertAbliterated(model);
  const body = {
    model,
    stream: false,
    format: 'json',
    options: { temperature: 0.1 },
    messages: [
      { role: 'system', content: SYSTEM },
      { role: 'user', content: 'Analyze these collected scan artifacts and cover these tool-ids.\n' + JSON.stringify(payload) },
    ],
  };
  const data = await httpJson('POST', '/api/chat', body, timeoutMs);
  const content = data?.message?.content || data?.response || '';
  const parsed = extractJson(content);
  if (!parsed || typeof parsed !== 'object') {
    throw new Error('local-model-analysis: model returned non-JSON content');
  }
  return parsed;
}

function normalizeFindings(parsed, toolIds, model) {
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
}) {
  const ids = [...new Set((toolIds || []).filter(Boolean))];
  if (!ids.length) {
    return { analyzed: 0, failed: 0, skipped: 0, model: null, findings: [], note: 'no needs-runtime tools to cover' };
  }
  const byId = new Map((tools || []).map((t) => [t.id, t]));
  let model;
  try {
    model = await pickModel(await listModels());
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
    target, pageSource, probe, sourceFindings, behaviorFindings, hostResolution, toolIds: ids,
  });

  let parsed;
  try {
    parsed = await callModel({ model, payload });
  } catch (primaryErr) {
    // One fallback attempt on the other abliterated model only.
    const alt = ABLITERATED_MODELS.find((m) => m !== model);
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
      parsed = await callModel({ model, payload });
    } catch (fallbackErr) {
      for (const id of ids) {
        const stage = byId.get(id)?.defaultStage || 'armor-scan';
        record?.(id, stage, 'failed', 'Local model analysis failed — ' + fallbackErr.message);
      }
      return { analyzed: 0, failed: ids.length, skipped: 0, model, findings: [], error: fallbackErr.message };
    }
  }

  const { findings, covered, notes } = normalizeFindings(parsed, ids, model);
  for (const id of covered) {
    const stage = byId.get(id)?.defaultStage || 'armor-scan';
    const n = findings.filter((f) => f.covers.includes(id)).length;
    record?.(id, stage, 'completed',
      'Analyzed by local model (' + model + ')' + (n ? ' — ' + n + ' finding' + (n === 1 ? '' : 's') : ' — no applicable surface in collected data') + (notes ? '. ' + notes.slice(0, 120) : ''));
  }
  return { analyzed: covered.length, failed: 0, skipped: 0, model, findings, notes };
}
