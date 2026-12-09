// scan-progress.mjs — honest progress, percent and ETA for the SCAN page
// (owner request 2026-12-08: "estimated time of completion with a loading
// bar and percentage").
//
// Progress is counted in real units of work the engine reports, never a
// timer: a web test is its fixed stage list (each stage one unit) plus one
// unit per bound arsenal tool, which the arsenal pass records exactly once
// each (completed, skipped or failed). A repository review is files
// inspected out of files inventoried. The ETA comes only from measured
// rate: elapsed time and units done, smoothed (EWMA over recent samples),
// and reads "Estimating…" until there is enough data. Nothing here touches
// the filesystem or network; scanProgressView() is also injected into the
// browser page as source, so it must stay self-contained.

export const WEB_TEST_STAGES = Object.freeze(['intake', 'source-review', 'cell-probe', 'host-resolution', 'enrichment', 'blocklist', 'arsenal', 'verdict']);
export const ETA_MIN_SAMPLES = 3;
export const ETA_MIN_ELAPSED_MS = 3000;
const MAX_SAMPLES = 40;

// Pure: seconds remaining from samples [{t, done}] (ms, units), or null
// while there is not enough data. Per-interval rates are smoothed with an
// exponentially weighted moving average so one slow tool does not swing the
// estimate wildly.
export function estimateRemainingSeconds(samples, total, { alpha = 0.3 } = {}) {
  if (!Array.isArray(samples) || samples.length < ETA_MIN_SAMPLES || !(total > 0)) return null;
  const first = samples[0], last = samples[samples.length - 1];
  if (last.t - first.t < ETA_MIN_ELAPSED_MS || !(last.done > first.done)) return null;
  let rate = null;
  for (let i = 1; i < samples.length; i++) {
    const dt = samples[i].t - samples[i - 1].t, du = samples[i].done - samples[i - 1].done;
    if (dt <= 0) continue;
    const r = du / dt;
    rate = rate === null ? r : alpha * r + (1 - alpha) * rate;
  }
  const overall = (last.done - first.done) / (last.t - first.t);
  // An EWMA that decayed to ~0 during a long single unit falls back to the
  // overall measured rate rather than claiming "forever".
  const effective = rate > 0 ? Math.max(rate, overall * 0.25) : overall;
  if (!(effective > 0)) return null;
  return Math.max(0, Math.ceil((total - last.done) / effective / 1000));
}

export function createScanProgress({ now = Date.now, boundTools = 0 } = {}) {
  let current = null;
  const toolsTotal = Math.max(0, Math.floor(boundTools));
  const weight = (stage) => (stage === 'arsenal' ? toolsTotal : 1);
  const total = WEB_TEST_STAGES.reduce((sum, s) => sum + weight(s), 0);
  const base = (stage) => { let sum = 0; for (const s of WEB_TEST_STAGES) { if (s === stage) break; sum += weight(s); } return sum; };
  const sample = () => { current.samples.push({ t: now(), done: current.done }); if (current.samples.length > MAX_SAMPLES) current.samples.splice(0, current.samples.length - MAX_SAMPLES); };
  const finish = (state, message) => { if (!current || current.state !== 'running') return; current.state = state; current.message = message || ''; if (state === 'completed') current.done = total; current.endedAt = now(); sample(); };
  return {
    start(run, { label = '' } = {}) { current = { run: String(run), label: String(label).slice(0, 200), state: 'running', stage: null, done: 0, total, toolsDone: 0, toolsTotal, startedAt: now(), endedAt: null, message: '', samples: [] }; sample(); },
    stage(name) {
      if (!current || current.state !== 'running' || !WEB_TEST_STAGES.includes(name)) return;
      current.stage = name; current.done = Math.max(current.done, base(name) + (name === 'arsenal' ? current.toolsDone : 0)); sample();
    },
    tool(state) {
      if (!current || current.state !== 'running' || current.stage !== 'arsenal' || !['completed', 'skipped', 'failed'].includes(state)) return;
      if (current.toolsDone >= toolsTotal) return;
      current.toolsDone++; current.done = base('arsenal') + current.toolsDone; sample();
    },
    complete(message) { finish('completed', message); },
    fail(message) { finish('failed', message); },
    cancel(message) { finish('cancelled', message); },
    state() {
      if (!current) return { state: 'idle' };
      const { samples, ...pub } = current;
      return { ...pub, elapsedSeconds: Math.round(((current.endedAt ?? now()) - current.startedAt) / 1000), etaSeconds: current.state === 'running' ? estimateRemainingSeconds(samples, total) : null };
    },
  };
}

// Browser-injected: paints the SCAN PROGRESS block. `q` is the page's
// selector helper and `view` is scanProgressView (both passed in so this
// source is self-contained when injected with toString()).
export function paintScanProgress(q, view, web, repo) {
  const v = view(web, repo);
  const fill = q('#scanProgressFill');
  fill.classList.toggle('indeterminate', v.indeterminate);
  fill.dataset.state = v.state;
  fill.style.width = v.width + '%';
  const bar = q('#scanProgressBar');
  if (v.pct === null) bar.removeAttribute('aria-valuenow'); else bar.setAttribute('aria-valuenow', String(v.pct));
  q('#scanProgressPercent').textContent = v.percentText;
  q('#scanProgressEta').textContent = v.etaText;
  q('#scanProgressLabel').textContent = v.label;
  return v;
}

// Pure, browser-injected: what the SCAN page shows. `web` is
// createScanProgress().state(); `repo` is the repository review snapshot.
// A running web test wins; otherwise a repository review with an
// inventory; otherwise the last finished web test; otherwise idle.
export function scanProgressView(web, repo) {
  const fmt = (s) => { if (!(s >= 0)) return ''; s = Math.round(s); if (s < 60) return s + 's'; const m = Math.floor(s / 60); if (m < 60) return m + 'm ' + String(s % 60).padStart(2, '0') + 's'; return Math.floor(m / 60) + 'h ' + String(m % 60).padStart(2, '0') + 'm'; };
  const pctOf = (done, total) => (total > 0 ? Math.max(0, Math.min(100, Math.floor((100 * done) / total))) : 0);
  const eta = (sec) => (sec === null || sec === undefined ? 'Estimating…' : 'About ' + fmt(sec) + ' remaining');
  const w = web && typeof web === 'object' ? web : { state: 'idle' };
  const r = repo && typeof repo === 'object' ? repo : null;
  const repoActive = r && ['inventory', 'scanning', 'queued'].includes(r.state);
  if (w.state === 'running' || (!repoActive && ['completed', 'failed', 'cancelled'].includes(w.state))) {
    const raw = pctOf(w.done, w.total);
    if (w.state === 'running') {
      const pct = Math.min(raw, 99);
      const where = w.stage === 'arsenal' ? 'arsenal ' + w.toolsDone + ' / ' + w.toolsTotal + ' tools' : (w.stage || 'starting');
      return { state: 'running', pct, width: pct, indeterminate: false, percentText: pct + '%', etaText: eta(w.etaSeconds), label: 'Web test running — ' + where + ' · step ' + w.done + ' of ' + w.total };
    }
    if (w.state === 'completed') return { state: 'completed', pct: 100, width: 100, indeterminate: false, percentText: '100%', etaText: 'Done in ' + fmt(w.elapsedSeconds), label: 'Web test complete — all ' + w.total + ' steps finished.' };
    const word = w.state === 'failed' ? 'failed' : 'cancelled';
    return { state: w.state, pct: raw, width: raw, indeterminate: false, percentText: raw + '%', etaText: 'Stopped after ' + fmt(w.elapsedSeconds), label: 'Web test ' + word + ' at ' + raw + '% (' + w.done + ' of ' + w.total + ' steps)' + (w.message ? ' — ' + String(w.message).slice(0, 160) : '') + '.' };
  }
  if (r && r.totalFiles > 0) {
    const raw = pctOf(r.scanned || 0, r.totalFiles);
    if (['completed', 'completed_with_gaps'].includes(r.state)) return { state: 'completed', pct: 100, width: 100, indeterminate: false, percentText: '100%', etaText: 'Done in ' + fmt(r.elapsedSeconds), label: 'Repository review complete — ' + (r.scanned || 0) + ' / ' + r.totalFiles + ' files.' };
    if (r.state === 'cancelled') return { state: 'cancelled', pct: raw, width: raw, indeterminate: false, percentText: raw + '%', etaText: 'Cancelled', label: 'Repository review cancelled at ' + raw + '%.' };
    if (String(r.state).startsWith('paused')) return { state: 'paused', pct: raw, width: raw, indeterminate: false, percentText: raw + '%', etaText: 'Paused', label: 'Repository review paused (' + String(r.state).replace(/^paused_(for_|by_)?/, '').replace(/_/g, ' ') + ') at ' + raw + '%.' };
    const pct = Math.min(raw, 99);
    return { state: 'running', pct, width: pct, indeterminate: false, percentText: pct + '%', etaText: r.scanned ? eta(r.estimateSeconds ?? null) : 'Estimating…', label: 'Repository review — ' + (r.scanned || 0) + ' / ' + r.totalFiles + ' files inspected' };
  }
  if (repoActive) return { state: 'running', pct: null, width: 35, indeterminate: true, percentText: '—', etaText: 'Estimating…', label: 'Repository review — counting files…' };
  return { state: 'idle', pct: null, width: 0, indeterminate: false, percentText: '', etaText: '', label: 'No scan is running.' };
}
