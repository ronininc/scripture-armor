// lb-engine.mjs — Scripture Armor's Little Brother engine: one coordinated run of the toolkit's tools (2026-11-16;
// entitlement, signed scope and the event stream added 2026-11-17). Scripture Armor owns the toolkit; Kingmaker only
// presents/coordinates it.
//
// Order of checks in run(plan) — nothing starts a process until all of 1-3 pass:
//   1. ENTITLEMENT  lb-entitlement.mjs checkLbEntitlement({ profileDir }): Armor's signed, device-bound, offline
//                   entitlement receipt, verified against the pinned issuer key set (lb-trust-anchor.mjs). There is no
//                   parameter or environment variable that skips it. Checked once at run start: a run that started
//                   entitled finishes; a lapse is applied to the NEXT run (per the lapse switch).
//   2. SCOPE        lb-scope.mjs verifyScope(scope, { profileDir }): a device-signed scope record for THIS install,
//                   unexpired. Every step's target, every redirect hop and every host a tool reports is re-checked
//                   against it (hostnames resolved; every answer must be allowed; curl gets the answer pinned with
//                   --resolve). An out-of-scope host reported by a tool mid-run kills that tool and aborts the run.
//   3. TOOLKIT      from lb-toolkit.mjs ONLY: loadPackagedToolkit() (mode 'packaged', verified in place inside Armor's
//                   bundle) or devToolkit() (mode 'dev', labelled NOT packaged in every report and event). No PATH
//                   lookup; packaged tools must resolve inside the bundle bin dir; every binary is re-hashed against its
//                   pin immediately before it runs. Packaged nuclei templates must live in the bundle's
//                   littlebrother/templates/. Each run gets its own throwaway HOME.
//   adapters        http-probe (curl; never follows redirects itself — the engine follows in-scope ones, max 3 hops),
//                   nuclei (local templates only, -duc -ni -dr, rate-limited, JSON stats every second).
//   4. BOUNDARY     (2026-11-17, lb-exec-boundary.mjs) on macOS every tool process runs under the native execution
//                   boundary: sandbox-exec profile whose ONLY network egress is Armor's scope proxy on 127.0.0.1, which
//                   maps each approved origin to the address pinned at run start (no DNS for the tool, no redirects
//                   followed by the proxy, children inherit the sandbox, writes only in a per-run dir, killed at scope
//                   expiry). If the boundary cannot open on macOS the run's steps are refused (fail closed).
//                   A NON-LOOPBACK target is allowed only when boundaryProven('native-darwin') is true — derived from
//                   the machine-written proof evidence (littlebrother/boundary/attestations/native-darwin.json), bound to the
//                   boundary's source bytes and Darwin major version. Elsewhere (Linux/Windows native: no boundary built)
//                   only loopback fixture targets run, as before; real targets are refused 'native-egress-boundary-not-proven'.
//
// Event stream (onEvent), schema LB_EVENT_SCHEMA = 'scripture-armor.lb-events/1'. Every event:
//   { schema, runId, seq (1,2,3… per run), at (ISO time), type, … } with type one of
//   start    { stepsTotal, plan:[{step,adapter,target}], entitlement, scope, toolkit }      — only after 1-3 passed
//   progress { phase:'step-start'|'step-end'|'tool-stats'|'redirect'|'scope-refused', step, stepsTotal,
//              stepsCompleted, findingsSoFar, … }   tool-stats carries counts:{requests,total,matched,errors,hosts,
//              templates} exactly as the tool reported them (integers). There is NO percentage field: progress is
//              steps completed of stepsTotal plus the tool's own request counts.
//   output   { step, tool, stream:'stdout'|'stderr', line }   (at most MAX_OUTPUT_EVENTS lines per step are emitted;
//              step-end reports outputLines/outputLinesEmitted so truncation is visible)
//   finding  { step, finding:{ tool, target, severity, title, detail } }
//   error    { stage:'entitlement'|'scope'|'plan'|'scope-mid-run'|'internal', code, message }
//   done     { status:'completed'|'incomplete'|'cancelled'|'refused'|'aborted', stepsTotal, stepsCompleted,
//              findings (count), durationMs }   — always the last event of a run.
import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { mkdtempSync, readFileSync, realpathSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { checkLbEntitlement, publicEntitlementView } from './lb-entitlement.mjs';
import { checkTargetInScope, isLoopbackAddress, resolveTargetInScope, verifyScope } from './lb-scope.mjs';
import { loadPackagedToolkit } from './lb-toolkit.mjs';
import { boundaryProven, openNativeBoundary } from './lb-exec-boundary.mjs';

export const LB_EVENT_SCHEMA = 'scripture-armor.lb-events/1';
export const LB_REPORT_SCHEMA = 'scripture-armor.lb-report/2';
export const LB_EVENT_TYPES = Object.freeze(['start', 'progress', 'output', 'finding', 'done', 'error']);
export const MAX_OUTPUT_EVENTS = 200;
const MAX_STEPS = 50;
const MAX_LINE = 2000;
const sha = (p) => createHash('sha256').update(readFileSync(p)).digest('hex');
const int = (v) => { const n = Number(v); return Number.isSafeInteger(n) && n >= 0 ? n : null; };

function curlArgv(url, pin, proxyUrl = null) {
  // Inside the native boundary the proxy does the pinning (it holds the run-start answers); outside it, --resolve does.
  if (proxyUrl) return ['-q', '-sS', '-i', '-m', '5', '--max-redirs', '0', '--proto', '=http,https', '-x', proxyUrl, url];
  const u = new URL(url);
  const resolve = pin && !pin.literal ? ['--resolve', `${u.hostname}:${pin.port}:${pin.address.includes(':') ? `[${pin.address}]` : pin.address}`] : [];
  return ['-q', '-sS', '-i', '-m', '5', '--max-redirs', '0', '--proto', '=http,https', '--noproxy', '*', ...resolve, url];
}
function parseHttpHead(out) {
  const head = out.split(/\r?\n\r?\n/)[0] ?? '';
  const status = Number(/^HTTP\/[\d.]+ (\d+)/m.exec(head)?.[1] ?? 0);
  const banner = [...head.matchAll(/^(server|x-powered-by): (.+)$/gim)].map((m) => `${m[1]}: ${m[2].trim()}`);
  const location = /^location: (.+)$/im.exec(head)?.[1]?.trim() ?? null;
  return { status, banner, location };
}

// platformBoundary(): the boundary state for this host. `restrictBoundary` (tests) can only make it STRICTER (AND-ed).
function platformBoundary(restrict) {
  const native = process.platform === 'darwin' ? boundaryProven('native-darwin') : boundaryProven(`native-${process.platform}`);
  const extra = restrict ? restrict() : true;
  return { kind: process.platform === 'darwin' ? 'native-darwin' : `native-${process.platform}`, enforced: process.platform === 'darwin', proven: native.proven === true && extra === true, reason: extra === true ? native.reason : `restricted: ${extra}` };
}

export function createLbEngine({ toolkit, profileDir, scope, onEvent = () => {}, onOutput = () => {}, now = () => Date.now(), lookup, runId = `lbr-${randomBytes(8).toString('hex')}`, maxRedirects = 3, context = null, restrictBoundary = null } = {}) {
  let current = null; let cancelled = false; let aborted = null; let seq = 0;
  const emit = (type, fields) => { const e = Object.freeze({ schema: LB_EVENT_SCHEMA, runId, seq: ++seq, at: new Date().toISOString(), type, ...fields }); try { onEvent(e); } catch { /* a consumer's error never breaks the run */ } return e; };
  const kill = () => { if (current) { const pid = current.pid; try { process.kill(-pid, 'SIGTERM'); } catch { /* gone */ } setTimeout(() => { try { process.kill(-pid, 'SIGKILL'); } catch { /* gone */ } }, 1500).unref?.(); } };
  const toolkitView = () => ({ mode: toolkit?.mode ?? null, status: toolkit?.status ?? null, platform: toolkit?.platform ?? null, packaged: toolkit?.mode === 'packaged' && toolkit?.status === 'verified', label: toolkit?.mode === 'dev' ? 'DEV MODE — NOT packaged' : null });

  function exec(t, argv, home, onLine, nb = null) {
    return new Promise((resolve) => {
      const t0 = Date.now(); let out = '';
      const PATH = toolkit.mode === 'packaged' ? toolkit.binDir : '/usr/bin:/bin';
      // In the native boundary: sandbox-exec + generated profile, proxy env (NODE_USE_ENV_PROXY so node-based tools honour it too).
      const w = nb ? nb.wrap(t.path, argv) : { file: t.path, argv };
      const child = spawn(w.file, w.argv, { shell: false, detached: true, stdio: ['ignore', 'pipe', 'pipe'], cwd: nb ? nb.runDir : undefined,
        env: nb ? nb.env({ PATH, NODE_USE_ENV_PROXY: '1' }) : { PATH, HOME: home, LANG: 'C' } });
      current = child;
      const expiry = nb ? setTimeout(() => { try { process.kill(-child.pid, 'SIGKILL'); } catch { /* gone */ } }, Math.max(0, nb.deadline - Date.now())) : null;
      child.on('close', () => { if (expiry) clearTimeout(expiry); });
      const buf = { stdout: '', stderr: '' };
      const take = (stream) => (d) => {
        const text = d.toString(); if (stream === 'stdout') out += text;
        buf[stream] += text; const lines = buf[stream].split('\n'); buf[stream] = lines.pop();
        for (const line of lines) if (line.trim()) onLine(stream, line.replace(/\r$/, ''));
      };
      child.stdout.on('data', take('stdout')); child.stderr.on('data', take('stderr'));
      child.on('error', () => { current = null; resolve({ code: 127, out, ms: Date.now() - t0 }); });
      child.on('close', (c, sig) => { for (const s of ['stdout', 'stderr']) if (buf[s].trim()) onLine(s, buf[s]); current = null; resolve({ code: sig ? 128 : c, out, ms: Date.now() - t0 }); });
    });
  }

  async function step(s, i, ctx) {
    const n = i + 1; const base = { step: n, adapter: s?.adapter ?? null, target: s?.target ?? null };
    const target = String(s?.target ?? '') + (s?.path ?? '');
    const pre = await resolveTargetInScope(ctx.scope, target, { now: now(), lookup });
    if (!pre.ok) return { ...base, status: 'refused', reason: pre.reason };
    if (!isLoopbackAddress(pre.address) && !(ctx.boundary.proven && ctx.nb)) return { ...base, status: 'refused', reason: `native-egress-boundary-not-proven: ${target} is not a loopback fixture, and real targets run only inside a proven execution boundary (${ctx.boundary.kind}: ${ctx.boundary.reason})` };
    if (ctx.boundary.enforced && !ctx.nb) return { ...base, status: 'refused', reason: `native-boundary-unavailable: ${ctx.nbError}` };
    const tool = s.adapter === 'http-probe' ? 'curl' : s.adapter === 'nuclei' ? 'nuclei' : null;
    if (!tool) return { ...base, status: 'refused', reason: `unknown adapter ${s.adapter}` };
    if (!['packaged', 'dev'].includes(toolkit?.mode) || toolkit.status !== 'verified') return { ...base, status: 'unavailable', reason: `no verified Little Brother toolkit (${toolkit?.status ?? 'none'}${toolkit?.reasons?.length ? ': ' + toolkit.reasons.join('; ') : ''})` };
    const t = toolkit.tools?.[tool]; if (!t?.path) return { ...base, status: 'unavailable', reason: `${tool} is not in this Scripture Armor toolkit` };
    if (toolkit.mode === 'packaged') { let real = null; try { real = realpathSync(t.path); } catch { /* missing */ }
      if (!real || path.dirname(real) !== toolkit.binDir) return { ...base, status: 'refused', reason: `${tool} is not inside the packaged toolkit (${toolkit.binDir})` }; }
    let template = null;
    if (tool === 'nuclei') {
      try { template = realpathSync(String(s.template ?? '')); } catch { return { ...base, status: 'refused', reason: 'nuclei template missing' }; }
      if (!path.isAbsolute(String(s.template))) return { ...base, status: 'refused', reason: 'nuclei template must be an absolute path' };
      if (toolkit.mode === 'packaged') { let tdir = null; try { tdir = realpathSync(path.join(toolkit.bundleRoot, 'littlebrother', 'templates')); } catch { /* none shipped */ }
        if (!tdir || !template.startsWith(tdir + path.sep)) return { ...base, status: 'refused', reason: 'packaged runs use only templates shipped in littlebrother/templates/' }; }
    }
    let got = null; try { got = sha(t.path); } catch { return { ...base, status: 'unavailable', reason: `${tool} binary is missing` }; }
    if (got !== t.sha256) return { ...base, status: 'refused', reason: `${tool} binary does not match its pin (${got.slice(0, 12)}…)` };

    const findings = []; const invocations = []; const scopeRefusals = []; let outputLines = 0; let outputLinesEmitted = 0;
    const output = (stream, line) => { outputLines++; onOutput(tool, stream, line); if (outputLinesEmitted < MAX_OUTPUT_EVENTS) { outputLinesEmitted++; emit('output', { step: n, tool, stream, line: line.slice(0, MAX_LINE) }); } };
    const addFinding = (f) => { findings.push(f); ctx.findings++; emit('finding', { step: n, finding: f }); };
    const progress = (phase, extra = {}) => emit('progress', { phase, step: n, stepsTotal: ctx.stepsTotal, stepsCompleted: ctx.stepsCompleted, findingsSoFar: ctx.findings, ...extra });
    let failed = false;

    if (tool === 'curl') {
      let url = target; let pin = pre;
      for (let hop = 0; hop <= maxRedirects && !cancelled; hop++) {
        const argv = curlArgv(url, pin, ctx.nb?.proxy.url ?? null);
        const r = await exec(t, argv, ctx.home, output, ctx.nb);
        invocations.push({ argv, exitCode: r.code, ms: r.ms });
        if (r.code !== 0) { failed = true; break; }
        const h = parseHttpHead(r.out);
        addFinding({ tool: 'http-probe', target: url, severity: 'info', title: `HTTP ${h.status}`, detail: h.banner.join('; ') || 'no server banner' });
        if (!(h.status >= 300 && h.status < 400 && h.location)) break;
        let next; try { next = new URL(h.location, url).href; } catch { break; }
        const c = await resolveTargetInScope(ctx.scope, next, { now: now(), lookup });
        if (!c.ok) {
          scopeRefusals.push({ from: url, to: next, reason: c.reason });
          progress('scope-refused', { url: next, reason: c.reason });
          addFinding({ tool: 'http-probe', target: url, severity: 'info', title: 'Redirect to an out-of-scope target was not followed', detail: `${next}: ${c.reason}` });
          break;
        }
        if (hop === maxRedirects) { addFinding({ tool: 'http-probe', target: url, severity: 'info', title: 'Redirect limit reached', detail: next }); break; }
        progress('redirect', { from: url, to: next }); url = next; pin = c;
      }
    } else {
      const argv = ['-duc', '-ni', '-dr', '-silent', '-jsonl', '-rl', '5', '-stats', '-sj', '-si', '1', ...(ctx.nb ? ['-proxy', ctx.nb.proxy.url] : []), '-t', template, '-u', target];
      const r = await exec(t, argv, ctx.home, (stream, line) => {
        output(stream, line);
        if (aborted || !line.trim().startsWith('{')) return;
        let j; try { j = JSON.parse(line); } catch { return; }
        if (stream === 'stderr' && 'requests' in j && 'total' in j) {
          const counts = {}; for (const k of ['requests', 'total', 'matched', 'errors', 'hosts', 'templates']) { const v = int(j[k]); if (v !== null) counts[k] = v; }
          progress('tool-stats', { tool: 'nuclei', counts });
          return;
        }
        if (stream !== 'stdout' || !j['template-id']) return;
        const at = j['matched-at'] ?? j.url ?? j.host ?? '';
        let atUrl = null; try { atUrl = new URL(/^[a-z]+:\/\//i.test(at) ? at : `http://${at}`).href; } catch { /* unparsable */ }
        const c = atUrl ? checkTargetInScope(ctx.scope, atUrl, now()) : { ok: false, reason: `nuclei reported an unparsable host ${JSON.stringify(at).slice(0, 80)}` };
        const ipOk = !j.ip || isLoopbackAddress(j.ip) || (ctx.scope.allowNonLoopback && ctx.scope.addresses.includes(j.ip));
        if (!c.ok || !ipOk) {
          aborted = { stage: 'scope-mid-run', code: 'out-of-scope-mid-run', message: `nuclei reported ${at}${j.ip ? ` (${j.ip})` : ''} outside the approved scope; the tool was stopped and the run aborted` };
          scopeRefusals.push({ to: at, ip: j.ip ?? null, reason: c.reason ?? 'address outside scope' }); kill(); return;
        }
        addFinding({ tool: 'nuclei', target: at, severity: j.info?.severity ?? 'unknown', title: j.info?.name ?? j['template-id'], detail: j['template-id'] });
      }, ctx.nb);
      invocations.push({ argv, exitCode: r.code, ms: r.ms });
      failed = r.code !== 0;
    }
    const first = invocations[0];
    const evidence = { binary: t.path, mode: toolkit.mode, source: t.source, version: t.version, licence: t.licence, sha256: got, argv: first?.argv, exitCode: invocations.at(-1)?.exitCode, ms: invocations.reduce((a, x) => a + x.ms, 0), invocations,
      boundary: ctx.nb ? { kind: 'native-darwin', sandbox: 'sandbox-exec', proven: ctx.boundary.proven, proxy: ctx.nb.proxy.url, pins: ctx.nb.pins, profileSha256: createHash('sha256').update(ctx.nb.profile).digest('hex') } : { kind: ctx.boundary.kind, sandbox: null, proven: false, note: 'no native execution boundary on this platform: loopback fixture targets only' } };
    const status = aborted ? 'aborted' : cancelled ? 'cancelled' : failed ? 'failed' : 'completed';
    return { ...base, status, evidence, findings, scopeRefusals, outputLines, outputLinesEmitted };
  }

  return {
    runId,
    async run(plan) {
      const t0 = Date.now();
      const stepsTotal = Array.isArray(plan) ? plan.length : 0;
      const refuse = (stage, code, message, entitlement = null) => {
        emit('error', { stage, code, message });
        emit('done', { status: 'refused', stepsTotal, stepsCompleted: 0, findings: 0, durationMs: Date.now() - t0 });
        return { schema: LB_REPORT_SCHEMA, runId, status: 'refused', refusal: { stage, code, reason: message }, entitlement, toolkit: toolkitView(), scope: null,
          steps: (Array.isArray(plan) ? plan : []).map((s, i) => ({ step: i + 1, adapter: s?.adapter ?? null, target: s?.target ?? null, status: 'not-run' })), findings: [] };
      };
      // 1. entitlement — before anything else, every run.
      const ent = checkLbEntitlement({ profileDir, now: now() });
      const entView = publicEntitlementView(ent);
      if (!ent.allowed) return refuse('entitlement', `entitlement-${ent.state}`, ent.notice, entView);
      // 2. scope record.
      const sv = verifyScope(scope, { profileDir, now: now() });
      if (!sv.ok) return refuse('scope', 'scope-refused', sv.reason, entView);
      if (!stepsTotal || stepsTotal > MAX_STEPS) return refuse('plan', 'plan-invalid', `a plan needs 1-${MAX_STEPS} steps`, entView);
      const sc = sv.scope;
      const scopeView = { scopeId: sc.scopeId, targets: [...sc.targets], allowNonLoopback: sc.allowNonLoopback, purpose: sc.purpose, approvedBy: sc.approvedBy, expiresAt: sc.expiresAt };
      // Recorded only: never consulted for scope (see lb-scope.mjs).
      const ctxView = context?.businessVerification ? { businessVerification: { recorded: true, widensScope: false } } : null;
      emit('start', { stepsTotal, plan: plan.map((s, i) => ({ step: i + 1, adapter: s?.adapter ?? null, target: s?.target ?? null })), entitlement: entView, scope: scopeView, toolkit: toolkitView() });
      const ctx = { scope: sc, stepsTotal, stepsCompleted: 0, findings: 0, home: mkdtempSync(path.join(tmpdir(), 'lb-run-home-')), boundary: platformBoundary(restrictBoundary), nb: null, nbError: null };
      const results = [];
      try {
        if (ctx.boundary.enforced) {
          // read access under /Users is denied by the profile except for what this run needs: the toolkit, its templates, node (script tools)
          const readAllow = [toolkit?.binDir, toolkit?.bundleRoot, path.dirname(process.execPath), ...Object.values(toolkit?.tools ?? {}).map((x) => x?.path && path.dirname(x.path)),
            ...plan.filter((s) => s?.template && path.isAbsolute(String(s.template))).map((s) => path.dirname(String(s.template)))].filter((x) => typeof x === 'string' && path.isAbsolute(x));
          const nb = await openNativeBoundary({ scope: sc, targets: sc.targets, now, lookup, readAllow });
          if (nb.ok) ctx.nb = nb; else ctx.nbError = nb.reason;
        }
        for (let i = 0; i < plan.length; i++) {
          const s = plan[i];
          if (cancelled || aborted) { results.push({ step: i + 1, adapter: s?.adapter ?? null, target: s?.target ?? null, status: 'cancelled', reason: aborted ? 'run aborted: a tool reported an out-of-scope host' : 'run cancelled before this step' }); continue; }
          emit('progress', { phase: 'step-start', step: i + 1, stepsTotal, stepsCompleted: ctx.stepsCompleted, findingsSoFar: ctx.findings, adapter: s?.adapter ?? null, target: s?.target ?? null });
          let r; try { r = await step(s, i, ctx); } catch (e) { r = { step: i + 1, adapter: s?.adapter ?? null, target: s?.target ?? null, status: 'failed', reason: `internal: ${String(e?.message || e).slice(0, 200)}` }; emit('error', { stage: 'internal', code: 'step-crashed', message: r.reason }); }
          results.push(r); ctx.stepsCompleted++;
          if (r.status === 'aborted' && aborted) emit('error', aborted);
          emit('progress', { phase: 'step-end', step: i + 1, stepsTotal, stepsCompleted: ctx.stepsCompleted, findingsSoFar: ctx.findings, status: r.status, ...(r.reason ? { reason: r.reason } : {}), ...(r.outputLines !== undefined ? { outputLines: r.outputLines, outputLinesEmitted: r.outputLinesEmitted } : {}) });
        }
      } finally { rmSync(ctx.home, { recursive: true, force: true }); await ctx.nb?.close(); }
      const findings = results.flatMap((r) => r.findings ?? []);
      const status = aborted ? 'aborted' : cancelled ? 'cancelled' : results.every((r) => r.status === 'completed') ? 'completed' : 'incomplete';
      emit('done', { status, stepsTotal, stepsCompleted: ctx.stepsCompleted, findings: findings.length, durationMs: Date.now() - t0 });
      const boundaryView = { kind: ctx.boundary.kind, enforced: Boolean(ctx.nb), proven: ctx.boundary.proven, reason: ctx.boundary.reason, ...(ctx.nbError ? { unavailable: ctx.nbError } : {}), realTargetsAllowed: ctx.boundary.proven && Boolean(ctx.nb), proxyDecisions: ctx.nb ? ctx.nb.proxy.decisions.slice(-200) : [] };
      return { schema: LB_REPORT_SCHEMA, runId, status, toolkit: toolkitView(), entitlement: entView, scope: scopeView, boundary: boundaryView, ...(ctxView ? { context: ctxView } : {}), steps: results, findings };
    },
    cancel() { cancelled = true; kill(); },
  };
}

/** The packaged entry point: verify the canonical toolkit inside this Armor bundle, then run only from it. */
export function createPackagedLbEngine({ bundleRoot, platform, ...rest } = {}) {
  return createLbEngine({ ...rest, toolkit: loadPackagedToolkit({ bundleRoot, platform }) });
}
