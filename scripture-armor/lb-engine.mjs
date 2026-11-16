// lb-engine.mjs — Scripture Armor's Little Brother engine: one coordinated run of the toolkit's tools against an
// EXPLICITLY AUTHORIZED scope (2026-11-16). Scripture Armor owns the toolkit; Kingmaker only presents/coordinates it.
//
//   authorization  { schema:'scripture-armor.lb-authorization/1', targets:[origin…], purpose, approvedBy, expiresAt,
//                    allowNonLoopback:false } — every tool call's target must equal an authorized origin exactly, the
//                    authorization must be unexpired, and non-loopback targets need allowNonLoopback:true. Anything else
//                    is refused BEFORE a process starts.
//   toolkit        from lb-toolkit.mjs ONLY: loadPackagedToolkit() (mode 'packaged' — the one canonical toolkit verified
//                    in place inside Armor's bundle, littlebrother/bin/<platform>/) or devToolkit() (mode 'dev' — explicit
//                    absolute paths on a developer machine, labelled NOT packaged in every report). An unlabelled or
//                    unverified toolkit is refused. There is no PATH lookup in either mode; in packaged mode a tool path
//                    outside the bundle's bin directory is refused, and the child's PATH is that bin directory only.
//                    Every binary is re-hashed and must match its pin immediately before it runs.
//   adapters       http-probe (curl), nuclei (local templates only, no update check, no interactsh, rate-limited).
//   run(plan)      steps in order; combined findings + per-step evidence (binary, version, sha256, argv, exit, ms);
//                  cancel() kills the running step's process group and marks the run cancelled.
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync, realpathSync } from 'node:fs';
import { dirname } from 'node:path';
import { loadPackagedToolkit } from './lb-toolkit.mjs';

const sha = (p) => createHash('sha256').update(readFileSync(p)).digest('hex');
const LOOPBACK = /^(127\.\d+\.\d+\.\d+|localhost|\[::1\])$/;

export function checkScope(authorization, target, now = Date.now()) {
  const a = authorization;
  if (!a || a.schema !== 'scripture-armor.lb-authorization/1') return { ok: false, reason: 'no valid authorization' };
  if (!a.approvedBy || !a.purpose) return { ok: false, reason: 'authorization must name who approved it and why' };
  if (!(Date.parse(a.expiresAt) > now)) return { ok: false, reason: 'authorization expired' };
  let origin; try { origin = new URL(target).origin; } catch { return { ok: false, reason: `not a URL target: ${target}` }; }
  if (!(a.targets ?? []).includes(origin)) return { ok: false, reason: `${origin} is outside the authorized scope (${(a.targets ?? []).join(', ')})` };
  if (!LOOPBACK.test(new URL(target).hostname) && a.allowNonLoopback !== true) return { ok: false, reason: `${origin} is not loopback and the authorization does not allow non-local targets` };
  return { ok: true, origin };
}

const ADAPTERS = {
  'http-probe': { tool: 'curl', argv: (s) => ['-sS', '-i', '-m', '5', '--max-redirs', '0', s.target + (s.path ?? '/')],
    parse: (out, s) => { const status = Number(/^HTTP\/[\d.]+ (\d+)/m.exec(out)?.[1] ?? 0); const server = /^(server|x-powered-by): (.+)$/gim; const hdrs = [...out.matchAll(server)].map((m) => `${m[1]}: ${m[2].trim()}`);
      return [{ tool: 'http-probe', target: s.target + (s.path ?? '/'), severity: 'info', title: `HTTP ${status}`, detail: hdrs.join('; ') || 'no server banner' }]; } },
  nuclei: { tool: 'nuclei', argv: (s) => ['-duc', '-ni', '-silent', '-jsonl', '-rl', '5', '-t', s.template, '-u', s.target],
    parse: (out) => out.split('\n').filter((l) => l.trim().startsWith('{')).map((l) => { const j = JSON.parse(l); return { tool: 'nuclei', target: j['matched-at'] ?? j.host, severity: j.info?.severity ?? 'unknown', title: j.info?.name ?? j['template-id'], detail: j['template-id'] }; }) },
};

export function createLbEngine({ toolkit, authorization, onOutput = () => {}, now = () => Date.now() } = {}) {
  let current = null; let cancelled = false;
  async function step(s) {
    const scope = checkScope(authorization, s.target, now());
    if (!scope.ok) return { step: s.adapter, status: 'refused', reason: scope.reason };
    const ad = ADAPTERS[s.adapter]; if (!ad) return { step: s.adapter, status: 'refused', reason: `unknown adapter ${s.adapter}` };
    if (!['packaged', 'dev'].includes(toolkit?.mode) || toolkit.status !== 'verified') return { step: s.adapter, status: 'unavailable', reason: `no verified Little Brother toolkit (${toolkit?.status ?? 'none'}${toolkit?.reasons?.length ? ': ' + toolkit.reasons.join('; ') : ''})` };
    const t = toolkit.tools?.[ad.tool]; if (!t?.path) return { step: s.adapter, status: 'unavailable', reason: `${ad.tool} is not in this Scripture Armor toolkit` };
    if (toolkit.mode === 'packaged') { let real = null; try { real = realpathSync(t.path); } catch { /* missing */ }
      if (!real || dirname(real) !== toolkit.binDir) return { step: s.adapter, status: 'refused', reason: `${ad.tool} is not inside the packaged toolkit (${toolkit.binDir})` }; }
    let got = null; try { got = sha(t.path); } catch { return { step: s.adapter, status: 'unavailable', reason: `${ad.tool} binary is missing` }; } if (got !== t.sha256) return { step: s.adapter, status: 'refused', reason: `${ad.tool} binary does not match its pin (${got.slice(0, 12)}…)` };
    const argv = ad.argv(s); const t0 = Date.now(); let out = '';
    const code = await new Promise((resolve) => {
      const child = spawn(t.path, argv, { shell: false, detached: true, stdio: ['ignore', 'pipe', 'pipe'], env: { PATH: toolkit.mode === 'packaged' ? toolkit.binDir : '/usr/bin:/bin', HOME: s.home ?? '/tmp', LANG: 'C' } });
      current = child;
      const take = (stream) => (d) => { const text = d.toString(); if (stream === 'stdout') out += text; for (const line of text.split('\n').filter(Boolean)) onOutput(ad.tool, stream, line); };
      child.stdout.on('data', take('stdout')); child.stderr.on('data', take('stderr'));
      child.on('close', (c, sig) => resolve(sig ? 128 : c)); child.on('error', () => resolve(127));
    });
    current = null;
    const evidence = { binary: t.path, mode: toolkit.mode, source: t.source, version: t.version, licence: t.licence, sha256: got, argv, exitCode: code, ms: Date.now() - t0 };
    if (cancelled) return { step: s.adapter, status: 'cancelled', evidence };
    return { step: s.adapter, status: code === 0 ? 'completed' : 'failed', evidence, findings: code === 0 ? ad.parse(out, s) : [] };
  }
  return {
    async run(plan) {
      const results = [];
      for (const s of plan) { if (cancelled) { results.push({ step: s.adapter, status: 'cancelled', reason: 'run cancelled before this step' }); continue; } results.push(await step(s)); }
      const findings = results.flatMap((r) => r.findings ?? []);
      return { schema: 'scripture-armor.lb-report/1', toolkit: { mode: toolkit?.mode ?? null, status: toolkit?.status ?? null, platform: toolkit?.platform ?? null, packaged: toolkit?.mode === 'packaged' && toolkit?.status === 'verified', label: toolkit?.mode === 'dev' ? 'DEV MODE — NOT packaged' : null },
        authorization: { targets: authorization?.targets, purpose: authorization?.purpose, approvedBy: authorization?.approvedBy, expiresAt: authorization?.expiresAt },
        status: cancelled ? 'cancelled' : results.every((r) => r.status === 'completed') ? 'completed' : 'incomplete', steps: results, findings };
    },
    cancel() { cancelled = true; if (current) { try { process.kill(-current.pid, 'SIGTERM'); } catch { /* gone */ } setTimeout(() => { try { process.kill(-current?.pid, 'SIGKILL'); } catch { /* gone */ } }, 1500); } },
  };
}

/** The packaged entry point: verify the canonical toolkit inside this Armor bundle, then run only from it. */
export function createPackagedLbEngine({ bundleRoot, platform, ...rest } = {}) {
  return createLbEngine({ ...rest, toolkit: loadPackagedToolkit({ bundleRoot, platform }) });
}
