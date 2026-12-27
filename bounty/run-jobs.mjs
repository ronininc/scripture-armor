#!/usr/bin/env node
// Daily bug-bounty runner for Scripture Armor.
//
// Reads a job set (jobs.json) and program profiles (programs/*.json).
// Fetches only in-scope pages that every visitor gets, at 1 request/second or
// slower. Runs Armor's read-only code scan on the copies. Writes local drafts.
//
// It never submits a report, sends a form, changes a target, contacts a
// program, or asks for a payout. A person confirms each profile first.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { liveSource } from '../scripture-armor/live-source.mjs';
import { runCodeScan } from '../scripture-armor/code-scan-loop.mjs';
import { codeBoxAvailability } from '../scripture-armor/tools/ronin/scanner-box/code-box.mjs';
import { urlAllowed, buildReports } from '../scripture-armor/bounty.mjs';
import { emitFindingReports } from '../scripture-armor/finding-reports.mjs';
import { renderIntigritiSubmission } from './intigriti-submission.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const JOBS_FILE = path.join(HERE, 'jobs.json');
const PROGRAMS_DIR = path.join(HERE, 'programs');
const RUNS_DIR = path.join(HERE, 'runs');
const HARD_RPS_CAP = 1;
const AUTOMATION_VALUES = new Set(['allowed', 'limited', 'unknown', 'forbidden']);

function parseArgs(argv) {
  const [cmd = 'help', ...rest] = argv;
  const flags = {}, words = [];
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i];
    if (a.startsWith('--')) {
      const k = a.slice(2);
      const next = rest[i + 1];
      if (next !== undefined && !next.startsWith('--')) { flags[k] = next; i++; } else flags[k] = true;
    } else words.push(a);
  }
  return { cmd, flags, words };
}

const readJson = (file) => JSON.parse(fs.readFileSync(file, 'utf8'));
const localDate = (d = new Date()) => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
const clip = (s, n = 200) => { const t = String(s ?? '').replace(/\s+/g, ' ').trim(); return t.length > n ? `${t.slice(0, n - 1)}…` : t; };

function atomicWrite(file, text, mode = 0o600) {
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  const tmp = `${file}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, text, { mode });
  fs.renameSync(tmp, file);
}

function programNames() {
  return fs.readdirSync(PROGRAMS_DIR).filter((f) => f.endsWith('.json')).map((f) => f.slice(0, -5)).sort();
}

function loadProfile(name) {
  if (!/^[a-z0-9-]+$/i.test(String(name || ''))) throw new Error('Program profile name is invalid.');
  return readJson(path.join(PROGRAMS_DIR, `${name}.json`));
}

function validateProfile(p) {
  const errs = [];
  if (!p || typeof p !== 'object') return ['Profile is not an object.'];
  if (typeof p.name !== 'string' || !p.name.trim()) errs.push('name is missing.');
  if (!Array.isArray(p.inScope) || !p.inScope.length) errs.push('inScope must be a non-empty list.');
  if (!Array.isArray(p.outOfScope)) errs.push('outOfScope must be a list.');
  if (!Array.isArray(p.excluded)) errs.push('excluded must be a list.');
  if (!(Number(p.maxPerSecond) > 0)) errs.push('maxPerSecond must be greater than 0.');
  if (!AUTOMATION_VALUES.has(p.automation)) errs.push('automation has an unknown value.');
  if (p.automation === 'forbidden') errs.push('automation is forbidden, so live reading is refused.');
  if (p.headers !== undefined && (typeof p.headers !== 'object' || Array.isArray(p.headers) || p.headers === null)) errs.push('headers must be an object.');
  return errs;
}

function rulesFingerprint(p) {
  const fields = {
    inScope: p.inScope,
    outOfScope: p.outOfScope,
    excluded: p.excluded || [],
    maxPerSecond: p.maxPerSecond,
    userAgent: p.userAgent ?? null,
    headers: p.headers || {},
    automation: p.automation,
  };
  return crypto.createHash('sha256').update(JSON.stringify(fields)).digest('hex');
}

function confirmationState(p) {
  if (!p.confirmed) return { ok: false, reason: 'not confirmed' };
  if (!p.confirmedHash) return { ok: false, reason: 'no confirmation record' };
  if (p.confirmedHash !== rulesFingerprint(p)) return { ok: false, reason: 'profile changed since it was confirmed' };
  return { ok: true };
}

function needsUsername(p) {
  return /\{username\}/.test(JSON.stringify([p.userAgent, p.headers || {}]));
}

function targetSlug(url) {
  const u = new URL(url);
  const p = u.pathname.replace(/^\/+|\/+$/g, '').replace(/[^a-zA-Z0-9._-]+/g, '-').slice(0, 50);
  const hash = crypto.createHash('sha256').update(url).digest('hex').slice(0, 6);
  return [u.hostname.replace(/[^a-zA-Z0-9.-]/g, '_'), p, hash].filter(Boolean).join('--');
}

function buildPlan({ only = null } = {}) {
  const cfg = readJson(JOBS_FILE);
  const defaults = cfg.defaults || {};
  const jobs = [];
  const problems = [];
  const seen = new Set();
  for (const job of cfg.jobs || []) {
    if (only && job.id !== only) continue;
    if (!job || typeof job.id !== 'string' || !job.id) { problems.push('A job has no id.'); continue; }
    if (seen.has(job.id)) { problems.push(`Duplicate job id: ${job.id}`); continue; }
    seen.add(job.id);
    if (!job.enabled) { jobs.push({ job, enabled: false }); continue; }
    let profile;
    try { profile = loadProfile(job.program); } catch (e) { problems.push(`${job.id}: cannot load profile "${job.program}": ${e.message}`); continue; }
    const perrs = validateProfile(profile);
    for (const e of perrs) problems.push(`${job.id} (${job.program}): ${e}`);
    const minutes = Math.min(720, Math.max(1, Number(job.minutes ?? defaults.minutes) || 15));
    const cleanPasses = Math.min(10, Math.max(1, Number(job.cleanPasses ?? defaults.cleanPasses) || 2));
    const asked = Math.min(Number(job.maxPerSecond ?? defaults.maxPerSecond ?? HARD_RPS_CAP) || HARD_RPS_CAP, Number(profile.maxPerSecond) || HARD_RPS_CAP);
    if (!(asked > 0)) problems.push(`${job.id}: maxPerSecond must be greater than 0.`);
    const rps = Math.min(asked || HARD_RPS_CAP, HARD_RPS_CAP);
    const targets = Array.isArray(job.targets) ? job.targets : [];
    if (!targets.length) problems.push(`${job.id}: no targets.`);
    for (const t of targets) {
      let ok = false;
      try { ok = urlAllowed(profile, t); } catch { ok = false; }
      if (!ok) problems.push(`${job.id}: target is not allowed by the ${job.program} profile scope: ${t}`);
    }
    jobs.push({ job, enabled: true, profile, minutes, cleanPasses, rps, targets, confirmation: confirmationState(profile), requester: needsUsername(profile) });
  }
  if (!jobs.length) problems.push(only ? `No job with id "${only}".` : 'No jobs found.');
  return { cfg, jobs, problems };
}

function printPlan(plan) {
  console.log('Overnight bounty jobs: read-only, hard cap 1 request/second, no submissions.');
  console.log('');
  for (const entry of plan.jobs) {
    if (!entry.enabled) { console.log(`- ${entry.job.id} [DISABLED]`); continue; }
    const { job, profile, confirmation } = entry;
    console.log(`- ${job.id} [ENABLED] ${profile.name}`);
    console.log(`  profile: bounty/programs/${job.program}.json`);
    console.log(`  status: ${confirmation.ok ? `confirmed ${profile.confirmedAt || ''}`.trim() : `NOT READY — ${confirmation.reason}`}`);
    if (!confirmation.ok) console.log(`  fix: read the rules, then run: node bounty/run-jobs.mjs confirm ${job.program} --reviewed`);
    console.log(`  cap: ${entry.rps} request/second | ${entry.minutes} minutes per target | ${entry.cleanPasses} clean passes`);
    console.log(`  username needed: ${entry.requester ? 'yes (INTIGRITI_USERNAME or --username)' : 'no'}`);
    console.log(`  targets (${entry.targets.length}):`);
    for (const t of entry.targets) console.log(`    - ${t}`);
  }
  if (plan.problems.length) {
    console.log('');
    console.log('Problems to fix:');
    for (const p of plan.problems) console.log(`  - ${p}`);
  }
  console.log('');
  const box = codeBoxAvailability();
  console.log(`Armor code box: ${box.ok ? 'available on this machine' : `NOT available — ${box.reason}`}`);
}

function renderMorning(date) {
  const dayDir = path.join(RUNS_DIR, date);
  const cfg = readJson(JOBS_FILE);
  const defaults = cfg.defaults || {};
  const out = [];
  out.push(`# Bounty overnight report — ${date}`);
  out.push('');
  out.push('Read-only run. Nothing was submitted, and no program was contacted. Every finding needs a person to check it before any report.');
  out.push('');
  let any = false;
  for (const job of cfg.jobs || []) {
    if (!job.enabled) continue;
    let profile = null;
    try { profile = loadProfile(job.program); } catch { /* shown below */ }
    out.push(`## ${job.label || job.id} (${job.program})`);
    out.push('');
    if (!profile) { out.push('- Profile could not be loaded.'); out.push(''); continue; }
    out.push(`Run controls: 1 request/second max; ${job.minutes ?? defaults.minutes} minutes per target; ${job.cleanPasses ?? defaults.cleanPasses} clean passes. Program rules confirmed: ${confirmationState(profile).ok ? 'yes' : 'no'}.`);
    out.push('');
    for (const target of job.targets || []) {
      const tdir = path.join(dayDir, job.id, targetSlug(target));
      const scanFile = path.join(tdir, 'scan.json');
      const errFile = path.join(tdir, 'last-error.json');
      out.push(`### ${target}`);
      out.push('');
      if (fs.existsSync(scanFile)) {
        any = true;
        const scan = readJson(scanFile);
        const findings = Array.isArray(scan.findings) ? scan.findings : [];
        const count = (sev) => findings.filter((f) => f.severity === sev).length;
        const cov = scan.coverage || {};
        out.push(`- Result: ${scan.summary || 'finished'}`);
        out.push(`- Files read: ${cov.files?.read ?? '?'} of ${cov.files?.total ?? '?'}; tools run: ${cov.tools?.ran ?? '?'} of ${cov.tools?.registered ?? '?'}.`);
        out.push(`- Possible flaws: ${findings.length} (critical ${count('critical')}, high ${count('high')}, medium ${count('medium')}, low ${count('low')}).`);
        const indexFile = path.join(tdir, 'findings', 'index.md');
        if (fs.existsSync(indexFile)) out.push(`- Draft report index: [findings/index.md](${path.relative(dayDir, indexFile).split(path.sep).join('/')})`);
        const subDir = path.join(tdir, 'submissions');
        if (fs.existsSync(subDir)) {
          const subs = fs.readdirSync(subDir).filter((f) => f.endsWith('.md'));
          if (subs.length) out.push(`- Intigriti submission drafts (one file per finding, draft until proven): ${subs.map((f) => `[${f}](${path.relative(dayDir, path.join(subDir, f)).split(path.sep).join('/')})`).join(' · ')}`);
        }
        out.push(`- Full scan data: [scan.json](${path.relative(dayDir, scanFile).split(path.sep).join('/')})`);
        if (findings.length) {
          out.push('- Top findings (drafts only, not verified):');
          for (const f of findings.slice(0, 10)) out.push(`  - [${f.severity}/${f.confidence}] ${f.cls} at \`${f.file}${f.line ? ':' + f.line : ''}\` — ${clip(f.detail)}`);
          if (findings.length > 10) out.push(`  - … and ${findings.length - 10} more in the scan data.`);
        }
        out.push('- Next step: triage with the morning checklist before any submission.');
      } else if (fs.existsSync(errFile)) {
        const e = readJson(errFile);
        out.push(`- Did not finish at ${e.at}: ${e.error}`);
      } else {
        out.push('- Not run yet.');
      }
      out.push('');
    }
  }
  if (!any) {
    out.push('No scan results found for this date yet.');
    out.push('');
  }
  out.push('## Morning checklist');
  out.push('');
  out.push('1. Read this report. Pick the findings worth a closer look.');
  out.push('2. For each one, choose: Drop, Check, or Reproduce.');
  out.push('3. Reproduce only with your own accounts. Never touch another customer or user.');
  out.push('4. Write the report together. A draft is not proof. Add your steps, what you saw, and the impact.');
  out.push('5. You submit on Intigriti. Armor never submits. Then log the outcome in `bounty/outcomes.csv`.');
  out.push('');
  out.push('Full routine and submission checklist: `docs/bounty-daily-runbook.md`.');
  out.push('');
  return out.join('\n');
}

function fail(msg, code = 1) { console.error(msg); process.exit(code); }

async function cmdConfirm({ words, flags }) {
  const name = words[0];
  if (!name) fail('Usage: node bounty/run-jobs.mjs confirm <program> --reviewed', 2);
  if (!programNames().includes(name)) fail(`Unknown program "${name}". Profiles: ${programNames().join(', ')}`, 2);
  const p = loadProfile(name);
  const errs = validateProfile(p);
  if (errs.length) fail(`Cannot confirm ${name}: ${errs.join(' ')}`);
  if (!flags.reviewed) {
    console.log(`Review the live rules page before you confirm:\n  ${p.url}\n`);
    console.log('Profile summary:');
    console.log(`  name: ${p.name}`);
    console.log(`  in-scope rules (${p.inScope.length}): ${p.inScope.join(', ')}`);
    console.log(`  out-of-scope rules (${p.outOfScope.length}): ${p.outOfScope.join(', ') || 'none'}`);
    console.log(`  cap: ${p.maxPerSecond} request/second`);
    console.log(`  automation: ${p.automation} — ${p.automationNote || ''}`);
    console.log('\nIf the profile still matches the live rules, run the same command with --reviewed.');
    process.exit(2);
  }
  p.confirmed = true;
  p.confirmedAt = new Date().toISOString();
  p.confirmedHash = rulesFingerprint(p);
  atomicWrite(path.join(PROGRAMS_DIR, `${name}.json`), `${JSON.stringify(p, null, 2)}\n`, 0o600);
  console.log(`Confirmed ${p.name}. Cap ${p.maxPerSecond} request/second. Any later profile change cancels this confirmation.`);
}

async function cmdRun({ flags }) {
  const only = typeof flags.only === 'string' ? flags.only : null;
  const plan = buildPlan({ only });
  if (plan.problems.length) fail(`Fix these before any scan:\n- ${plan.problems.join('\n- ')}`);
  const enabled = plan.jobs.filter((e) => e.enabled);
  if (!enabled.length) fail('No enabled jobs to run.');
  const notReady = enabled.filter((e) => !e.confirmation.ok);
  if (notReady.length) {
    fail('Profiles need confirmation first:\n' + notReady.map((e) => `- ${e.job.program}: ${e.confirmation.reason}. Run: node bounty/run-jobs.mjs confirm ${e.job.program} --reviewed`).join('\n'));
  }
  const rawUser = typeof flags.username === 'string' ? flags.username : (process.env.INTIGRITI_USERNAME || '');
  const username = rawUser.trim();
  if (username && !/^[\w.-]{1,60}$/.test(username)) fail('Username must be 1 to 60 letters, digits, dot, dash or underscore.');
  const needUser = enabled.filter((e) => e.requester);
  if (needUser.length && !username) fail(`These jobs need your researcher handle for the required request header: ${needUser.map((e) => e.job.id).join(', ')}. Set INTIGRITI_USERNAME or pass --username <handle>.`);
  const date = typeof flags.date === 'string' ? flags.date : localDate();
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) fail('--date must look like 2026-12-27.');
  const box = codeBoxAvailability();
  if (!box.ok) fail(`Armor's sealed code box is not available on this machine, so no scan started and nothing was fetched. ${box.reason}`);
  const dayDir = path.join(RUNS_DIR, date);
  const startedAt = new Date().toISOString();
  const ac = new AbortController();
  let stopping = false;
  const stop = () => { stopping = true; ac.abort(); };
  process.once('SIGINT', stop);
  process.once('SIGTERM', stop);
  let failures = 0;
  console.log(`Overnight run ${date}: ${enabled.length} job(s), hard cap 1 request/second. Nothing will be submitted.`);
  for (const entry of enabled) {
    const program = { ...entry.profile, maxPerSecond: entry.rps };
    for (const target of entry.targets) {
      if (stopping) break;
      const tdir = path.join(dayDir, entry.job.id, targetSlug(target));
      const scanFile = path.join(tdir, 'scan.json');
      if (fs.existsSync(scanFile) && !flags.force) {
        console.error(`skip (already done today): ${entry.job.id} ${target}`);
        continue;
      }
      try {
        console.error(`start: ${entry.job.id} ${target} (${entry.rps} request/second max)`);
        const source = await liveSource({
          url: target, program, username: username || null, signal: ac.signal,
          onProgress: (p) => { if (p.fetched === 1 || p.fetched % 10 === 0) process.stderr.write(`  fetched ${p.fetched}: ${clip(p.url, 120)}\n`); },
        });
        const result = await runCodeScan({
          source, minutes: entry.minutes, cleanPasses: entry.cleanPasses, signal: ac.signal,
          onProgress: (p) => { if (p.pass && (p.filesRead === p.filesTotal || p.findings)) process.stderr.write(`  pass ${p.pass}: ${p.filesRead}/${p.filesTotal} files, ${p.findings} possible flaws\n`); },
        });
        atomicWrite(scanFile, `${JSON.stringify(result, null, 2)}\n`);
        const reports = buildReports(result, program, { username: username || null });
        atomicWrite(path.join(tdir, 'reports.json'), `${JSON.stringify({ target, generatedAt: new Date().toISOString(), program: program.name, username: username || null, reports }, null, 2)}\n`);
        emitFindingReports(result, path.join(tdir, 'findings'), { target: result.target?.label || target, sourceLabel: 'daily-bounty-run' });
        const subDir = path.join(tdir, 'submissions');
        fs.mkdirSync(subDir, { recursive: true, mode: 0o700 });
        const generatedAt = new Date().toISOString();
        for (const r of reports) {
          const text = renderIntigritiSubmission(r, { target, program: program.name, username: username || null, generatedAt });
          atomicWrite(path.join(subDir, `${r.id}.md`), text, 0o600);
        }
        console.error(`done: ${entry.job.id} ${target} — ${result.summary}`);
      } catch (e) {
        if (stopping) break;
        failures++;
        console.error(`failed: ${entry.job.id} ${target} — ${e.message}`);
        try { atomicWrite(path.join(tdir, 'last-error.json'), `${JSON.stringify({ at: new Date().toISOString(), job: entry.job.id, target, error: e.message }, null, 2)}\n`); } catch { /* best effort */ }
      }
    }
    if (stopping) break;
  }
  atomicWrite(path.join(dayDir, 'run-meta.json'), `${JSON.stringify({ date, startedAt, finishedAt: new Date().toISOString(), stopped: stopping, failures, jobs: enabled.map((e) => ({ id: e.job.id, program: e.job.program, targets: e.targets.length, rps: e.rps })), usernameSet: Boolean(username) }, null, 2)}\n`);
  const md = renderMorning(date);
  atomicWrite(path.join(dayDir, 'report.md'), md, 0o644);
  console.log('');
  console.log(md);
  if (stopping) process.exitCode = 130;
  else if (failures) process.exitCode = 1;
}

async function cmdMorning({ flags }) {
  const date = typeof flags.date === 'string' ? flags.date : localDate();
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) fail('--date must look like 2026-12-27.');
  const file = path.join(RUNS_DIR, date, 'report.md');
  let md;
  if (fs.existsSync(file)) md = fs.readFileSync(file, 'utf8');
  else { md = renderMorning(date); atomicWrite(file, md, 0o644); }
  console.log(md);
}

function usage() {
  console.log(`Daily bounty runner (read-only, never submits)

Usage:
  node bounty/run-jobs.mjs plan [--only <job-id>]
  node bounty/run-jobs.mjs confirm <program> --reviewed
  node bounty/run-jobs.mjs run [--force] [--only <job-id>] [--date YYYY-MM-DD] [--username <handle>]
  node bounty/run-jobs.mjs morning [--date YYYY-MM-DD]

Environment:
  INTIGRITI_USERNAME   Your public researcher handle, used only for a profile
                       header that contains {username}. No token is read.`);
}

const args = parseArgs(process.argv.slice(2));
try {
  switch (args.cmd) {
    case 'plan': {
      const plan = buildPlan({ only: typeof args.flags.only === 'string' ? args.flags.only : null });
      printPlan(plan);
      process.exitCode = plan.problems.length ? 1 : 0;
      break;
    }
    case 'confirm': await cmdConfirm(args); break;
    case 'run': await cmdRun(args); break;
    case 'morning': await cmdMorning(args); break;
    case 'help': case '--help': case '-h': usage(); break;
    default: usage(); process.exitCode = 2;
  }
} catch (e) {
  console.error(e.message);
  process.exitCode = 1;
}
