// Part 6 — Completion daemon (Phase 1, DRY-RUN ONLY).
//
// Watches a JSONL completion-events file. When a job event with
// status === 'complete' appears for the first time (watermarked by
// jobId in a persisted state file), it builds the compliance report
// for that job, computes its Certificate ID, builds the email
// delivery payload, and hands the payload to an INJECTED deliver()
// function.
//
// Phase 1 is dry-run only: this module contains no network code, no
// email client, and no credentials. The only delivery path is the
// caller-supplied deliver() callback, and every payload is marked
// dryRun: true. A real Resend send is a later phase's job, wired by
// whoever supplies deliver() — never by this module.
//
// Fixture-grade: proven by proofs/proof-part6.mjs against fixture
// events and a recording deliver() stub. No real email is ever sent.

import { appendFileSync } from 'node:fs';
import { readFile, writeFile, mkdir } from 'node:fs/promises';
import { dirname } from 'node:path';
// The compliance report builder ships in the same tree (it is in
// SOURCE_COMPONENTS beside this module), so the import is the
// in-tree relative path the assembled bundle resolves.
import { buildComplianceReport } from './compliance-report.mjs';

export const DELIVERY_FROM = 'armor@ronininc.org';
export const HONEST_LIMIT_LINE =
  'This report does not certify that the assessed target complies with any standard.';

// Certificate ID — copied EXACTLY from review-controls.mjs line 182:
// FNV-1a 64-bit with BigInt over (title | createdAt | target).
export function certificateIdFor(report, target) {
  let hash = 0xcbf29ce484222325n;
  const seed = (report.title || '') + '|' + (report.createdAt || '') + '|' + target;
  for (let i = 0; i < seed.length; i++) {
    hash ^= BigInt(seed.charCodeAt(i));
    hash = (hash * 0x100000001b3n) & 0xffffffffffffffffn;
  }
  return 'SA-' + hash.toString(16).toUpperCase().padStart(16, '0');
}

function fnvHex(seed) {
  let hash = 0xcbf29ce484222325n;
  const text = String(seed || '');
  for (let i = 0; i < text.length; i++) {
    hash ^= BigInt(text.charCodeAt(i));
    hash = (hash * 0x100000001b3n) & 0xffffffffffffffffn;
  }
  return hash.toString(16).padStart(16, '0');
}

// Build the JSONL completion record dashboard.mjs appends to
// job-completions.jsonl when a native web test completes. The shape
// is the event contract processCompletionEvents() consumes below:
// jobId + status 'complete' are what the watermark keys on; title,
// createdAt and target feed the Certificate ID exactly as the report
// composers compute it.
export function completionRecordForWebTest({ url, findings, danger, coverage, durationMs, registeredEmail, createdAt } = {}) {
  const at = createdAt || new Date().toISOString();
  return {
    jobId: 'webtest-' + fnvHex(String(url || '') + '|' + at),
    status: 'complete',
    title: 'Full web test — ' + String(url || ''),
    target: url || '',
    findings: Array.isArray(findings) ? findings : [],
    danger: danger || 'unknown',
    coverage: coverage || {},
    durationMs: durationMs ?? null,
    registeredEmail: registeredEmail || null,
    createdAt: at,
  };
}

// An interrupted process leaves its last checkpoint as the latest event.
export function createWebTestLedger({ eventsPath, jobId, url, createdAt = new Date().toISOString() }) {
  const append = (event) => appendFileSync(eventsPath, JSON.stringify(event) + '\n', { mode: 0o600 });
  return {
    checkpoint(stage) {
      append({ jobId, target: url, createdAt, status: 'incomplete', stage });
    },
    complete(verdict, details) {
      if (typeof verdict !== 'string' || !verdict.trim()) throw new Error('Final verdict required');
      const record = completionRecordForWebTest({ ...details, url, createdAt });
      append({ ...record, jobId, stage: 'verdict', verdict });
    },
  };
}

function areaStatusLabel(status) {
  if (status === 'fails-baseline') return 'FAIL';
  if (status === 'needs-attention') return 'NEEDS ATTENTION';
  if (status === 'no-observed-issue') return 'PASS — no observed issue';
  return String(status || 'unknown').toUpperCase();
}

function escapeHtml(value) {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

// Build the (dry-run) delivery payload for one completed job.
// `compliance` is the object returned by buildComplianceReport().
// `certId` is the Certificate ID from certificateIdFor().
export function buildDeliveryPayload(event, compliance, certId) {
  const target = event.target || compliance.target || '';
  const date = event.createdAt || '';
  const overallStatus = compliance.overall?.status || 'unknown';
  const overallPlain = compliance.overall?.plainEnglish || '';
  const sections = Array.isArray(compliance.sections) ? compliance.sections : [];
  const areaLines = sections.map(
    (s) => `- ${s.title}: ${areaStatusLabel(s.status)}`,
  );

  const subject =
    `Scripture Armor — assessment complete: ${target} (Certificate ${certId})`;

  const text = [
    'Scripture Armor — assessment complete',
    '',
    `Target: ${target}`,
    `Date: ${date}`,
    `Certificate ID: ${certId}`,
    '',
    `Overall compliance result: ${overallStatus}`,
    overallPlain,
    '',
    'Results by area:',
    ...areaLines,
    '',
    HONEST_LIMIT_LINE,
    '',
    'This delivery is a dry run (Phase 1): no email was sent.',
  ].join('\n');

  const areaItems = sections
    .map(
      (s) =>
        `      <li><strong>${escapeHtml(s.title)}:</strong> ${escapeHtml(areaStatusLabel(s.status))}</li>`,
    )
    .join('\n');

  const html = [
    '<!DOCTYPE html>',
    '<html lang="en">',
    '<head><meta charset="utf-8"><title>Scripture Armor — assessment complete</title></head>',
    '<body style="font-family: Georgia, serif; color: #1a1a1a; max-width: 640px; margin: 0 auto; padding: 24px;">',
    '  <header style="border-bottom: 3px solid #7a1f1f; padding-bottom: 12px; margin-bottom: 20px;">',
    '    <h1 style="margin: 0; font-size: 22px;">Scripture Armor</h1>',
    '    <p style="margin: 4px 0 0;">Assessment complete</p>',
    '  </header>',
    `  <p><strong>Target:</strong> ${escapeHtml(target)}</p>`,
    `  <p><strong>Date:</strong> ${escapeHtml(date)}</p>`,
    `  <p><strong>Certificate ID:</strong> ${escapeHtml(certId)}</p>`,
    `  <p><strong>Overall compliance result:</strong> ${escapeHtml(overallStatus)}</p>`,
    `  <p>${escapeHtml(overallPlain)}</p>`,
    '  <h2 style="font-size: 16px;">Results by area</h2>',
    '  <ul>',
    areaItems,
    '  </ul>',
    `  <p style="border-top: 1px solid #ccc; padding-top: 12px;">${escapeHtml(HONEST_LIMIT_LINE)}</p>`,
    '  <p>This delivery is a dry run (Phase 1): no email was sent.</p>',
    '</body>',
    '</html>',
  ].join('\n');

  return {
    from: DELIVERY_FROM,
    to: event.registeredEmail,
    subject,
    text,
    html,
    certId,
    dryRun: true,
  };
}

async function readEvents(eventsPath) {
  let raw;
  try {
    raw = await readFile(eventsPath, 'utf8');
  } catch (err) {
    if (err && err.code === 'ENOENT') return [];
    throw err;
  }
  const events = [];
  for (const line of raw.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    events.push(JSON.parse(trimmed));
  }
  return events;
}

async function readState(statePath) {
  try {
    const parsed = JSON.parse(await readFile(statePath, 'utf8'));
    return { seenJobIds: Array.isArray(parsed.seenJobIds) ? parsed.seenJobIds : [] };
  } catch (err) {
    if (err && (err.code === 'ENOENT' || err instanceof SyntaxError)) {
      return { seenJobIds: [] };
    }
    throw err;
  }
}

async function writeState(statePath, state) {
  await mkdir(dirname(statePath), { recursive: true });
  await writeFile(statePath, JSON.stringify(state, null, 2) + '\n', 'utf8');
}

// Process a JSONL completion-events file once.
//
// - Only events with status === 'complete' fire.
// - Watermark: jobIds already in the state file never fire again;
//   the state file is persisted after each run.
// - For each new complete event: build the compliance report,
//   compute the Certificate ID, build the dry-run payload, and
//   await deliver(payload) (injected by the caller).
//
// Returns { fired, skipped, payloads } where `skipped` counts every
// event that did not fire in this run (not complete, or already seen).
export async function processCompletionEvents({ eventsPath, statePath, deliver } = {}) {
  if (typeof deliver !== 'function') {
    throw new TypeError('processCompletionEvents requires an injected deliver(payload) function.');
  }
  const events = await readEvents(eventsPath);
  const state = await readState(statePath);
  const seen = new Set(state.seenJobIds);

  let fired = 0;
  let skipped = 0;
  const payloads = [];

  for (const event of events) {
    if (!event || event.status !== 'complete' || !event.jobId || seen.has(event.jobId)) {
      skipped += 1;
      continue;
    }
    const compliance = buildComplianceReport({
      target: event.target,
      findings: Array.isArray(event.findings) ? event.findings : [],
      coverage: event.coverage || {},
      durationMs: event.durationMs ?? null,
    });
    const certId = certificateIdFor(
      { title: event.title, createdAt: event.createdAt },
      event.target,
    );
    const payload = buildDeliveryPayload(event, compliance, certId);
    await deliver(payload);
    // Mark seen only after a successful delivery, so a failed
    // deliver() does not silently swallow a completion.
    seen.add(event.jobId);
    state.seenJobIds.push(event.jobId);
    payloads.push(payload);
    fired += 1;
  }

  await writeState(statePath, state);
  return { fired, skipped, payloads };
}
