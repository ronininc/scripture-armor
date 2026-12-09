// Gate scanners (flagship spec item 4) — the automatic scan-on-contact
// layer. A link the user comes into contact with (the clipboard, or a
// contact payload handed to the dashboard by the native shell) is fed
// into the EXISTING review lane; this module owns only the trigger,
// the dedupe, and the rate limiting. It re-implements none of the lane:
//
//   extraction  — extractLinks() from batch-intake.mjs
//   guard       — publicReviewURL() from review-intake.mjs, imported
//                 verbatim. Only public HTTPS on port 443 passes; the
//                 DNS-to-private refusal happens inside the intake's
//                 own pinned fetch, exactly as in the manual lane.
//   jobs        — createBatchJobs() shape, re-laned to the review
//                 lane (native-link): an automatic trigger can supply
//                 a URL, never a sealed-cell probe record, so the gate
//                 runs the review (retrieve + source review, nothing
//                 executed) — the manual native-link lane's own work.
//   drain       — sequential, runBatch() semantics: per-job isolation,
//                 one failure never stops the queue.
//   verdicts    — findings are handed untouched to the injected
//                 recorder (production: blocklist-feed.mjs's
//                 recordBlocklistVerdicts, the web-test lane's call).
//                 Whether a host is condemned stays that module's
//                 decision (critical/high, basis observed/shielded).
//
// Default ON is the caller's wiring (the settings key defaults true);
// this module simply obeys its isEnabled() probe on every contact.

import crypto from 'node:crypto';
import fs from 'node:fs';
import { execFile } from 'node:child_process';
import { extractLinks, createBatchJobs, runBatch } from './batch-intake.mjs';
import { publicReviewURL } from './review-intake.mjs';

export const GATE_SOURCES = Object.freeze(['clipboard', 'native', 'drop', 'paste']);

const sleep = (ms) => new Promise((resolve) => { const t = setTimeout(resolve, ms); t.unref?.(); });

// ------------------------------------------------------------------
// Bounded seen store. A link is marked at enqueue time; re-copying it
// inside the TTL produces no new job. Oldest-first eviction keeps the
// store at maxEntries. Optional JSON persistence (the dashboard wires
// a file under the identity dir); a corrupt file starts empty rather
// than failing the lane.
// ------------------------------------------------------------------
export function createSeenStore({ maxEntries = 2048, ttlMs = 24 * 60 * 60 * 1000, file = null, now = () => Date.now() } = {}) {
  if (!Number.isSafeInteger(maxEntries) || maxEntries < 1) throw Error('gate seen store: maxEntries must be a positive integer');
  const entries = new Map(); // canonical href -> first-seen epoch ms
  if (file) {
    try {
      const parsed = JSON.parse(fs.readFileSync(file, 'utf8'));
      if (Array.isArray(parsed)) for (const [href, at] of parsed) {
        if (typeof href === 'string' && Number.isFinite(at)) entries.set(href, at);
      }
    } catch { /* absent or corrupt: start empty */ }
  }
  let dirty = false;
  function persist() {
    if (!file || !dirty) return;
    dirty = false;
    try {
      fs.writeFileSync(file, JSON.stringify([...entries]), { mode: 0o600 });
    } catch { /* persistence is best-effort; the in-memory store stands */ }
  }
  function prune() {
    const cutoff = now() - ttlMs;
    for (const [href, at] of entries) if (at < cutoff) entries.delete(href);
    while (entries.size > maxEntries) entries.delete(entries.keys().next().value);
  }
  prune();
  return {
    // Returns true when the href is newly seen (and marks it).
    checkAndMark(href) {
      prune();
      if (entries.has(href)) return false;
      entries.set(href, now());
      prune(); // evict after insert too: the bound holds at all times
      dirty = true;
      persist();
      return true;
    },
    has(href) { return entries.has(href); },
    size() { return entries.size; },
    snapshot() { return [...entries.keys()]; },
  };
}

// ------------------------------------------------------------------
// The scanner.
//   isEnabled()      -> boolean probe, evaluated on every contact.
//   scanOne(job)     -> Promise<{ danger, findings, disposition? }>
//                       (production: the dashboard's review-lane core)
//   recordVerdicts({ target, findings, runId }) -> recorder result
//                       (production: recordBlocklistVerdicts wrapper)
//   onEvent(type, record) -> sink (production: the protection feed)
// ------------------------------------------------------------------
export function createGateScanner({
  isEnabled = () => true,
  scanOne,
  recordVerdicts = null,
  onEvent = () => {},
  seenStore = createSeenStore(),
  minIntervalMs = 1500,
  maxPerHour = 60,
  maxQueue = 25,
  now = () => Date.now(),
} = {}) {
  if (typeof scanOne !== 'function') throw Error('gate scanner: scanOne(job) is required');
  if (!Number.isSafeInteger(maxQueue) || maxQueue < 1) throw Error('gate scanner: maxQueue must be a positive integer');

  const queue = [];
  const scanTimes = []; // epoch ms of scans started inside the window
  const counters = { contacts: 0, accepted: 0, duplicates: 0, refused: 0, dropped: 0, disabledDrops: 0, scanned: 0, failed: 0 };
  let draining = null;
  let lastScanAt = 0;

  const emit = (type, record) => { try { onEvent(type, record); } catch { /* the sink never breaks the lane */ } };

  function windowFull() {
    const cutoff = now() - 60 * 60 * 1000;
    while (scanTimes.length && scanTimes[0] < cutoff) scanTimes.shift();
    return scanTimes.length >= maxPerHour;
  }

  async function runJob(job) {
    const wait = minIntervalMs - (now() - lastScanAt);
    if (wait > 0) await sleep(wait);
    lastScanAt = now();
    scanTimes.push(lastScanAt);
    const result = await scanOne(job);
    counters.scanned += 1;
    const danger = result && typeof result.danger === 'string' ? result.danger : 'unknown';
    emit('gate-scan', { url: job.url, source: job.source, danger, disposition: result?.disposition || null });
    if (recordVerdicts && Array.isArray(result?.findings) && result.findings.length) {
      try {
        const fed = await recordVerdicts({ target: job.url, findings: result.findings, runId: job.jobId });
        if (fed && Array.isArray(fed.added) && fed.added.length) {
          emit('gate-blocklist', { url: job.url, added: fed.added });
        }
        if (fed && Array.isArray(fed.unresolved) && fed.unresolved.length) {
          emit('gate-blocklist-unresolved', { url: job.url, unresolved: fed.unresolved });
        }
      } catch (error) {
        emit('gate-blocklist-failed', { url: job.url, error: String(error?.message || error) });
      }
    }
    emit('gate-verdict', { url: job.url, source: job.source, danger });
    return result;
  }

  function drain() {
    if (draining) return draining;
    draining = (async () => {
      while (queue.length) {
        if (windowFull()) {
          // The hourly cap is a hard stop, not a delay: what is queued
          // now would be stale by the time the window opens. Drop and
          // say so; the links stay in the seen store, so a deliberate
          // re-copy after the window is the user's own re-ask.
          const dropped = queue.splice(0, queue.length);
          counters.dropped += dropped.length;
          emit('gate-dropped', { reason: 'hourly-cap', count: dropped.length });
          break;
        }
        const job = queue.shift();
        const batch = await runBatch([job], runJob);
        if (batch.failed) {
          counters.failed += 1;
          emit('gate-scan-failed', { url: job.url, source: job.source, error: batch.results[0]?.error || 'scan failed' });
        }
      }
    })().finally(() => { draining = null; });
    return draining;
  }

  // One contact event: arbitrary text from a contact surface.
  // Returns a receipt; never throws for bad content.
  function handleContact({ source = 'clipboard', text = '' } = {}) {
    const src = GATE_SOURCES.includes(source) ? source : 'clipboard';
    counters.contacts += 1;
    const receipt = { source: src, accepted: 0, duplicates: 0, refused: [], dropped: 0, disabled: false };
    if (!isEnabled()) {
      counters.disabledDrops += 1;
      receipt.disabled = true;
      emit('gate-disabled-drop', { source: src });
      return receipt;
    }
    const { links } = extractLinks(typeof text === 'string' ? text : '');
    const fresh = [];
    for (const link of links) {
      let canonical;
      try {
        canonical = publicReviewURL(link).href;
      } catch (error) {
        counters.refused += 1;
        receipt.refused.push({ url: link, reason: String(error?.message || error) });
        emit('gate-refused', { url: link, source: src, reason: String(error?.message || error) });
        continue;
      }
      if (!seenStore.checkAndMark(canonical)) {
        counters.duplicates += 1;
        receipt.duplicates += 1;
        continue;
      }
      fresh.push(canonical);
    }
    if (fresh.length) {
      const room = Math.max(0, maxQueue - queue.length);
      const taking = fresh.slice(0, room);
      const overflow = fresh.slice(room);
      if (overflow.length) {
        counters.dropped += overflow.length;
        receipt.dropped = overflow.length;
        emit('gate-dropped', { reason: 'queue-full', count: overflow.length, urls: overflow });
      }
      const jobs = createBatchJobs(taking, { source: src }).map((job) => ({
        ...job,
        jobId: `gate-${src}-${job.jobId.split('-').pop()}-${crypto.randomUUID().slice(0, 8)}`,
        lane: 'gate-review',
        request: { method: 'POST', path: '/api/review/native-link', body: { url: job.url } },
      }));
      queue.push(...jobs);
      counters.accepted += jobs.length;
      receipt.accepted = jobs.length;
      void drain();
    }
    return receipt;
  }

  return {
    handleContact,
    drain,
    // Resolves when the queue is empty and no drain is running.
    async idle() { while (draining) await draining; },
    state() {
      return {
        enabled: Boolean(isEnabled()),
        queued: queue.length,
        seen: seenStore.size(),
        ...counters,
      };
    },
  };
}

// ------------------------------------------------------------------
// Clipboard poller. The reader is injected; the poller hash-compares
// content and fires onContact only on change, so an unchanged
// clipboard costs one read per interval and no processing. tick() is
// exposed for fixtures and for the native shell's changeCount path
// to share one change-detection implementation.
// ------------------------------------------------------------------
export function createClipboardPoller({ readText, intervalMs = 1000, onContact, onError = () => {} } = {}) {
  if (typeof readText !== 'function') throw Error('clipboard poller: readText() is required');
  if (typeof onContact !== 'function') throw Error('clipboard poller: onContact() is required');
  let lastHash = null;
  let timer = null;
  let errorReported = false;

  async function tick() {
    let text;
    try {
      text = await readText();
    } catch (error) {
      if (!errorReported) { errorReported = true; try { onError(error); } catch { /* sink */ } }
      return false;
    }
    errorReported = false;
    if (typeof text !== 'string' || !text) return false;
    const hash = crypto.createHash('sha256').update(text).digest('hex');
    if (hash === lastHash) return false;
    lastHash = hash;
    onContact({ source: 'clipboard', text });
    return true;
  }

  return {
    tick,
    start() {
      if (timer) return;
      timer = setInterval(() => { void tick(); }, intervalMs);
      timer.unref?.();
    },
    stop() { if (timer) { clearInterval(timer); timer = null; } },
    running() { return timer !== null; },
  };
}

// The stock-macOS reader: /usr/bin/pbpaste. On non-macOS it resolves
// null (nothing to read, ever). On macOS a failed read rejects, so
// the poller surfaces the failure once through onError instead of
// silently claiming coverage it does not have (DESIGN.md §2).
export function createPbpasteReader({ platform = process.platform, execFileImpl = execFile } = {}) {
  if (platform !== 'darwin') return async () => null;
  return () => new Promise((resolve, reject) => {
    execFileImpl('/usr/bin/pbpaste', ['-Prefer', 'txt'], { timeout: 2000, maxBuffer: 2 * 1024 * 1024 }, (error, stdout) => {
      if (error) reject(error); else resolve(String(stdout || ''));
    });
  });
}

export default { createGateScanner, createSeenStore, createClipboardPoller, createPbpasteReader, GATE_SOURCES };
