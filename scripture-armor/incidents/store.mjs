// Incident store: <identityDir>/incidents/incidents.json (dir 0700, file 0600).
//
//  * Bounded retention: count + age + serialized bytes (oldest dropped first).
//  * Deduplication: the same dedup_key inside dedupWindowMs folds into the
//    existing incident (count++, last_seen moves, evidence merges).
//  * Source idempotence: a source record (adapter + record hash) is ingested
//    once; re-collecting the same log never inflates counts.
//  * Log-flood handling: more than rateMax NEW incidents per rateWindowMs are
//    not recorded individually; they are counted and summarised in one
//    "N events suppressed" incident.
//  * Disk-full / write failure: never throws into the caller (protection must
//    keep running). The store enters a DEGRADED state, keeps working in
//    memory, refuses to write below minFreeBytes, and records the gap as a
//    telemetry-degraded incident once writing succeeds again.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { normalizeIncident } from './model.mjs';

export const STORE_SCHEMA = 'scripture-armor.incident-store/1';
export const DEFAULTS = Object.freeze({
  maxCount: 500, maxAgeMs: 90 * 24 * 3600_000, maxBytes: 2 * 1024 * 1024,
  dedupWindowMs: 10 * 60_000, rateWindowMs: 60_000, rateMax: 60,
  minFreeBytes: 64 * 1024 * 1024, maxSeen: 20_000,
});

export function incidentsDir(identityDir) { return path.join(identityDir, 'incidents'); }

/** Owned, non-alias directory with mode 0700 (the analysis-runtime discipline). */
export function privateDir(dir) {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const s = fs.lstatSync(dir);
  if (!s.isDirectory() || s.isSymbolicLink() || (process.getuid && s.uid !== process.getuid())) throw new Error('incident directory must be an owned directory, not an alias');
  if ((s.mode & 0o777) !== 0o700) fs.chmodSync(dir, 0o700);
  return dir;
}

/** Durable 0600 write: exclusive tmp (O_NOFOLLOW) + fsync + rename. */
export function writePrivateFile(file, data) {
  const tmp = `${file}.tmp-${process.pid}-${crypto.randomBytes(4).toString('hex')}`;
  const fd = fs.openSync(tmp, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | (fs.constants.O_NOFOLLOW || 0), 0o600);
  try { fs.writeSync(fd, data); fs.fsyncSync(fd); } catch (e) { fs.closeSync(fd); try { fs.rmSync(tmp, { force: true }); } catch {} throw e; }
  fs.closeSync(fd);
  try { fs.renameSync(tmp, file); } catch (e) { try { fs.rmSync(tmp, { force: true }); } catch {} throw e; }
  try { fs.chmodSync(file, 0o600); } catch {}
}

function defaultFreeBytes(dir) {
  try { const s = fs.statfsSync(dir); return Number(s.bavail) * Number(s.bsize); } catch { return Infinity; }
}

export function openIncidentStore(identityDir, opts = {}) {
  const o = { ...DEFAULTS, ...opts };
  const now = o.now || (() => Date.now());
  const io = { writeFile: writePrivateFile, freeBytes: defaultFreeBytes, ...(opts.io || {}) };
  const dir = privateDir(incidentsDir(identityDir));
  const file = path.join(dir, 'incidents.json');
  const iso = (t = now()) => new Date(t).toISOString();

  let doc = { schema: STORE_SCHEMA, incidents: [], seen: [], suppressed: null, degraded: null, pruned_total: 0 };
  let pendingNotes = [];
  try {
    const st = fs.lstatSync(file);
    if (!st.isFile()) throw Object.assign(new Error('not a regular file'), { code: 'EALIAS' });
    const parsed = JSON.parse(fs.readFileSync(file, 'utf8'));
    if (parsed?.schema !== STORE_SCHEMA || !Array.isArray(parsed.incidents)) throw new Error('schema mismatch');
    doc = { ...doc, ...parsed, seen: Array.isArray(parsed.seen) ? parsed.seen : [] };
  } catch (e) {
    if (e.code !== 'ENOENT') {
      // Never destroy testimony: keep the unreadable store aside and say so.
      let kept = null;
      try { kept = `${file}.unreadable-${iso().replace(/[:.]/g, '-')}`; fs.renameSync(file, kept); } catch { kept = null; }
      pendingNotes.push({
        kind: 'telemetry-degraded', component: 'incident store',
        summary: 'The incident store could not be read and was set aside; a new store was started.',
        observed: [`Read failed: ${String(e.message).slice(0, 120)}`, kept ? `Previous store preserved as ${path.basename(kept)}` : 'Previous store could not be moved aside.'],
        suspected: { assessment: null, confidence: 'none', basis: 'storage error' },
        action: { taken: 'unknown', detail: 'Incidents recorded before this point may be missing from the active store.' },
        unresolved: ['Whether the unreadable store was corrupted by a crash, disk error or an outside edit.'],
        source: { adapter: 'incident-store', ref: 'load' },
      });
    }
  }
  const seen = new Set(doc.seen);
  let windowStart = now(), windowNew = 0;

  function prune() {
    const cutoff = now() - o.maxAgeMs;
    const before = doc.incidents.length;
    doc.incidents = doc.incidents.filter((i) => Date.parse(i.last_seen) >= cutoff);
    doc.incidents.sort((a, b) => Date.parse(a.last_seen) - Date.parse(b.last_seen));
    if (doc.incidents.length > o.maxCount) doc.incidents = doc.incidents.slice(-o.maxCount);
    while (doc.incidents.length > 1 && Buffer.byteLength(JSON.stringify(doc)) > o.maxBytes) doc.incidents.shift();
    doc.pruned_total += before - doc.incidents.length;
    if (doc.seen.length > o.maxSeen) { doc.seen = doc.seen.slice(-o.maxSeen); seen.clear(); for (const k of doc.seen) seen.add(k); }
  }

  function persist() {
    try {
      const free = io.freeBytes(dir);
      if (free < o.minFreeBytes) throw Object.assign(new Error(`free space ${free} below ${o.minFreeBytes}`), { code: 'ENOSPC-RESERVE' });
      prune();
      io.writeFile(file, JSON.stringify(doc));
      if (doc.degraded) {
        // Writing works again (the write above succeeded): record the gap, then clear it.
        const d = doc.degraded;
        doc.degraded = null;
        insert(normalizeIncident({
          kind: 'telemetry-degraded', component: 'incident store', observed_at: d.since,
          summary: `Incident recording was degraded (${d.code}); ${d.failed_writes} write(s) failed between ${d.since} and ${iso()}.`,
          observed: [`Write error code: ${d.code}`, `Failed writes: ${d.failed_writes}`],
          suspected: { assessment: null, confidence: 'none', basis: 'storage condition, not an attack indicator' },
          action: { taken: 'unknown', detail: 'Incidents were kept in memory during the gap; any lost across a restart are not recoverable.' },
          unresolved: ['Events during the degraded window survive only if the process did not restart.'],
          source: { adapter: 'incident-store', ref: 'degraded' },
        }, { now: iso() }));
        prune();
        try { io.writeFile(file, JSON.stringify(doc)); } catch { /* the gap incident stays in memory; next write retries */ }
      }
      return true;
    } catch (e) {
      // Fail safe: protection never crashes because incident recording failed.
      if (!doc.degraded) doc.degraded = { since: iso(), code: String(e.code || 'EWRITE').slice(0, 40), failed_writes: 0 };
      doc.degraded.failed_writes++;
      return false;
    }
  }

  function insert(inc) { doc.incidents.push(inc); }

  function flushSuppressed() {
    const s = doc.suppressed;
    if (!s || !s.count) return null;
    doc.suppressed = null;
    const inc = normalizeIncident({
      kind: 'events-suppressed', component: 'incident store', observed_at: s.since,
      summary: `${s.count} events suppressed (log-flood limit of ${o.rateMax} new incidents per ${Math.round(o.rateWindowMs / 1000)}s).`,
      observed: [`${s.count} events were not recorded individually between ${s.since} and ${s.until}.`,
        `Kinds: ${Object.entries(s.kinds).map(([k, n]) => `${k}=${n}`).join(', ')}`],
      suspected: { assessment: 'A burst this large can be a flood intended to bury other events, or a noisy fault.', confidence: 'low', basis: 'volume only' },
      action: { taken: 'unknown', detail: 'Suppressed events were counted, not individually recorded; the source logs still hold them.' },
      evidence: [{ type: 'count', value: s.count }],
      unresolved: ['What the individual suppressed events were; consult the source logs named in other incidents.'],
      source: { adapter: 'incident-store', ref: 'flood' },
    }, { now: iso() });
    inc.last_seen = s.until;
    insert(inc);
    persist();
    return inc;
  }

  function rateAllows(kind) {
    const t = now();
    if (t - windowStart >= o.rateWindowMs) {
      windowStart = t; windowNew = 0;
      if (doc.suppressed?.count) flushSuppressed();
    }
    if (windowNew < o.rateMax) { windowNew++; return true; }
    const s = doc.suppressed || (doc.suppressed = { count: 0, since: iso(t), until: iso(t), kinds: {} });
    s.count++; s.until = iso(t); s.kinds[kind] = (s.kinds[kind] || 0) + 1;
    return false;
  }

  /**
   * Record a candidate from an adapter. Never throws for runtime conditions.
   * candidate.sourceKey (optional): unique id of the source record, for idempotent re-collection.
   */
  function record(candidate) {
    try {
      if (candidate.sourceKey) {
        if (seen.has(candidate.sourceKey)) return { status: 'seen' };
        seen.add(candidate.sourceKey); doc.seen.push(candidate.sourceKey);
      }
      const inc = normalizeIncident(candidate, { now: iso() });
      const t = Date.parse(inc.first_seen);
      for (let i = doc.incidents.length - 1; i >= 0; i--) {
        const e = doc.incidents[i];
        if (e.dedup_key !== inc.dedup_key) continue;
        if (Math.abs(t - Date.parse(e.last_seen)) <= o.dedupWindowMs) {
          e.count += 1;
          if (t > Date.parse(e.last_seen)) e.last_seen = inc.first_seen;
          if (t < Date.parse(e.first_seen)) e.first_seen = inc.first_seen;
          for (const ev of inc.evidence) if (e.evidence.length < 24 && !e.evidence.some((x) => x.type === ev.type && x.value === ev.value)) e.evidence.push(ev);
          const ok = persist();
          return { status: ok ? 'deduplicated' : 'degraded', incident: e };
        }
        break;
      }
      if (!rateAllows(inc.kind)) return { status: 'suppressed' };
      insert(inc);
      const ok = persist();
      return { status: ok ? 'recorded' : 'degraded', incident: inc };
    } catch (e) {
      if (!doc.degraded) doc.degraded = { since: iso(), code: 'EINTERNAL', failed_writes: 0 };
      doc.degraded.failed_writes++;
      return { status: 'degraded', error: String(e.message).slice(0, 200) };
    }
  }

  for (const n of pendingNotes) record(n);
  pendingNotes = [];

  return Object.freeze({
    dir, file, record, flushSuppressed,
    list: ({ limit = 100 } = {}) => doc.incidents.slice().sort((a, b) => Date.parse(b.last_seen) - Date.parse(a.last_seen)).slice(0, Math.max(1, Math.min(500, limit))),
    get: (id) => doc.incidents.find((i) => i.id === id) || null,
    state: () => ({ count: doc.incidents.length, degraded: doc.degraded ? { ...doc.degraded } : null, suppressed_pending: doc.suppressed?.count || 0, pruned_total: doc.pruned_total, limits: { maxCount: o.maxCount, maxAgeMs: o.maxAgeMs, maxBytes: o.maxBytes } }),
  });
}
