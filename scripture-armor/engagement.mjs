// Scripture Armor — the Engagement record (engagement-layer order 1, 2026-11-19).
//
// One object per engagement: client, the signed authorization on file, target
// list, test window, exclusions, standing. EVERY run binds to an engagement.
// A run with no engagement, an expired/unopened window, a missing authorization,
// or an out-of-scope / excluded target REFUSES, fail-closed — the roster never
// runs outside an authorized, in-window, in-scope engagement.
//
// Two standings:
//   own-system           — the client attests the targets are their own systems.
//   written-authorization — a client's written authorization is on file (ref +
//                           signatory + signedAt); hands-on remediation needs it.
//
// Two engagement types:
//   standard — targets are a fixed list; a run target must match the list.
//   bounty   — "link-in-is-scope": a link the client submits IS the scope grant
//              for that link (still subject to exclusions). The bounty lane.
//
// Every record ships BOTH drill-down layers (plain English + technical) per the
// records spec. Findings/outcomes elsewhere speak PROVEN / SHIELDED / SURFACE.

export const STANDING = Object.freeze({ OWN: 'own-system', WRITTEN: 'written-authorization' });
export const ENGAGEMENT_TYPE = Object.freeze({ STANDARD: 'standard', BOUNTY: 'bounty' });
export const ENGAGEMENT_SCHEMA = 'scripture-armor.engagement/1';

// Refusal reasons (stable codes; fail-closed). Anything unexpected -> 'refused'.
export const REFUSE = Object.freeze({
  NO_ENGAGEMENT: 'no-engagement', NOT_OPEN: 'window-not-open', EXPIRED: 'window-expired',
  NO_AUTH: 'no-authorization', OUT_OF_SCOPE: 'out-of-scope', EXCLUDED: 'excluded', MALFORMED: 'malformed-target',
});

function lc(s) { return String(s == null ? '' : s).trim().toLowerCase(); }
// Extract a comparable host from a url/host/domain/link value. Returns null if unparseable.
function hostOf(value) {
  const v = lc(value);
  if (!v) return null;
  if (/^[a-z][a-z0-9+.-]*:\/\//.test(v)) { try { return lc(new URL(v).hostname) || null; } catch { return null; } }
  // bare host/domain: strip any path/port a caller slipped in
  const h = v.replace(/^\/+/, '').split('/')[0].split(':')[0];
  return /^[a-z0-9.-]+$/.test(h) ? h : null;
}
// Does a candidate host fall under a scope/exclusion host (exact or subdomain)?
function hostUnder(candidate, scope) {
  if (!candidate || !scope) return false;
  return candidate === scope || candidate.endsWith('.' + scope);
}

function validAuthorization(a) {
  if (!a || typeof a !== 'object') return false;
  if (a.standing === STANDING.OWN) return true; // ownership attestation
  if (a.standing === STANDING.WRITTEN) return Boolean(a.ref && a.signatory && Number.isFinite(Number(a.signedAt)));
  return false;
}

/**
 * Create an engagement. Validates shape; throws on an unusable record so a bad
 * engagement can never be bound to a run.
 */
export function createEngagement(input = {}) {
  const now = Math.floor(Date.now() / 1000);
  const type = input.type === ENGAGEMENT_TYPE.BOUNTY ? ENGAGEMENT_TYPE.BOUNTY : ENGAGEMENT_TYPE.STANDARD;
  const authorization = input.authorization || {};
  if (!validAuthorization(authorization)) throw new Error('engagement refused: a valid authorization is required (own-system, or written with ref+signatory+signedAt)');
  const window = input.window || {};
  const start = Number(window.start), end = Number(window.end);
  if (!Number.isFinite(start) || !Number.isFinite(end) || end <= start) throw new Error('engagement refused: a test window {start,end} (end>start, unix seconds) is required');
  const targets = Array.isArray(input.targets) ? input.targets.map((t) => (typeof t === 'string' ? { kind: 'host', value: t } : t)).filter((t) => t && t.value) : [];
  if (type === ENGAGEMENT_TYPE.STANDARD && !targets.length) throw new Error('engagement refused: a standard engagement needs at least one target');
  const exclusions = (Array.isArray(input.exclusions) ? input.exclusions : []).map((e) => (typeof e === 'string' ? { value: e } : e)).filter((e) => e && e.value);
  return Object.freeze({
    schema: ENGAGEMENT_SCHEMA,
    id: input.id || ('eng-' + now.toString(36) + '-' + Math.random().toString(36).slice(2, 8)),
    client: String(input.client || '').slice(0, 200),
    authorization: Object.freeze({ standing: authorization.standing, ref: authorization.ref || null, signatory: authorization.signatory || null, signedAt: authorization.signedAt != null ? Number(authorization.signedAt) : null }),
    type, targets: Object.freeze(targets.map((t) => Object.freeze({ kind: t.kind || 'host', value: t.value }))),
    window: Object.freeze({ start, end }),
    exclusions: Object.freeze(exclusions.map((e) => Object.freeze({ value: e.value, reason: e.reason || 'fragile/out-of-scope' }))),
    contacts: Object.freeze(Array.isArray(input.contacts) ? input.contacts.slice(0, 10) : []),
    createdAt: input.createdAt != null ? Number(input.createdAt) : now,
  });
}

/**
 * Decide whether a run against `target` is authorized under `engagement` at
 * time `now`. Returns { ok:true, engagement, target, matched } or
 * { ok:false, refuse, reason }. NEVER throws — a thrown/ambiguous case is a
 * fail-closed refusal.
 */
export function authorizeRun(engagement, target, now = Math.floor(Date.now() / 1000)) {
  try {
    if (!engagement || engagement.schema !== ENGAGEMENT_SCHEMA) return { ok: false, refuse: REFUSE.NO_ENGAGEMENT, reason: 'no engagement is bound to this run' };
    if (!validAuthorization(engagement.authorization)) return { ok: false, refuse: REFUSE.NO_AUTH, reason: 'the engagement carries no valid authorization' };
    if (now < engagement.window.start) return { ok: false, refuse: REFUSE.NOT_OPEN, reason: 'the engagement test window has not opened yet' };
    if (now > engagement.window.end) return { ok: false, refuse: REFUSE.EXPIRED, reason: 'the engagement test window has expired' };
    const host = hostOf(target);
    if (!host) return { ok: false, refuse: REFUSE.MALFORMED, reason: 'the run target could not be parsed to a host' };
    for (const ex of engagement.exclusions) { const eh = hostOf(ex.value); if (eh && hostUnder(host, eh)) return { ok: false, refuse: REFUSE.EXCLUDED, reason: 'target is excluded (' + ex.reason + '): ' + ex.value }; }
    if (engagement.type === ENGAGEMENT_TYPE.BOUNTY) {
      // link-in-is-scope: the submitted link IS the scope grant (exclusions still apply, checked above).
      return { ok: true, engagement, target, matched: { kind: 'bounty-link', value: target } };
    }
    for (const t of engagement.targets) { const th = hostOf(t.value); if (th && hostUnder(host, th)) return { ok: true, engagement, target, matched: t }; }
    return { ok: false, refuse: REFUSE.OUT_OF_SCOPE, reason: 'target is not in the engagement target list' };
  } catch {
    return { ok: false, refuse: 'refused', reason: 'engagement authorization failed closed' };
  }
}

/**
 * Bind a run to an engagement or REFUSE fail-closed. Throws on refusal with a
 * stable `.refuse` code so the roster cannot proceed outside an authorized run.
 */
export function requireEngagementForRun(engagement, target, now = Math.floor(Date.now() / 1000)) {
  const d = authorizeRun(engagement, target, now);
  if (!d.ok) throw Object.assign(new Error('RUN REFUSED (' + d.refuse + '): ' + d.reason), { refuse: d.refuse, reason: d.reason });
  return d.engagement;
}

/** The two-layer record (plain English + technical) per the records spec. */
export function engagementRecord(engagement) {
  const standingPlain = engagement.authorization.standing === STANDING.OWN
    ? 'The client confirmed these are their own systems.'
    : 'A signed written authorization from the client is on file.';
  const when = (t) => new Date(t * 1000).toISOString();
  const scopePlain = engagement.type === ENGAGEMENT_TYPE.BOUNTY
    ? 'Bounty: any link the client submits is in scope (minus the exclusions).'
    : engagement.targets.length + ' target(s) are in scope; anything else is refused.';
  return {
    plain: [
      'Engagement for ' + (engagement.client || 'an unnamed client') + '.',
      standingPlain,
      scopePlain,
      'Testing is allowed only between ' + when(engagement.window.start) + ' and ' + when(engagement.window.end) + '.',
      engagement.exclusions.length ? engagement.exclusions.length + ' thing(s) are explicitly off-limits.' : 'No exclusions set.',
    ].join(' '),
    technical: {
      schema: engagement.schema, id: engagement.id, type: engagement.type,
      authorization: engagement.authorization, window: engagement.window,
      targets: engagement.targets, exclusions: engagement.exclusions,
      contacts: engagement.contacts, createdAt: engagement.createdAt,
    },
  };
}

/** A tiny registry so runs resolve an engagement by id (fail-closed on miss). */
export function createEngagementRegistry(initial = []) {
  const map = new Map();
  for (const e of initial) { const eng = e && e.schema === ENGAGEMENT_SCHEMA ? e : createEngagement(e); map.set(eng.id, eng); }
  return Object.freeze({
    add(input) { const e = input && input.schema === ENGAGEMENT_SCHEMA ? input : createEngagement(input); map.set(e.id, e); return e; },
    get(id) { return map.get(id) || null; },
    list() { return [...map.values()]; },
    authorize(id, target, now) { return authorizeRun(map.get(id) || null, target, now); },
    toJSON() { return [...map.values()]; },
  });
}
