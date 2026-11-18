// Source adapters: map telemetry Armor ALREADY records onto incident
// candidates. Nothing here adds a monitor, hooks a hot path, or changes what
// any lane does; adapters are pure mappings, and the collector only READS the
// existing stores (bounded, no-follow, owner-checked).
//
// Reused sources (read-only):
//   vaultd testimony log  <identityDir>/vaultd.log        (HMAC-chained, vaultd.mjs log())
//   sealed log history    <identityDir>/log-segments/*.scripture (earlier vaultd.log segments, sealed by vaultd at
//                         start as v4 packages to this identity — e.g. the 1.2.3 log after an upgrade; opened
//                         read-only here, frame + sender + commitment verified before a record is used)
//   vault binding         <identityDir>/vault-binding.json   (F-4 binding + its incident list; tag/signature verified)
//   attempts feed         <identityDir>/attempts.json     (shield-attempts.mjs)
//   shield ledger         <identityDir>/shield-corpus/records.jsonl (shield-ledger.mjs)
//   dashboard feed        <identityDir>/dashboard-feed.jsonl (protection-feed.mjs)
//   firewall status view  <identityDir>/firewall/firewall-status.json (firewall/status-view.mjs)
//   LB audit chain        <identityDir>/littlebrother-audit.jsonl (littlebrother/lib/audit-log.mjs)
//   native beacons        beacons.jsonl written by recordBeacon() (engine side; path supplied by caller)
// In-memory signals that are not persisted anywhere today (policy-store
// restore() results, vault anchor open errors, LB engine events, scope-proxy
// decisions, sandbox-review errors, analysis-runtime integrity errors) have
// pure adapters below; a caller that holds the object can record it.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { attemptFamily, attemptNature } from '../shield-attempts.mjs';
import { readLedger, verifyChain, ledgerPath } from '../shield-ledger.mjs';
import { readProtectionFeed } from '../protection-feed.mjs';
import { verifyEntries as verifyLbAuditEntries } from '../littlebrother/lib/audit-log.mjs';
import { loadIdentity, macEqualHex, parseScriptureFile, verifyFrame, unsealFileKey, armorDecode, openSealedFile, commitFor } from '../armor.mjs';
import { readBindingFile, bindingTagKey, bindingPath } from '../vault/owner-approval.mjs';
import { sha256Hex } from './model.mjs';

const short = (v, n = 12) => (v == null ? 'unknown' : String(v).slice(0, n) + (String(v).length > n ? '…' : ''));

// ---------------------------------------------------------------------------
// vaultd beacons / refusals
// ---------------------------------------------------------------------------
const TAMPER_HIGH = new Set(['bad-frame-signature']);
const BENIGN_LIKELY = {
  superseded: 'The registry shows the package was re-sealed by its owner; presenting the older copy is the expected result of re-sealing.',
  expired: 'The package is past its stamped expiry; stale copies are common and are not by themselves an attack.',
};
function beaconAssessment(rc) {
  const fam = attemptFamily(rc);
  if (BENIGN_LIKELY[rc]) return { assessment: 'Most likely benign (stale copy).', confidence: 'low', false_positive: true, basis: BENIGN_LIKELY[rc] };
  if (fam === 'tamper-evidence') return {
    assessment: rc === 'bad-frame-signature' ? 'Possible forged package (signature does not verify).' : 'Possible altered package or misbehaving sender.',
    confidence: TAMPER_HIGH.has(rc) ? 'high' : 'medium', false_positive: null,
    basis: `reason class ${rc} is a tamper-evidence class; corruption in transit can produce the same signal`,
  };
  if (fam === 'replay') return { assessment: 'Possible replay of a package whose one-shot return was already used or claimed.', confidence: rc === 'replay-consumed' ? 'medium' : 'low', false_positive: null, basis: 'the same package presented again; a user retrying an open produces the same signal' };
  if (fam === 'revoked') return { assessment: 'Use of a revoked sender identity.', confidence: 'medium', false_positive: null, basis: 'sender revocation is in force' };
  if (fam === 'never-issued') return { assessment: 'A package this daemon has no issuance record for.', confidence: 'low', false_positive: null, basis: 'also produced by registry desync or a package from another copy' };
  if (fam === 'recipient-mismatch') return { assessment: 'Package not sealed to this copy (misdelivery or probing).', confidence: 'low', false_positive: null, basis: 'misdelivery is the common cause' };
  if (fam === 'policy-hold' || fam === 'anomaly-held' || fam === 'store-integrity') return { assessment: null, confidence: 'none', false_positive: null, basis: 'a standing hold refused the presentation; the hold itself is the earlier incident' };
  return { assessment: null, confidence: 'low', false_positive: null, basis: `reason class ${rc}` };
}
function beaconKind(rc) {
  const fam = attemptFamily(rc);
  if (rc === 'airlock-scan') return 'scanner-finding';
  return fam === 'tamper-evidence' || fam === 'store-integrity' ? 'integrity-mismatch' : 'vault-denial';
}

export function fromVaultdLogRecord(rec, ref = '') {
  if (!rec || typeof rec !== 'object') return null;
  const at = rec.ts;
  const src = { adapter: 'vaultd-log', ref };
  if (rec.event === 'beacon' && typeof rec.reason_class === 'string') {
    const rc = rec.reason_class;
    const quarantined = rc === 'airlock-scan';
    return {
      kind: beaconKind(rc), component: quarantined ? 'airlock (vaultd)' : 'vaultd return gate', observed_at: at, source: src,
      summary: attemptNature(rc, { canary: rec.canary }),
      observed: [`vaultd refused a presentation with reason class "${rc}" (family ${attemptFamily(rc)}).`,
        rec.presented_path ? 'The presented file path is listed under evidence.' : null,
        quarantined ? 'The airlock crossing was quarantined by its scan.' : 'The daemon answered the presenter with a refusal (ok:false); nothing was opened.'].filter(Boolean),
      suspected: beaconAssessment(rc),
      action: quarantined ? { taken: 'quarantined', detail: 'airlock crossing held by its critical scan verdict' } : { taken: 'blocked', detail: 'presentation refused at the vaultd return gate' },
      evidence: [{ type: 'canary', value: rec.canary }, { type: 'sha256', value: rec.sha256 }, { type: 'reason', value: rc }, { type: 'path', value: rec.presented_path }, { type: 'session', value: rec.session }],
      unresolved: ['Who presented the package (the local socket does not identify the process).'],
      dedup: `beacon:${rc}:${rec.canary ?? rec.sha256 ?? ''}`,
    };
  }
  if (rec.event === 'store-integrity' && /^failed/.test(String(rec.result))) return {
    kind: 'integrity-mismatch', component: 'vaultd registry.json', observed_at: at, source: src,
    summary: 'The issued-package registry failed its HMAC integrity check.',
    observed: ['registry.json HMAC did not match on load.', 'vaultd stops trusting registry entries for opening until the store is repaired.'],
    suspected: { assessment: 'The registry was altered outside Armor, or was damaged.', confidence: 'medium', false_positive: null, basis: 'HMAC keyed from this identity; a crash mid-write can also cause it' },
    action: { taken: 'blocked', detail: 'registry entries refused for opening until repaired' },
    evidence: [{ type: 'path', value: 'registry.json' }],
    unresolved: ['What changed in registry.json and who changed it.'], dedup: 'store-integrity:registry',
  };
  if (rec.event === 'incident' && rec.kind === 'airlock-handoff-mismatch') return {
    kind: 'integrity-mismatch', component: 'airlock hand-off', observed_at: at, source: src,
    summary: 'Staged airlock bytes did not match the hash/size the airlock reported.',
    observed: ['vaultd re-hashed staged bytes; hash or size differed from the airlock message.', 'vaultd told the airlock to drop the crossing.'],
    suspected: { assessment: 'Possible tampering with the staging area between hand-off and read.', confidence: 'medium', false_positive: null, basis: 'a concurrent writer or disk error produces the same signal' },
    action: { taken: 'blocked', detail: 'crossing dropped' },
    evidence: [{ type: 'session', value: rec.session }], unresolved: ['What wrote to the staging file.'], dedup: `handoff:${rec.session}`,
  };
  if (rec.event === 'incident' && (rec.kind === 'airlock-fault' || rec.kind === 'airlock-no-control')) return {
    kind: 'airlock-fault', component: 'airlock session', observed_at: at, source: src,
    summary: rec.kind === 'airlock-fault' ? 'An airlock session process exited unexpectedly.' : 'An airlock session never opened its control channel.',
    observed: [rec.kind === 'airlock-fault' ? `Exit code ${rec.code ?? 'none'}, signal ${rec.signal ?? 'none'}.` : 'Control socket did not appear within the retry budget.', 'The session was closed by vaultd.'],
    suspected: { assessment: null, confidence: 'none', false_positive: null, basis: 'operational fault; no attack indicator' },
    action: { taken: 'unknown', detail: 'session closed; crossings in flight at the time are not individually accounted here' },
    evidence: [{ type: 'session', value: rec.session }], unresolved: ['Why the session process ended.'], dedup: `airlock-fault:${rec.kind}`,
  };
  if (rec.event === 'incident' && VAULT_BINDING_KINDS[rec.kind]) {
    return fromVaultBindingIncident({ kind: rec.kind, at: rec.ts, detail: rec.detail }, { adapter: 'vaultd-log', ref });
  }
  if (rec.event === 'incident' && rec.kind === 'vault-identity-incident-open') return {
    kind: 'vault-denial', component: BINDING_COMPONENT, observed_at: at, source: src,
    summary: `vaultd started with ${Number(rec.count) || 1} unresolved vault identity incident(s); docks refused until the owner re-confirms.`,
    observed: [`First unresolved incident: ${String(rec.first ?? 'unknown').slice(0, 60)} at ${String(rec.at ?? 'unknown').slice(0, 40)}.`, 'Vault-bound docks are refused while it stays open.'],
    suspected: { assessment: null, confidence: 'none', false_positive: null, basis: 'restatement of an earlier binding incident at daemon start' },
    action: { taken: 'blocked', detail: 'docks refused until the owner re-confirms the binding (vaultd.mjs vault-bind)' },
    evidence: [{ type: 'reason', value: rec.first }, { type: 'count', value: rec.count }],
    unresolved: ['Whether the owner has reviewed the original incident.'], dedup: `vault-binding-open:${rec.first}:${rec.at}`,
  };
  if (rec.event === 'promotion-refused') return {
    kind: 'scanner-finding', component: 'activation cell promotion', observed_at: at, source: src,
    summary: rec.rule === 'exact-sample-hash' ? 'Activation output matched a listed bad sample hash; promotion refused.' : 'Activation output scanned critical; promotion refused.',
    observed: [`Scan verdict ${rec.verdict}; rule ${rec.rule}.`, 'The output was not promoted out of the cell.'],
    suspected: { assessment: 'The activated program produced content matching malicious patterns.', confidence: rec.rule === 'exact-sample-hash' ? 'high' : 'medium', false_positive: null, basis: rec.rule === 'exact-sample-hash' ? 'exact hash match against owner list' : 'static scan rules (pattern-based; false positives possible)' },
    action: { taken: 'blocked', detail: 'promotion refused' },
    evidence: [{ type: 'id', value: rec.activation }, { type: 'canary', value: rec.canary }, { type: 'sha256', value: rec.digest }, { type: 'rule', value: rec.rule }],
    unresolved: ['Whether the program is malicious or the scan rule over-matched.'], dedup: `promotion:${rec.canary}:${rec.rule}`,
  };
  if (rec.event === 'egress-frame-refused' || rec.event === 'egress-drop') return {
    kind: 'sandbox-violation', component: 'activation cell egress', observed_at: at, source: src,
    summary: `An activated program's output frame was refused (${rec.reason ?? 'unspecified'}).`,
    observed: [`Event ${rec.event}, reason ${rec.reason ?? 'unspecified'}.`, 'The frame did not leave the cell.'],
    suspected: { assessment: 'Malformed or unauthorised output from the activated program.', confidence: 'low', false_positive: null, basis: 'buggy programs produce the same refusals' },
    action: { taken: 'blocked', detail: 'frame dropped at the cell boundary' },
    evidence: [{ type: 'id', value: rec.activation }], unresolved: ['Whether the program attempted to reach an unauthorised destination deliberately.'],
    dedup: `egress:${rec.activation}:${rec.reason}`,
  };
  if (typeof rec.result === 'string' && /^refused: /.test(rec.result) && REFUSAL_EVENTS.has(rec.event)) return fromVaultdRefusal(rec, src);
  if (rec.event === 'cell-destroy-unconfirmed') return {
    kind: 'sandbox-cleanup-unverified', component: 'activation cell', observed_at: at, source: src,
    summary: 'Destruction of an activation staging area could not be confirmed.',
    observed: ['vaultd could not confirm the staging directory was destroyed.'],
    suspected: { assessment: null, confidence: 'none', false_positive: null, basis: 'cleanup condition' },
    action: { taken: 'unknown', detail: 'staging removal not verified' },
    evidence: [{ type: 'id', value: rec.activation }, { type: 'canary', value: rec.canary }],
    unresolved: ['Whether staging contents remain on disk.'], dedup: `cell-destroy:${rec.activation}`,
  };
  return null;
}

// ---------------------------------------------------------------------------
// vaultd refusals that are logged as `{event, result: 'refused: <reason>'}` rather than as beacons (2026-11-17,
// OroSolu demo gap: these were in vaultd.log all along but never became incidents). A refusal that vaultd ALSO
// beacons (bad-frame-signature) or records as its own event (store-integrity) is skipped here so it is not
// counted twice; purely operational ends (the requester hung up) are not incidents.
// NOT covered, because vaultd does not log them: owner-gate refusals (an owner command on the requester socket, a
// missing/wrong owner token). Logging those is a change to vaultd's approval path, which this layer does not make.
// ---------------------------------------------------------------------------
const REFUSAL_EVENTS = new Set(['unwrap', 'activate', 'verify-open', 'approve', 'dock', 'connection', 'recovery', 'register', 'owner-act']);
const REFUSAL_SKIP = new Set(['bad-frame-signature', 'store-integrity', 'requester-disconnected']);
function refusalReason(result) {
  return String(result).slice('refused: '.length).split(/[:(]| — /)[0].trim().slice(0, 80) || 'unspecified';
}
export function fromVaultdRefusal(rec, src = { adapter: 'vaultd-log', ref: '' }) {
  const reason = refusalReason(rec.result);
  if (REFUSAL_SKIP.has(reason)) return null;
  const ev = rec.event;
  const replay = rec.registry_status === 'replay-consumed';
  const table = {
    'approval-timeout': ['vault-denial', { assessment: 'A release request was never approved by the owner; nothing was released.', confidence: 'low', basis: 'an owner who simply did not approve a legitimate request produces the same record' }],
    'no-matching-pending-request': ['vault-denial', { assessment: 'An approval arrived for no pending request (stale or double approval, or probing of the owner channel).', confidence: 'low', basis: 'a double click or an approval after the window closed produce the same record' }],
    'claim-not-held': ['vault-denial', { assessment: replay ? 'Approval for a package whose one-shot return was already consumed (replay).' : 'Approval for a pending that no longer holds the registry claim.', confidence: replay ? 'medium' : 'low', basis: `registry status ${rec.registry_status ?? 'unknown'}` }],
    'dual-confirm-mismatch': ['integrity-mismatch', { assessment: 'The second (dual) approval did not match the first.', confidence: 'medium', basis: 'a confirmation for a different request; an owner mistake produces the same record' }],
    'recipient-mismatch': ['vault-denial', { assessment: 'A package not sealed to this copy (misdelivery or probing).', confidence: 'low', basis: 'misdelivery is the common cause' }],
    'recipient-kem-mismatch': ['vault-denial', { assessment: 'A package not KEM-sealed to this copy (misdelivery or probing).', confidence: 'low', basis: 'misdelivery is the common cause' }],
    'armor-corrupt': ['integrity-mismatch', { assessment: 'The package body did not decode (altered or damaged).', confidence: 'medium', basis: 'transfer corruption produces the same record' }],
    expired: ['vault-denial', { assessment: 'Most likely benign (stale package).', confidence: 'low', false_positive: true, basis: 'past its stamped expiry' }],
    'invalid-frame': ['vault-denial', { assessment: 'A malformed frame on a daemon socket.', confidence: 'low', basis: 'a buggy client produces the same record' }],
    'register-revoked': ['vault-denial', { assessment: 'A registration from a revoked sender.', confidence: 'medium', basis: 'sender revocation is in force' }],
    // F-4/C2 (2026-11-18): owner acts need a passphrase-backed owner signature; a token-only or forged attempt is refused.
    'owner-act-refused': ['vault-denial', { assessment: 'An owner act without a valid passphrase-backed owner signature (for example a stolen owner token used by another local process).', confidence: 'medium', basis: 'an owner using an outdated client, or an act attempted before a vault is bound, produces the same record' }],
  };
  const [kind, sus] = table[reason] || [ev === 'dock' ? 'airlock-denial' : 'vault-denial',
    /^(?:quarantined|anomaly-hold|reseal-overdue|estate-stale|stale terms)/.test(reason)
      ? { assessment: null, confidence: 'none', basis: 'a standing hold or policy refused it; the hold itself is the earlier record' }
      : /owner|signature|forg|mismatch/i.test(reason)
        ? { assessment: 'An owner approval or signature that did not verify.', confidence: 'medium', basis: `vaultd reason "${reason}"` }
        : { assessment: null, confidence: 'low', basis: `vaultd reason "${reason}"` }];
  const component = ev === 'approve' ? 'vaultd owner approval' : ev === 'owner-act' ? `vaultd owner act (${String(rec.act ?? 'unknown').slice(0, 40)})` : ev === 'dock' ? 'airlock dock (vaultd)' : ev === 'connection' ? 'vaultd socket' : 'vaultd return gate';
  return {
    kind, component, observed_at: rec.ts, source: src,
    summary: `vaultd refused ${ev === 'approve' ? 'an approval' : ev === 'owner-act' ? `an owner act (${String(rec.act ?? 'unknown').slice(0, 40)})` : ev === 'connection' ? 'a connection' : `a ${ev} request`} (${reason}).`,
    observed: [`vaultd.log: event ${ev}, result "refused: ${reason}".`, rec.file || rec.presented_path ? 'The presented file path is listed under evidence.' : null,
      'The daemon answered with a refusal; nothing was released for this request.'].filter(Boolean),
    suspected: { assessment: sus.assessment ?? null, confidence: sus.confidence, false_positive: sus.false_positive ?? null, basis: sus.basis },
    action: { taken: 'blocked', detail: `refused by vaultd (${ev})` },
    evidence: [{ type: 'reason', value: reason }, { type: 'canary', value: rec.canary }, { type: 'sha256', value: rec.sha256 }, { type: 'id', value: rec.id }, { type: 'path', value: rec.file ?? rec.presented_path }],
    unresolved: ['Which local process made the request (the socket does not identify it).'],
    dedup: `refusal:${ev}:${reason}:${rec.canary ?? rec.id ?? rec.profile ?? ''}`,
  };
}

// ---------------------------------------------------------------------------
// v5 vault refusal journal (<vault dir>/refusals.jsonl, written best-effort by vault/vault.mjs): wrong passphrase /
// recovery words at unlock, a release or other act presented with a grant this session never issued or already
// used (forged or replayed), a grant for another requester / purpose / entry, an expired grant. The journal is NOT
// authenticated (a wrong-passphrase attempt has no key to MAC with): any same-user process can append to or erase
// it, and an attacker who copies the vault files and guesses offline leaves no record at all. These are facts about
// what the vault library refused when it was asked through the library, nothing more. There is no lockout.
// ---------------------------------------------------------------------------
export const VAULT_REFUSAL_SCHEMA = 'scripture-armor.vault-refusal/1';
const VAULT_REFUSALS = {
  'unlock-failed': { what: 'An unlock with a wrong passphrase or wrong recovery words was refused.', assessment: 'Possible passphrase guessing.', confidence: 'low', basis: 'a mistyped passphrase produces the same record' },
  'authorization-failed': { what: 'A fresh authorization (grant) with a wrong passphrase was refused.', assessment: 'Possible passphrase guessing inside an unlocked session.', confidence: 'low', basis: 'a mistyped passphrase produces the same record' },
  'authorization-required': { what: 'An act was presented with a grant this session never issued or had already used; it was refused.', assessment: 'Forged or replayed grant.', confidence: 'medium', basis: 'grants are single-use and session-bound; a caller retrying with a spent grant produces the same record' },
  'authorization-mismatch': { what: 'A grant issued for a different requester, purpose or entry was presented; it was refused.', assessment: 'A grant used by the wrong requester (or for the wrong secret).', confidence: 'medium', basis: 'the requester name is asserted by the caller, so this shows a mismatch, not who the caller was' },
  'authorization-expired': { what: 'An expired grant was presented; it was refused.', assessment: null, confidence: 'low', basis: 'a slow owner produces the same record' },
  'purpose-not-allowed': { what: 'A release for a purpose the entry is not authorized for was refused.', assessment: 'A request outside the entry\'s declared purposes.', confidence: 'low', basis: 'a misconfigured caller produces the same record' },
};
const safeToken = (v) => (typeof v === 'string' && /^[A-Za-z0-9._:@/+=-]{1,120}$/.test(v) ? v : null);
export function fromVaultRefusal(r, ref = 'vault/refusals.jsonl') {
  if (!r || r.schema !== VAULT_REFUSAL_SCHEMA || !VAULT_REFUSALS[r.code]) return null;
  const m = VAULT_REFUSALS[r.code];
  const at = Number.isFinite(r.atMs) ? new Date(r.atMs).toISOString() : undefined;
  const who = [safeToken(r.entryId) && `entry ${r.entryId}`, safeToken(r.purpose) && `purpose ${r.purpose}`, safeToken(r.requester) && `requester "${r.requester}"`].filter(Boolean).join(', ');
  return {
    kind: 'vault-denial', component: 'v5 vault (local custody)', observed_at: at, source: { adapter: 'vault-refusals', ref },
    summary: `Vault refused: ${m.what.replace(/ (?:was|were) refused\.$|; it was refused\.$/, '.')}`.slice(0, 300),
    observed: [m.what, `Operation ${safeToken(r.op) ?? 'unknown'}${who ? ` (${who})` : ''}; refusal code ${r.code}.`, 'Nothing was unlocked or released by this request.',
      'Source: the vault refusal journal, which is not authenticated (any same-user process can write or erase it).'],
    suspected: { assessment: m.assessment, confidence: m.confidence, false_positive: null, basis: m.basis },
    action: { taken: 'blocked', detail: 'refused by the vault library (no lockout exists: repeated attempts are refused one by one)' },
    evidence: [{ type: 'reason', value: r.code }, { type: 'id', value: safeToken(r.entryId) }],
    unresolved: ['Which process asked (the library does not identify its caller).', 'Offline guessing against copied vault files leaves no record.'],
    dedup: `vault-refusal:${r.code}:${safeToken(r.op) ?? ''}:${safeToken(r.entryId) ?? ''}:${safeToken(r.requester) ?? sha256Hex(String(r.requester ?? '')).slice(0, 16)}`,
  };
}
const GUESS_WINDOW_MS = 10 * 60 * 1000;
const GUESS_THRESHOLD = 5;
/** N or more failed unlock/authorize attempts inside a 10-minute window → one summary incident. */
export function vaultGuessingIncident(records) {
  const fails = records.filter((r) => r && (r.code === 'unlock-failed' || r.code === 'authorization-failed') && Number.isFinite(r.atMs)).map((r) => r.atMs).sort((x, y) => x - y);
  let best = { n: 0, from: 0, to: 0 };
  for (let i = 0, j = 0; j < fails.length; j++) { while (fails[j] - fails[i] > GUESS_WINDOW_MS) i++; if (j - i + 1 > best.n) best = { n: j - i + 1, from: fails[i], to: fails[j] }; }
  if (best.n < GUESS_THRESHOLD) return null;
  return {
    kind: 'vault-denial', component: 'v5 vault (local custody)', observed_at: new Date(best.to).toISOString(), source: { adapter: 'vault-refusals', ref: 'window' },
    summary: `${best.n} wrong-passphrase attempts against the vault within 10 minutes.`,
    observed: [`${best.n} unlock/authorization refusals between ${new Date(best.from).toISOString()} and ${new Date(best.to).toISOString()}.`, 'Every attempt was refused; there is no lockout, so attempts are only refused one at a time.', 'Source: the vault refusal journal, which is not authenticated (any same-user process can write or erase it).'],
    suspected: { assessment: 'Passphrase guessing.', confidence: 'medium', false_positive: null, basis: `${GUESS_THRESHOLD}+ failures in ${GUESS_WINDOW_MS / 60000} minutes; repeated typos can produce it` },
    action: { taken: 'blocked', detail: 'each attempt refused by the vault library' },
    evidence: [{ type: 'count', value: best.n }, { type: 'reason', value: 'unlock-failed' }],
    unresolved: ['Which process made the attempts.', 'Whether the vault files were also copied for offline guessing (not observable).'],
    dedup: `vault-guessing:${best.from}`,
  };
}

// ---------------------------------------------------------------------------
// Vault identity binding (F-4): incidents vaultd records when the vault on disk is not the bound vault, the
// binding file does not verify, a re-bind to another vault is refused, or the owner replaced / recovered the
// vault (docks stay refused until the owner re-confirms with `vaultd.mjs vault-bind`). They are written to
// vaultd.log (event 'incident') AND kept in vault-binding.json; both map here, and fold by dedup key.
// ---------------------------------------------------------------------------
const VAULT_BINDING_KINDS = {
  'vault-identity-mismatch': {
    kind: 'integrity-mismatch', summary: 'The vault on disk is not the vault this identity is bound to (vault swapped or owner keys replaced).',
    suspected: { assessment: 'Vault swap or re-key outside the owner flow.', confidence: 'medium', false_positive: null, basis: 'pinned vault id / owner-key fingerprint differ from the vault on disk; restoring a different vault backup produces the same signal' },
  },
  'vault-missing': {
    kind: 'integrity-mismatch', summary: 'The bound vault is absent or unreadable.',
    suspected: { assessment: 'The vault was deleted, moved or damaged.', confidence: 'low', false_positive: null, basis: 'vault files missing at the pinned location; a disk or permission problem produces the same signal' },
  },
  'vault-binding-invalid': {
    kind: 'integrity-mismatch', summary: 'vault-binding.json does not verify (tag, signature or identity).',
    suspected: { assessment: 'The binding file was altered outside vaultd, or damaged.', confidence: 'medium', false_positive: null, basis: 'HMAC tag keyed from this identity + owner signature; a crash mid-write can also cause it' },
  },
  'vault-rebind-refused': {
    kind: 'integrity-mismatch', summary: 'The running vaultd refused to re-bind to a different vault.',
    suspected: { assessment: 'An attempt to re-pin the daemon to another vault while it runs.', confidence: 'medium', false_positive: null, basis: 'a running vaultd never re-pins; an owner replacing the vault deliberately does it with the daemon stopped' },
  },
  'vault-binding-replaced': {
    kind: 'vault-denial', summary: 'The vault binding was replaced offline (daemon stopped); docks stay refused until the owner re-confirms.',
    suspected: { assessment: 'Expected after a deliberate owner vault change; unexpected otherwise.', confidence: 'low', false_positive: null, basis: 'offline replacement needs the vault passphrase of the NEW vault and the identity store' },
  },
  'vault-recovered': {
    kind: 'vault-denial', summary: 'The vault was recovered from its recovery words; docks stay refused until the owner re-confirms the binding.',
    suspected: { assessment: 'Expected after an owner recovery (lost passphrase or device); unexpected otherwise.', confidence: 'low', false_positive: null, basis: 'recovery needs the recovery words' },
  },
};
const BINDING_COMPONENT = 'vaultd vault binding';
const hexIds = (s) => [...new Set(String(s ?? '').match(/\b[0-9a-f]{32}\b/g) || [])].slice(0, 4).map((v) => ({ type: 'id', value: v }));
/** One vault-binding incident ({kind, at, detail, resolvedAt?}) from vault-binding.json or a vaultd.log record. */
export function fromVaultBindingIncident(i, { adapter = 'vault-binding', ref = 'vault-binding.json' } = {}) {
  if (!i || typeof i.kind !== 'string') return null;
  const m = VAULT_BINDING_KINDS[i.kind];
  if (!m) return null;
  const detail = String(i.detail ?? '').slice(0, 300);
  return {
    kind: m.kind, component: BINDING_COMPONENT, observed_at: i.at, source: { adapter, ref },
    summary: m.summary,
    observed: [detail ? `vaultd: ${detail}.` : null,
      i.resolvedAt ? `The owner re-confirmed the binding at ${i.resolvedAt} (vaultd.mjs vault-bind).` : i.resolvedAt === null ? 'Not yet re-confirmed by the owner when this was read.' : null,
      'Vault-bound docks are refused while a vault identity incident is open.'].filter(Boolean),
    suspected: m.suspected,
    action: { taken: 'blocked', detail: 'docks refused until the owner re-confirms the binding with the vault passphrase (vaultd.mjs vault-bind)' },
    evidence: [{ type: 'reason', value: i.kind }, ...hexIds(detail)],
    unresolved: ['Who changed the vault or the binding, and when exactly (the binding records only what vaultd saw).'],
    dedup: `vault-binding:${i.kind}:${detail}`,
  };
}

export function fromAttempt(e) {
  if (!e || typeof e.reason_class !== 'string') return null;
  const c = fromVaultdLogRecord({ event: 'beacon', reason_class: e.reason_class, canary: e.canaryId, ts: e.at }, `attempts:${e.at}`);
  c.source = { adapter: 'attempts-feed', ref: `attempts.json@${e.at}` };
  c.observed.push(`The attempts feed counted ${e.count} presentation(s) of this class between ${e.at} and ${e.lastSeen}.`);
  c.evidence.push({ type: 'count', value: e.count });
  return c;
}

// Engine-side beacons (recordBeacon in lib/armor-native.mjs → beacons.jsonl).
export function fromNativeBeacon(rec) {
  if (!rec || rec.kind !== 'beacon' || typeof rec.event !== 'string') return null;
  const tamper = /unexpected-sender|signature|mismatch/.test(rec.event);
  return {
    kind: tamper ? 'integrity-mismatch' : 'vault-denial', component: 'armor-native inbound', observed_at: rec.at,
    source: { adapter: 'native-beacons', ref: rec.event },
    summary: `Inbound package refused before payload handling (${rec.event}).`,
    observed: [`Beacon event ${rec.event}.`, 'The package was refused before its payload was handled.'],
    suspected: rec.event === 'package-expired'
      ? { assessment: 'Most likely benign (stale package).', confidence: 'low', false_positive: true, basis: 'arrived after its stamped expiry' }
      : { assessment: tamper ? 'Package from an identity other than the pinned sender.' : 'Unexpected or replayed response.', confidence: tamper ? 'medium' : 'low', false_positive: null, basis: rec.event },
    action: { taken: 'blocked', detail: 'refused before payload handling' },
    evidence: [{ type: 'canary', value: rec.canary }, { type: 'fingerprint', value: rec.got_sign_fp }, { type: 'fingerprint', value: rec.expected_sign_fp }],
    unresolved: ['Where the package came from.'], dedup: `native:${rec.event}:${rec.canary ?? ''}`,
  };
}

// ---------------------------------------------------------------------------
// Shield ledger (scanner findings; chain integrity)
// ---------------------------------------------------------------------------
export function fromLedgerEntry(entry) {
  if (!entry || !['upload', 'repository', 'device', 'supply'].includes(entry.lane)) return null;
  const r = entry.record || {};
  const src = { adapter: 'shield-ledger', ref: `seq ${entry.seq}` };
  if (r.schema === GUARDED_INSTALL_SCHEMA) return fromGuardedInstall(r, entry);
  if (r.schema === 'scripture-armor.device-findings/1') {
    const n = Array.isArray(r.findings) ? r.findings.length : 0;
    if (!n) return null;
    return {
      kind: 'scanner-finding', component: 'device protection', observed_at: entry.ts, source: src,
      summary: `Device protection flagged ${n} file(s) for review.`,
      observed: [`${n} file(s) needed review (analysis reported a finding); counters ${JSON.stringify(r.counters || {})}.`, 'Device protection does not quarantine or remove automatically.'],
      suspected: { assessment: 'Files with risky or malicious patterns.', confidence: 'low', false_positive: null, basis: 'static analysis; false positives are possible' },
      action: { taken: 'allowed', detail: 'report only: flagged for review; nothing was quarantined or removed' },
      evidence: [...r.findings.slice(0, 12).map((f) => ({ type: 'path', value: f?.path })), { type: 'seq', value: entry.seq }],
      unresolved: ['Whether the flagged files were opened or run.'], dedup: `device:${sha256Hex(JSON.stringify(r.findings.map((f) => f?.path)))}`,
    };
  }
  if (r.format === 'scripture-armor-scan/1' || r.verdict) {
    if (!['critical', 'warn'].includes(r.verdict)) return null;
    const overridden = r.override != null;
    const rules = [...new Set((r.findings || []).filter((f) => f.severity === 'critical' || f.severity === 'high').map((f) => f.rule))].slice(0, 8);
    return {
      kind: 'scanner-finding', component: `scanner (${entry.lane} lane)`, observed_at: r.started || entry.ts, source: src,
      summary: `Scan verdict ${r.verdict} for a ${r.target_class || 'file'} target (${rules.length} rule(s) at high/critical).`,
      observed: [`Verdict ${r.verdict}; counts ${JSON.stringify(r.counts || {})}; analysis confidence ${r.analysis_confidence ?? 'unknown'}.`,
        Array.isArray(r.shortfalls) && r.shortfalls.length ? `The scan was incomplete (${r.shortfalls.length} shortfall(s)).` : null].filter(Boolean),
      suspected: overridden
        ? { assessment: 'Owner overrode this verdict.', confidence: 'low', false_positive: true, basis: 'an owner scan override is recorded for this record' }
        : { assessment: r.verdict === 'critical' ? 'Content matches malicious patterns.' : 'Content matches risky patterns.', confidence: r.verdict === 'critical' ? (r.analysis_confidence === 'high' ? 'high' : 'medium') : 'low', false_positive: null, basis: 'static pattern rules; false positives are possible' },
      action: { taken: 'allowed', detail: 'report only: the scan recorded findings; it did not block, quarantine or remove the target' },
      evidence: [{ type: 'sha256', value: r.target_sha256 }, ...rules.map((x) => ({ type: 'rule', value: x })), { type: 'seq', value: entry.seq }],
      versions: { scan_engine: r.engine?.version ?? null, rules: entry.rules_version ?? r.engine?.rules ?? null },
      unresolved: ['Whether the target was later opened or executed (not observable from the scan record).'],
      dedup: `scan:${r.target_sha256}:${r.verdict}`,
    };
  }
  if (r.schema === 'scripture-armor.file-review/1') {
    const level = r.risk?.level;
    if (!['critical', 'high', 'moderate'].includes(level)) return null;
    const docContext = r.disposition === 'review-needed';
    return {
      kind: 'scanner-finding', component: 'sandbox file review', observed_at: entry.ts, source: src,
      summary: `Sandboxed static review rated an uploaded file ${level} (disposition ${r.disposition}).`,
      observed: [`Danger rating ${level}; ${Array.isArray(r.findings) ? r.findings.length : 0} finding(s).`, 'The content was not executed; the sandbox workspace was destroyed.', 'The original file was not removed by the review.'],
      suspected: docContext
        ? { assessment: 'Pattern matches inside a document; often documentation or examples.', confidence: 'low', false_positive: null, basis: 'document-context review: matches do not prove harmful content' }
        : { assessment: 'The file contains risky or malicious patterns.', confidence: level === 'critical' ? 'medium' : 'low', false_positive: null, basis: r.risk?.basis || 'bounded static analysis' },
      action: { taken: 'allowed', detail: 'report only: the original file was left in place; only the sandbox copy was destroyed' },
      evidence: [{ type: 'sha256', value: r.contentSha256 }, { type: 'seq', value: entry.seq }],
      unresolved: ['Whether the original was later opened.'], dedup: `review:${r.contentSha256}`,
    };
  }
  return null;
}
// Guarded npm installs (guarded-install.mjs): every REFUSAL is an incident; an admitted install is not.
export const GUARDED_INSTALL_SCHEMA = 'scripture-armor.guarded-install/1';
export function fromGuardedInstall(r, entry = {}) {
  if (!r || r.schema !== GUARDED_INSTALL_SCHEMA || r.decision !== 'refused') return null;
  const integrity = /provenance|gate-record|integrity|sha/.test(String(r.reason));
  const rules = (Array.isArray(r.findings) ? r.findings : []).filter((f) => f && (f.severity === 'high' || f.severity === 'critical')).map((f) => f.rule).filter(Boolean);
  return {
    kind: integrity ? 'integrity-mismatch' : 'scanner-finding', component: 'guarded npm install', observed_at: r.at || entry.ts,
    source: { adapter: 'shield-ledger', ref: `seq ${entry.seq ?? '?'}` },
    summary: `Guarded install refused ${String(r.package?.name ?? 'a package').slice(0, 80)}@${String(r.package?.version ?? '?').slice(0, 40)} (${String(r.reason).slice(0, 80)}).`,
    observed: [`Refusal reason: ${String(r.reason).slice(0, 200)}.`, rules.length ? `High/critical scan rules: ${[...new Set(rules)].slice(0, 8).join(', ')}.` : null,
      'Nothing was installed into the project and no package script ran.'].filter(Boolean),
    suspected: integrity
      ? { assessment: 'The tarball is not the one that was pinned or gated (swapped or altered).', confidence: 'medium', false_positive: null, basis: 'digest comparison; a re-published or re-packed tarball produces the same mismatch' }
      : { assessment: 'The package contains risky or malicious patterns.', confidence: rules.includes('install-script-exec-network') ? 'medium' : 'low', false_positive: null, basis: 'static scan of the package contents; false positives are possible' },
    action: { taken: 'blocked', detail: 'install refused by guarded-install.mjs before npm ran' },
    evidence: [{ type: 'sha256', value: r.tarball_sha256 }, ...[...new Set(rules)].slice(0, 8).map((x) => ({ type: 'rule', value: x })), { type: 'reason', value: String(r.reason).split(':')[0] }, { type: 'seq', value: entry.seq }],
    unresolved: ['Whether the same package was installed by another path (plain npm install is not intercepted by Armor).'],
    dedup: `guarded-install:${r.tarball_sha256}:${String(r.reason).split(':')[0]}`,
  };
}
export function ledgerChainIncident(v, corrupt = []) {
  if (v.ok && !corrupt.length) return null;
  return {
    kind: 'integrity-mismatch', component: 'shield findings ledger', source: { adapter: 'shield-ledger', ref: 'chain' },
    summary: 'The findings ledger hash chain does not verify.',
    observed: [v.ok ? `${corrupt.length} unparseable line(s).` : `Chain break at seq ${v.atSeq}: ${v.reason}.`, 'The ledger refuses further appends onto a broken chain.'],
    suspected: { assessment: 'Ledger entries were modified, removed or reordered after writing.', confidence: 'medium', false_positive: null, basis: 'hash chain; a crash during write can also cause an unparseable tail' },
    action: { taken: 'blocked', detail: 'further ledger appends refused (shield-ledger.mjs appendRecord)' },
    evidence: v.ok ? [] : [{ type: 'seq', value: v.atSeq }], unresolved: ['What altered the ledger.'], dedup: 'ledger-chain',
  };
}

// ---------------------------------------------------------------------------
// Dashboard protection feed (only events that carry an enforcement action)
// ---------------------------------------------------------------------------
export function fromFeedEvent(ev) {
  if (!ev || typeof ev.type !== 'string') return null;
  if (ev.type === 'clean') return {
    kind: 'scanner-finding', component: 'dashboard clean', observed_at: ev.at, source: { adapter: 'dashboard-feed', ref: `clean@${ev.at}` },
    summary: `A file scanned ${ev.verdict ?? 'non-clean'} was moved to Armor quarantine at the owner's request.`,
    observed: ['The owner confirmed QUARANTINE in the dashboard.', 'The file was renamed into the quarantine directory (not deleted).'],
    suspected: { assessment: 'Scanner and/or REA flagged the file.', confidence: ev.verdict === 'critical' ? 'medium' : 'low', false_positive: null, basis: 'static scan' },
    action: { taken: 'quarantined', detail: 'moved into the Armor quarantine directory; not deleted' },
    evidence: [{ type: 'path', value: ev.path }, { type: 'path', value: ev.quarantine }],
    unresolved: ['Whether copies of the file exist elsewhere.'], dedup: `clean:${ev.path}`,
  };
  if (ev.type === 'scan' && ['warn', 'critical'].includes(ev.verdict)) return {
    kind: 'scanner-finding', component: 'dashboard scan', observed_at: ev.at, source: { adapter: 'dashboard-feed', ref: `scan@${ev.at}` },
    summary: `A dashboard scan rated a ${ev.class ?? 'file'} target ${ev.verdict} (REA ${ev.rea ?? 'unknown'}).`,
    observed: [`Armor verdict ${ev.verdict}; REA verdict ${ev.rea ?? 'unknown'}.`, 'The scan reported; it did not quarantine, block or remove the file.'],
    suspected: { assessment: ev.verdict === 'critical' ? 'Content matches malicious patterns.' : 'Content matches risky patterns.', confidence: ev.verdict === 'critical' ? 'medium' : 'low', false_positive: null, basis: 'static pattern rules; false positives are possible' },
    action: { taken: 'allowed', detail: 'report only: scanned at the owner\'s request; quarantine is a separate owner act' },
    evidence: [{ type: 'path', value: ev.path }, { type: 'reason', value: ev.verdict }],
    unresolved: ['Whether the file was opened or run.'], dedup: `dash-scan:${ev.path}:${ev.verdict}`,
  };
  if (ev.type === 'device-finding') return {
    kind: 'scanner-finding', component: 'device protection', observed_at: ev.at, source: { adapter: 'dashboard-feed', ref: `device-finding@${ev.at}` },
    summary: 'Device protection flagged a file for review.',
    observed: ['A device-protection check reported a finding.', 'No automatic quarantine or execution.'],
    suspected: { assessment: 'A file with risky or malicious patterns.', confidence: 'low', false_positive: null, basis: 'static analysis; false positives are possible' },
    action: { taken: 'allowed', detail: 'report only: flagged for review' },
    evidence: [], unresolved: ['Which file (the feed message is not carried into the incident).'], dedup: `device-finding:${sha256Hex(String(ev.message ?? ''))}`,
  };
  if (ev.type === 'original-ejected') return {
    kind: 'scanner-finding', component: 'native review ejection', observed_at: ev.at, source: { adapter: 'dashboard-feed', ref: `ejected@${ev.at}` },
    summary: 'An original file was ejected after native confirmation.',
    observed: ['The ejection flow reported removal of the original after a content-hash re-check.'],
    suspected: { assessment: 'The reviewed file was rated risky.', confidence: 'low', false_positive: null, basis: 'static review' },
    // The feed carries no path, so this layer cannot re-check absence: never claim verified removal.
    action: { taken: 'unknown', detail: 'removal was reported by the ejection flow; the incident layer could not independently verify it' },
    unresolved: ['Independent verification of removal; unknown copies and backups were not assessed.'], dedup: `ejected:${ev.at}`,
  };
  return null;
}

// ---------------------------------------------------------------------------
// Firewall: persisted status view, policy-store restore result, vault anchor
// ---------------------------------------------------------------------------
export function fromFirewallStatusView(v, at) {
  if (!v || v.schema !== 'scripture-armor.firewall-status-view/1') return null;
  if (v.alert === 'security-revocation' || v.label === 'revoked') return {
    kind: 'firewall-decision', component: 'device firewall', observed_at: at, source: { adapter: 'firewall-status', ref: 'firewall-status.json' },
    summary: 'Firewall reports a security revocation.',
    observed: ['Status label revoked with alert security-revocation.', 'Status lines state whether the last verified policy is still enforcing.'],
    suspected: { assessment: 'Entitlement, enrollment or policy was revoked for security reasons.', confidence: 'medium', false_positive: null, basis: 'signed revocation state' },
    action: { taken: 'blocked', detail: 'new setup and policy updates stopped; last verified policy kept (firewall/status.mjs)' },
    unresolved: ['Why the revocation was issued.'], dedup: 'firewall:revoked',
  };
  if (v.label === 'degraded' && !v.simulated) return {
    kind: 'firewall-decision', component: 'device firewall', observed_at: at, source: { adapter: 'firewall-status', ref: 'firewall-status.json' },
    summary: 'Firewall enforcement is attached but not fully verified (degraded).',
    observed: ['Status label degraded (probes failed, coverage incomplete, or OS consent revoked).'],
    suspected: { assessment: null, confidence: 'none', false_positive: null, basis: 'health condition; not an attack indicator by itself' },
    action: { taken: 'unknown', detail: 'enforcement continues where attached; coverage not verified' },
    unresolved: ['Which traffic classes are uncovered (see firewall status lines).'], dedup: 'firewall:degraded',
  };
  return null;
}
export function fromPolicyRestore(r, at) {
  if (!r) return null;
  if (r.alert === 'stored-policy-not-trusted-baseline-enforced') return {
    kind: 'firewall-decision', component: 'firewall policy store', observed_at: at, source: { adapter: 'policy-store', ref: 'restore' },
    summary: 'No stored firewall policy verified; the bundled baseline is enforcing instead.',
    observed: [`Stored policy problem: ${r.currentProblem ?? 'unspecified'}.`, `Enforcing bundled baseline revision ${r.revision}.`],
    suspected: { assessment: 'Stored policy was altered or signed by a revoked key.', confidence: 'low', false_positive: null, basis: 'verification failure; key revocation causes the same result' },
    action: { taken: 'blocked', detail: 'unverified stored policy refused; baseline enforced' },
    evidence: [{ type: 'id', value: r.bundleId }], unresolved: ['Why the stored policy failed verification.'], dedup: 'policy:baseline-fallback',
  };
  if (r.alert === 'policy-rollback-detected' || r.anchor?.state === 'rollback-detected') return {
    kind: 'firewall-decision', component: 'firewall policy store', observed_at: at, source: { adapter: 'policy-store', ref: 'restore' },
    summary: 'The stored firewall policy is older than the vault anchor (rollback detected).',
    observed: [...(r.anchor?.problems || []).map((p) => `Anchor problem: ${p}`), `Enforcing stored revision ${r.revision} (anchored ${r.anchor?.anchoredRevision ?? 'unknown'}).`],
    suspected: { assessment: 'Policy rollback attempt (older policy restored on disk).', confidence: 'medium', false_positive: null, basis: 'revision below the vault high-water mark; restoring a backup causes the same' },
    action: { taken: 'allowed', detail: 'the newest verified policy held (the older one) keeps enforcing so protection never fails open; alert raised' },
    unresolved: ['Who restored the older policy files.'], dedup: 'policy:rollback',
  };
  return null;
}
export function fromVaultAnchorError(err, at) {
  if (!err) return null;
  return {
    kind: 'integrity-mismatch', component: 'v5 vault (firewall anchor)', observed_at: at, source: { adapter: 'vault-binding', ref: 'open' },
    summary: 'The vault holding the firewall rollback anchor could not be opened as trusted.',
    observed: [`Vault open failed: ${String(err.message || err).slice(0, 160)}.`],
    suspected: { assessment: 'Vault rollback or tamper.', confidence: /rollback|tamper|mac|checkpoint/i.test(String(err.message)) ? 'medium' : 'low', false_positive: null, basis: 'vault checkpoint/MAC check' },
    action: { taken: 'blocked', detail: 'anchor unavailable: nothing stored is trusted; bundled baseline enforced (firewall/vault-binding.mjs)' },
    unresolved: ['Whether the vault was rolled back deliberately.'], dedup: 'vault-anchor',
  };
}

// ---------------------------------------------------------------------------
// Little Brother: audit chain, engine events, scope-proxy decisions
// ---------------------------------------------------------------------------
export function fromLbAuditEntry(e) {
  if (!e || !['lookup-refused', 'csam-abort'].includes(e.action)) return null;
  const csam = e.action === 'csam-abort';
  return {
    kind: 'scope-refusal', component: 'Little Brother', observed_at: e.ts, source: { adapter: 'lb-audit', ref: `seq ${e.seq}` },
    summary: csam ? 'A lookup was aborted by content policy; content withheld.' : 'A Little Brother lookup was refused.',
    observed: [`LB audit action ${e.action} (seq ${e.seq}).`],
    suspected: { assessment: null, confidence: 'none', false_positive: null, basis: 'policy refusal' },
    action: { taken: 'blocked', detail: csam ? 'aborted; content withheld by policy and not exported' : 'lookup refused' },
    // Target strings are deliberately NOT carried (personal data / sensitive content).
    evidence: [{ type: 'seq', value: e.seq }, { type: 'sha256', value: e.hash }],
    unresolved: [], dedup: `lb:${e.action}:${e.seq}`,
  };
}
export function lbAuditChainIncident(v) {
  if (!v || v.ok) return null;
  return {
    kind: 'integrity-mismatch', component: 'Little Brother audit log', source: { adapter: 'lb-audit', ref: 'chain' },
    summary: 'The Little Brother audit chain does not verify.',
    observed: [`Chain problem at seq ${v.atSeq ?? v.seq ?? 'unknown'}: ${v.reason ?? 'unspecified'}.`, 'LB refuses to open a corrupted persisted audit chain.'],
    suspected: { assessment: 'Audit entries altered after writing.', confidence: 'medium', false_positive: null, basis: 'hash chain' },
    action: { taken: 'blocked', detail: 'LB enrichment unavailable until the chain is repaired' },
    unresolved: ['What altered the audit log.'], dedup: 'lb-chain',
  };
}
export function fromLbEvent(ev) {
  if (!ev || ev.schema !== 'scripture-armor.lb-events/1') return null;
  const refused = (ev.type === 'progress' && ev.phase === 'scope-refused') || (ev.type === 'error' && ['scope', 'scope-mid-run', 'entitlement'].includes(ev.stage));
  if (!refused) return null;
  return {
    kind: 'scope-refusal', component: 'Little Brother engine', observed_at: ev.at, source: { adapter: 'lb-events', ref: `${ev.runId}#${ev.seq}` },
    summary: ev.type === 'error' ? `LB run refused at stage ${ev.stage} (${ev.code}).` : 'LB refused an out-of-scope redirect/target mid-run.',
    observed: [ev.type === 'error' ? `Error ${ev.code}.` : 'Scope check failed for a URL reached during the run.'],
    suspected: { assessment: ev.type === 'progress' ? 'Target redirected outside the authorised scope.' : null, confidence: ev.type === 'progress' ? 'low' : 'none', false_positive: null, basis: 'scope policy' },
    action: { taken: 'blocked', detail: 'request not made' },
    evidence: [{ type: 'id', value: ev.runId }], unresolved: [], dedup: `lb-ev:${ev.runId}:${ev.stage || ev.phase}`,
  };
}
export function fromScopeDecision(d, { runId = null, at } = {}) {
  if (!d || d.allowed !== false) return null;
  return {
    kind: 'scope-refusal', component: 'LB scope proxy', observed_at: at, source: { adapter: 'lb-scope-proxy', ref: runId || 'decision' },
    summary: `Scope proxy refused a ${d.kind === 'connect' ? 'CONNECT' : 'HTTP'} request.`,
    observed: [`Refusal reason: ${String(d.reason).slice(0, 160)}.`],
    suspected: { assessment: 'Tool attempted to reach something outside its scope.', confidence: 'low', false_positive: null, basis: 'proxy decision; tool redirects cause the same' },
    action: { taken: 'blocked', detail: '403 returned by the scope proxy (lb-exec-boundary.mjs)' },
    evidence: [{ type: 'id', value: runId }], unresolved: [], dedup: `scope:${runId}:${d.reason}`,
  };
}

// ---------------------------------------------------------------------------
// Sandbox review + analysis-runtime integrity (thrown errors)
// ---------------------------------------------------------------------------
export function fromSandboxReviewError(err, { at, contentSha256 = null } = {}) {
  const m = String(err?.message || err || '');
  if (!/sandbox|review/i.test(m)) return null;
  const limit = /limit exceeded|timed out|invalid result/i.test(m);
  return {
    kind: 'sandbox-violation', component: 'sandbox file review', observed_at: at, source: { adapter: 'sandbox-review', ref: 'error' },
    summary: `Sandboxed review refused or failed: ${m.slice(0, 120)}`,
    observed: ['No clean verdict was issued.', 'The sandbox workspace is destroyed on return.'],
    suspected: { assessment: limit ? 'The reviewed content may be crafted to exhaust or confuse the reviewer.' : null, confidence: limit ? 'low' : 'none', false_positive: null, basis: 'review failure; large or unusual files cause the same' },
    action: { taken: 'blocked', detail: 'review aborted; no verdict issued; original file untouched' },
    evidence: [{ type: 'sha256', value: contentSha256 }], unresolved: ['Whether the content is malicious.'], dedup: `review-err:${contentSha256 ?? m.slice(0, 40)}`,
  };
}
export function fromAnalysisRuntimeError(err, at) {
  const m = String(err?.message || err || '');
  const mm = /Analysis runtime integrity mismatch: (.+)$/.exec(m);
  if (!mm && !/Unexpected analysis runtime file|aliases are refused|incomplete/.test(m)) return null;
  return {
    kind: 'integrity-mismatch', component: 'packaged analysis runtime (BUNDLE.json)', observed_at: at, source: { adapter: 'analysis-runtime', ref: 'verify' },
    summary: 'A packaged analysis-runtime file does not match its BUNDLE.json record.',
    observed: [m.slice(0, 200), 'The runtime was refused (not run).'],
    suspected: { assessment: 'Tampering with the installed analysis tools, or a damaged install.', confidence: 'medium', false_positive: null, basis: 'hash/size/mode mismatch against the signed bundle manifest' },
    action: { taken: 'blocked', detail: 'analysis runtime refused (analysis-runtime.mjs verify)' },
    evidence: mm ? [{ type: 'path', value: mm[1] }] : [], unresolved: ['What changed the file.'], dedup: `runtime:${mm ? mm[1] : m.slice(0, 40)}`,
  };
}

// ---------------------------------------------------------------------------
// Collector: read the persisted sources (read-only, bounded) into a store.
// ---------------------------------------------------------------------------
const MAX_READ = 8 * 1024 * 1024;
function readOwnedText(file, max = MAX_READ) {
  let fd;
  try {
    fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0) | (fs.constants.O_NONBLOCK || 0));
    const st = fs.fstatSync(fd);
    if (!st.isFile() || (process.getuid && st.uid !== process.getuid())) return { error: 'not an owned regular file' };
    const count = Math.min(max, st.size), start = st.size - count, buf = Buffer.alloc(count);
    const n = fs.readSync(fd, buf, 0, count, start);
    let text = buf.subarray(0, n).toString('utf8');
    if (start > 0) { const i = text.indexOf('\n'); text = i < 0 ? '' : text.slice(i + 1); }
    return { text, truncated: start > 0 };
  } catch (e) { return { error: e.code === 'ENOENT' ? 'absent' : String(e.code || e.message) }; }
  finally { if (fd !== undefined) try { fs.closeSync(fd); } catch {} }
}
const lines = (t) => t.split('\n').filter(Boolean);

const vaultdLogKey = (id) => Buffer.from(crypto.hkdfSync('sha256', Buffer.from(id.seal_priv, 'base64url'), Buffer.from('scripture-armor/log'), Buffer.from('scripture-armor/log/v1'), 32));
function verifyVaultdChain(id, ls) {
  if (!id) return { checked: false };
  const key = vaultdLogKey(id);
  let prev = null;
  for (let i = 0; i < ls.length; i++) {
    let rec; try { rec = JSON.parse(ls[i]); } catch { return { checked: true, ok: false, line: i + 1, reason: 'unparseable' }; }
    if (!rec.mac || !rec.prev) return { checked: true, ok: false, line: i + 1, reason: 'unsealed record' };
    if (i > 0 && rec.prev !== prev) return { checked: true, ok: false, line: i + 1, reason: 'prev hash does not link' };
    const { mac, ...rest } = rec;
    if (!macEqualHex(crypto.createHmac('sha256', key).update(JSON.stringify(rest)).digest('hex'), mac)) return { checked: true, ok: false, line: i + 1, reason: 'HMAC mismatch' };
    prev = crypto.createHash('sha256').update(ls[i]).digest('hex');
  }
  return { checked: true, ok: true };
}

// A sealed log segment (vaultd rotateLogSegment: sealPlaintext(raw, id, id)) opened READ-ONLY: the frame must be
// v4, sealed TO this identity, signed BY this identity (Ed25519 + ML-DSA-65 pinned to it), and the plaintext must
// match the frame's keyed commitment. Anything else is not used as testimony.
const MAX_SEGMENT_TEXT = 32 * 1024 * 1024;
const MAX_SEGMENTS = 256;
export function openLogSegment(file, id) {
  const t = readOwnedText(file, MAX_SEGMENT_TEXT);
  if (t.error) return { ok: false, reason: t.error };
  if (t.truncated) return { ok: false, reason: 'segment larger than the read window' };
  let frame, body;
  try { ({ frame, body } = parseScriptureFile(t.text)); } catch { return { ok: false, reason: 'not a Scripture package' }; }
  if (!Number.isSafeInteger(frame?.v) || frame.v < 4) return { ok: false, legacy: true, reason: `v${frame?.v} frame: classical-only, not verifiable here` };
  if (frame.recipient_seal_fp !== id.sealFp) return { ok: false, reason: 'not sealed to this identity' };
  const v = verifyFrame(frame, body, { expectedSender: id });
  if (!v.ok || !v.pinned) return { ok: false, reason: `frame does not verify (${v.reason})` };
  try {
    const fileKey = unsealFileKey(id, frame);
    try {
      const plain = openSealedFile(fileKey, frame, armorDecode(body, Buffer.from(frame.armor_seed, 'base64')));
      if (!macEqualHex(commitFor(fileKey, plain), frame.commit)) return { ok: false, reason: 'plaintext does not match the frame commitment' };
      return { ok: true, raw: plain };
    } finally { fileKey.fill(0); }
  } catch { return { ok: false, reason: 'segment does not open with this identity (altered or not ours)' }; }
}

export function collectIncidents({ identityDir, store, beaconsFile = null, vaultDir = null, now = () => new Date() }) {
  const report = {};
  const bindingSeen = []; // vault-binding.json incidents already recorded (see the vault-binding source below)
  const at = now().toISOString();
  const put = (name, cand, sourceKey) => {
    if (!cand) return;
    if (cand.component === 'vaultd vault binding' && (cand.source?.adapter === 'vaultd-log' || cand.source?.adapter === 'vaultd-log-segment')) {
      const t = Date.parse(cand.observed_at);
      const kindOf = cand.evidence?.find((e) => e.type === 'reason')?.value;
      if (bindingSeen.some((b) => b.kind === kindOf && cand.dedup === `vault-binding:${b.kind}:${b.detail.slice(0, 300)}` && Math.abs(b.t - t) <= 5000)) return;
    }
    const r = store.record({ ...cand, sourceKey });
    report[name].recorded += r.status === 'recorded' || r.status === 'deduplicated' ? 1 : 0;
    if (r.status === 'suppressed') report[name].suppressed++;
  };
  const begin = (name) => (report[name] = { read: 0, recorded: 0, suppressed: 0, status: 'ok' });
  let identity = null;
  try { identity = loadIdentity(identityDir); } catch { identity = null; }
  const chainIncident = (name, chain, where, dedup, ref) => put(name, {
    kind: 'integrity-mismatch', component: 'vaultd testimony log', observed_at: at, source: { adapter: name, ref },
    summary: `The vaultd testimony log chain breaks at line ${chain.line}${where} (${chain.reason}).`,
    observed: [`HMAC chain verification failed at line ${chain.line}${where}: ${chain.reason}.`],
    suspected: { assessment: 'Log lines were altered, inserted, removed or reordered after writing.', confidence: 'medium', false_positive: null, basis: 'HMAC chain keyed from this identity; disk corruption can also cause it' },
    action: { taken: 'unknown', detail: 'detection only; vaultd keeps running and later lines are still read' },
    evidence: [{ type: 'seq', value: chain.line }], unresolved: ['What altered the log.'], dedup,
  }, `${dedup}:${chain.line}:${chain.lineHash}`);

  // vault identity binding (F-4): its incident list, verified (tag + owner signature + identity) before use. Read
  // first: vaultd logs the same incidents to vaultd.log; a log record that the binding file already holds (same
  // kind + detail, within 5 s) is not recorded a second time.
  begin('vault-binding');
  const bf = bindingPath(identityDir);
  if (!fs.existsSync(bf)) report['vault-binding'].status = 'absent';
  else if (!identity) report['vault-binding'].status = 'not read (identity unavailable)';
  else {
    const r = readBindingFile(bf, bindingTagKey(identity.seal_priv), { identitySignFp: identity.signFp });
    if (r.state === 'invalid') {
      report['vault-binding'].status = `invalid: ${r.reason}`;
      let bytes = ''; try { bytes = fs.readFileSync(bf); } catch {}
      put('vault-binding', fromVaultBindingIncident({ kind: 'vault-binding-invalid', at, detail: r.reason }, { ref: 'vault-binding.json' }), `vault-binding-file-invalid:${r.reason}:${sha256Hex(bytes)}`);
    } else if (r.state === 'ok') {
      for (const i of r.incidents) {
        report['vault-binding'].read++;
        bindingSeen.push({ kind: i.kind, detail: String(i.detail ?? ''), t: Date.parse(i.at) });
        put('vault-binding', fromVaultBindingIncident(i), `vault-binding:${i.kind}:${i.at}:${sha256Hex(String(i.detail ?? ''))}`);
      }
    } else report['vault-binding'].status = r.state;
  }

  // sealed log history (read BEFORE the live log: oldest testimony first). After an upgrade from 1.2.3 the whole
  // 1.2.3 log is in here (sealed at the first 1.2.4 start), so its refusals become incidents too.
  begin('vaultd-segments');
  const segDir = path.join(identityDir, 'log-segments');
  let segNames = [];
  try {
    const st = fs.lstatSync(segDir);
    if (!st.isDirectory() || (process.getuid && st.uid !== process.getuid())) report['vaultd-segments'].status = 'not an owned directory';
    else segNames = fs.readdirSync(segDir).filter((n) => /^vaultd-[A-Za-z0-9-]+\.scripture$/.test(n)).sort();
  } catch (e) { report['vaultd-segments'].status = e.code === 'ENOENT' ? 'absent' : String(e.code || e.message); }
  let lastRawHash = null;
  if (segNames.length && !identity) report['vaultd-segments'].status = 'not read (identity unavailable: segments are sealed to it)';
  else if (segNames.length) {
    const skipped = Math.max(0, segNames.length - MAX_SEGMENTS);
    const seg = { verified: 0, failed: 0, unverifiable: 0, gaps: [] };
    for (const name of segNames.slice(skipped)) {
      const o = openLogSegment(path.join(segDir, name), identity);
      if (!o.ok) {
        if (o.legacy) { seg.unverifiable++; continue; }
        seg.failed++;
        put('vaultd-segments', {
          kind: 'integrity-mismatch', component: 'vaultd sealed log history', observed_at: at, source: { adapter: 'vaultd-log-segment', ref: `log-segments/${name}` },
          summary: 'A sealed vaultd log segment does not verify; its records were not used.',
          observed: [`log-segments/${name}: ${o.reason}.`, 'The segment was left untouched; none of its records were read as testimony.'],
          suspected: { assessment: 'The sealed log history was altered or replaced.', confidence: 'medium', false_positive: null, basis: 'segments are signed by and sealed to this identity; disk corruption produces the same signal' },
          action: { taken: 'unknown', detail: 'detection only; the segment was not modified' },
          evidence: [{ type: 'path', value: `log-segments/${name}` }], unresolved: ['What altered the segment, and what it said.'], dedup: `segment:${name}`,
        }, `segment-bad:${name}:${o.reason}:${(() => { try { const st = fs.lstatSync(path.join(segDir, name)); return `${st.size}:${st.mtimeMs}`; } catch { return 'gone'; } })()}`);
        continue;
      }
      seg.verified++;
      const text = o.raw.toString('utf8');
      const ls = lines(text);
      const first = (() => { try { return JSON.parse(ls[0] || 'null'); } catch { return null; } })();
      if (lastRawHash && first?.prev && first.prev !== 'GENESIS' && first.prev !== lastRawHash) seg.gaps.push(name);
      lastRawHash = crypto.createHash('sha256').update(o.raw).digest('hex');
      report['vaultd-segments'].read += ls.length;
      const legacyUnsealed = ls.length > 0 && ls.every((l) => { try { const r = JSON.parse(l); return !r.mac && !r.prev; } catch { return false; } });
      if (!legacyUnsealed) {
        const chain = verifyVaultdChain(identity, ls);
        if (chain.checked && !chain.ok) chainIncident('vaultd-segments', { ...chain, lineHash: sha256Hex(ls[chain.line - 1] || '') }, ` of sealed segment ${name}`, `vaultd-segment-chain:${name}`, `log-segments/${name}`);
      }
      for (const l of ls) {
        let rec; try { rec = JSON.parse(l); } catch { continue; }
        const c = fromVaultdLogRecord(rec, `log-segments/${name}#${sha256Hex(l).slice(0, 12)}`);
        if (c) c.source = { adapter: 'vaultd-log-segment', ref: `log-segments/${name}#${sha256Hex(l).slice(0, 12)}` };
        put('vaultd-segments', c, `vaultd:${sha256Hex(l)}`); // same key space as the live log: never counted twice
      }
    }
    report['vaultd-segments'].status = `${segNames.length} segment(s): ${seg.verified} verified, ${seg.failed} failed verification${seg.unverifiable ? `, ${seg.unverifiable} legacy (not verifiable)` : ''}${skipped ? `, ${skipped} oldest not read (limit ${MAX_SEGMENTS})` : ''}`;
    report['vaultd-segments'].chain = seg.gaps.length ? `history gap before ${seg.gaps.join(', ')}` : 'segments linked';
  }

  // vaultd testimony log (preferred over attempts.json: richer evidence)
  begin('vaultd-log');
  const vl = readOwnedText(path.join(identityDir, 'vaultd.log'));
  if (vl.error) report['vaultd-log'].status = vl.error;
  else {
    const ls = lines(vl.text);
    report['vaultd-log'].read = ls.length;
    if (!vl.truncated) {
      const chain = verifyVaultdChain(identity, ls);
      report['vaultd-log'].chain = chain.checked ? (chain.ok ? 'verified' : `break at line ${chain.line}`) : 'not checked (identity unavailable)';
      if (chain.checked && !chain.ok) chainIncident('vaultd-log', { ...chain, lineHash: sha256Hex(ls[chain.line - 1] || '') }, '', 'vaultd-log-chain', 'chain');
    } else report['vaultd-log'].chain = 'not checked (log larger than read window)';
    for (const l of ls) { let rec; try { rec = JSON.parse(l); } catch { continue; } put('vaultd-log', fromVaultdLogRecord(rec, `vaultd.log#${sha256Hex(l).slice(0, 12)}`), `vaultd:${sha256Hex(l)}`); }
  }
  // attempts feed — only when the testimony log is unavailable (same refusals, folded)
  begin('attempts-feed');
  if (vl.error) {
    try {
      const doc = JSON.parse(readOwnedText(path.join(identityDir, 'attempts.json')).text || '{}');
      for (const e of Array.isArray(doc.entries) ? doc.entries : []) { report['attempts-feed'].read++; put('attempts-feed', fromAttempt(e), `attempt:${e.at}:${e.reason_class}:${e.canaryId}:${e.count}`); }
    } catch { report['attempts-feed'].status = 'unreadable'; }
  } else report['attempts-feed'].status = 'skipped (vaultd.log covers the same refusals)';

  // shield ledger: findings + chain
  begin('shield-ledger');
  try {
    if (!fs.existsSync(ledgerPath(identityDir))) report['shield-ledger'].status = 'absent';
    else {
      const { entries, corrupt } = readLedger(identityDir);
      report['shield-ledger'].read = entries.length;
      const v = verifyChain(entries);
      put('shield-ledger', ledgerChainIncident(v, corrupt), `ledger-chain:${v.atSeq ?? 'ok'}:${corrupt.length}:${entries.length}`);
      for (const e of entries) put('shield-ledger', fromLedgerEntry(e), `ledger:${e.hash}`);
    }
  } catch (e) { report['shield-ledger'].status = String(e.message).slice(0, 80); }

  // dashboard protection feed
  begin('dashboard-feed');
  for (const ev of readProtectionFeed(path.join(identityDir, 'dashboard-feed.jsonl'))) {
    report['dashboard-feed'].read++;
    put('dashboard-feed', fromFeedEvent(ev), `feed:${sha256Hex(JSON.stringify(ev))}`);
  }

  // firewall persisted status view
  begin('firewall-status');
  const fv = readOwnedText(path.join(identityDir, 'firewall', 'firewall-status.json'), 256 * 1024);
  if (fv.error) report['firewall-status'].status = fv.error;
  else { try { report['firewall-status'].read = 1; const v = JSON.parse(fv.text); put('firewall-status', fromFirewallStatusView(v, at), `fw:${v.label}:${v.alert}:${sha256Hex(fv.text)}`); } catch { report['firewall-status'].status = 'unreadable'; } }

  // LB audit chain (path as lb-host.mjs lbAuditPath)
  begin('lb-audit');
  const la = readOwnedText(path.join(identityDir, 'littlebrother-audit.jsonl'));
  if (la.error) report['lb-audit'].status = la.error;
  else {
    const entries = []; for (const l of lines(la.text)) { try { entries.push(JSON.parse(l)); } catch {} }
    report['lb-audit'].read = entries.length;
    if (!la.truncated) { const v = verifyLbAuditEntries(entries); put('lb-audit', lbAuditChainIncident(v), `lb-chain:${JSON.stringify(v).slice(0, 80)}:${entries.length}`); }
    for (const e of entries) put('lb-audit', fromLbAuditEntry(e), `lb:${e.hash}`);
  }

  // v5 vault refusal journal (unauthenticated; see fromVaultRefusal). Default location: the identity's own vault.
  begin('vault-refusals');
  const vrFile = path.join(vaultDir || path.join(identityDir, 'vault'), 'refusals.jsonl');
  const vr = readOwnedText(vrFile, 2 * 1024 * 1024);
  if (vr.error) report['vault-refusals'].status = vr.error;
  else {
    const recs = [];
    for (const l of lines(vr.text)) { let r; try { r = JSON.parse(l); } catch { continue; } report['vault-refusals'].read++; recs.push(r); put('vault-refusals', fromVaultRefusal(r), `vault-refusal:${sha256Hex(l)}`); }
    const g = vaultGuessingIncident(recs);
    if (g) put('vault-refusals', g, `vault-guessing:${g.dedup}:${g.evidence[0].value}`);
    report['vault-refusals'].status = 'ok (journal is not authenticated)';
  }

  // engine-side beacons (optional; only when the caller names the file)
  if (beaconsFile) {
    begin('native-beacons');
    const nb = readOwnedText(beaconsFile);
    if (nb.error) report['native-beacons'].status = nb.error;
    else for (const l of lines(nb.text)) { report['native-beacons'].read++; let r; try { r = JSON.parse(l); } catch { continue; } put('native-beacons', fromNativeBeacon(r), `nb:${sha256Hex(l)}`); }
  }
  store.flushSuppressed();
  return report;
}
