// First-install coordinator: sign in -> link account -> entitlement -> trusted-device enrollment
// -> OS consent (per permission) -> native firewall attach -> coverage probes -> status.
//
// Every effect goes through an injected port. This module makes NO network calls, OS changes
// or privilege requests itself. State is persisted per isolated profile directory and the
// coordinator is idempotent/resumable: run() may be called repeatedly, including after the
// process died mid-stage.
//
// Each stage keeps its OWN evidence. In particular, account linking (the Ronin Armor
// installations API: quotaReservationOnly:true, deviceAdmissionGranted:false) is billing
// capacity only and is never treated as trusted-device enrollment.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { effectivePolicy } from './policy-v2.mjs';
import { bundledBaseline } from './baseline.mjs';
import { coverageReport, requiredProbeClasses, DIRECTIONS } from './coverage.mjs';
import { createFirewallEntitlement, entitlementPermissions } from './entitlement.mjs';
import { computeStatus, STAGES } from './status.mjs';
import { buildStatusView, saveStatusView } from './status-view.mjs';

const SCHEMA = 'scripture-armor.first-install/1';
const FILE = 'first-install-state.json';

// ---------- persistence (per isolated profile) ----------
function profileFile(profileDir) {
  if (!path.isAbsolute(profileDir || '')) throw Error('absolute profile directory required');
  if (fs.existsSync(profileDir) && (fs.lstatSync(profileDir).isSymbolicLink() || !fs.lstatSync(profileDir).isDirectory())) throw Error('profile directory must be a real directory');
  fs.mkdirSync(profileDir, { recursive: true, mode: 0o700 });
  return path.join(profileDir, FILE);
}

function freshRecord(platform) {
  return { schema: SCHEMA, platform, revision: 0, createdAt: null, updatedAt: null,
    stages: Object.fromEntries(STAGES.map((s) => [s, { status: 'pending' }])), consents: {}, probes: null, lastStatus: null };
}

export function loadRecord(profileDir, platform) {
  const file = profileFile(profileDir);
  if (!fs.existsSync(file)) return freshRecord(platform);
  const st = fs.lstatSync(file);
  if (!st.isFile() || st.isSymbolicLink()) throw Error('first-install state must be a regular file');
  let rec;
  try { rec = JSON.parse(fs.readFileSync(file, 'utf8')); } catch { rec = null; }
  if (rec?.schema !== SCHEMA || rec.platform !== platform || typeof rec.stages !== 'object' || !STAGES.every((s) => rec.stages[s]?.status)) {
    // Never silently overwrite unreadable state: keep it aside for inspection, start fresh.
    fs.renameSync(file, `${file}.unreadable-${Date.now()}`);
    return freshRecord(platform);
  }
  return rec;
}

function saveRecord(profileDir, rec, wallNow) {
  const file = profileFile(profileDir);
  rec.revision += 1; rec.updatedAt = wallNow(); rec.createdAt ??= rec.updatedAt;
  const tmp = `${file}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(rec, null, 2) + '\n', { mode: 0o600, flag: 'wx' });
  fs.renameSync(tmp, file);
}

// ---------- coordinator ----------
/**
 * ports: {
 *   account:     account-session.mjs object (state, ensureAuthenticated, reserveInstallation,
 *                resumeInstallation, verifyEntitlement)
 *   installation:{ metadata() -> {installationId, installationEvidenceRef} } (installation-metadata.mjs)
 *   enrollment:  { status({installationId}), enroll({installationId}) -> {enrolled, deviceBinding?, evidenceRef?, reason?} }
 *   consent:     { required() -> [name], status(name), request(name) -> 'granted'|'denied'|'not-determined'|'unavailable' }
 *   policy:      { load({deviceBinding}) -> policy object | null }
 *   firewall:    { status() -> {attached, kind, adapterId, directions, policyRevision, healthy},
 *                  attach({policy, directions, deviceBinding}) -> same shape }
 *   probes:      { run({adapterId, classes}) -> {kind, results:{inbound:{cls:'pass'|'fail'}, outbound:{...}}} }
 *   clock:       { wallNow(), monotonicNow() }
 * }
 * declarationsOverride: simulation tests only.
 */
export function createFirstInstallCoordinator({ profileDir, platform, ports, entitlement = null, declarationsOverride = null, maxOfflineMs }) {
  const required = ['account', 'installation', 'enrollment', 'consent', 'policy', 'firewall', 'probes', 'clock'];
  for (const p of required) if (!ports?.[p]) throw Error(`port required: ${p}`);
  const { account, installation, enrollment, consent, policy, firewall, probes, clock } = ports;
  const ent = entitlement || createFirewallEntitlement({ account, clock, ...(maxOfflineMs ? { maxOfflineMs } : {}) });
  let running = null;

  const set = (rec, stage, status, extra = {}) => {
    rec.stages[stage] = { status, at: clock.wallNow(), ...extra };
  };
  const persist = (rec) => saveRecord(profileDir, rec, clock.wallNow);

  async function liveAttachment() {
    try { return await firewall.status(); } catch { return { attached: false, healthy: false }; }
  }

  async function step(rec, opts) {
    // 1. Login (evidence: an authenticated, MFA-verified account session via account-session.mjs).
    // LOCAL-FIRST: once the account link (first link) is done, being signed out or offline never
    // stops local protection from being set up or kept.
    try {
      const s = await account.ensureAuthenticated();
      if (!s?.authenticated) throw Error('not authenticated');
      set(rec, 'login', 'done', { evidence: { authenticated: true } });
    } catch {
      set(rec, 'login', 'needs-user', { reasons: ['sign-in-required'] });
      if (rec.stages['account-link'].status !== 'done') { persist(rec); return 'stop'; }
    }
    persist(rec);

    // 2. Account linking = installation capacity reservation (billing only).
    const meta = installation.metadata();
    const link = rec.stages['account-link'];
    if (!(link.status === 'done' && link.evidence?.installationId === meta.installationId)) {
      const wasInProgress = link.status === 'in-progress' || link.retryWithResume === true;
      set(rec, 'account-link', 'in-progress', { evidence: { installationId: meta.installationId } });
      persist(rec);
      try {
        // Resume after a crash mid-reservation instead of reserving a second seat.
        const r = wasInProgress ? await account.resumeInstallation() : await account.reserveInstallation();
        if (r?.quotaReservationOnly !== true || r?.deviceAdmissionGranted !== false) throw Error('unexpected installation response');
        set(rec, 'account-link', 'done', { evidence: { installationId: meta.installationId, installationEvidenceRef: meta.installationEvidenceRef, quotaReservationOnly: true, deviceAdmissionGranted: false } });
      } catch (e) {
        set(rec, 'account-link', e?.status === 409 ? 'blocked' : 'failed', { reasons: [e?.status === 409 ? 'installation-limit' : 'account-link-unavailable'], evidence: { installationId: meta.installationId } });
        // The reservation may or may not have landed server-side: retry with resume, never a second reserve.
        rec.stages['account-link'].retryWithResume = true;
        persist(rec);
        return 'stop';
      }
      persist(rec);
    }

    // 3. Entitlement. Gates PAID IMPROVEMENTS only (new vendor-signed policy, updates, new
    // enrollment). It never gates local enforcement of the bundled baseline (owner ruling:
    // protection operates locally without any maintenance server; a lapse locks improvements only).
    // A SECURITY revocation stops new setup (no new enrollment / policy); an existing attachment
    // keeps its last verified policy.
    const snap = await ent.refresh();
    const perms = entitlementPermissions(snap.state);
    set(rec, 'entitlement', perms.kind === 'current' ? 'done' : perms.kind === 'security-revocation' ? 'blocked' : 'limited', {
      evidence: { state: snap.state, verifiedAt: snap.verifiedAt, termEndsAt: snap.termEndsAt, persistedAsAuthority: false },
      ...(perms.kind === 'current' ? {} : { reasons: [`entitlement-${snap.state}`] }),
    });
    persist(rec);
    const att0 = await liveAttachment();
    if (perms.kind === 'security-revocation') return 'stop';

    // 4. Trusted-device enrollment (separate from billing reservation). Needed for vendor-signed
    // updates only; local protection does not wait for it. status() is a LOCAL verification.
    let en;
    try {
      en = await enrollment.status({ installationId: meta.installationId });
      if (!en?.enrolled && perms.mayEnroll && !/revoked/.test(en?.reason || '')) en = await enrollment.enroll({ installationId: meta.installationId });
    } catch { en = { enrolled: false, reason: 'enrollment-unavailable' }; }
    const enrolled = Boolean(en?.enrolled && typeof en.deviceBinding === 'string' && /^[A-Za-z0-9._:-]{1,128}$/.test(en.deviceBinding));
    if (enrolled) set(rec, 'enrollment', 'done', { evidence: { deviceBinding: en.deviceBinding, evidenceRef: en.evidenceRef || null, method: en.method || null } });
    else if (/revoked/.test(en?.reason || '')) { set(rec, 'enrollment', 'blocked', { reasons: ['enrollment-revoked'] }); persist(rec); return 'stop'; }
    else set(rec, 'enrollment', 'deferred', { reasons: [perms.mayEnroll ? (en?.reason === 'pending' ? 'enrollment-pending' : (en?.reason?.startsWith('enrollment-') ? en.reason : 'enrollment-unavailable')) : 'enrollment-deferred-updates-paused'] });
    persist(rec);

    // 5. OS consent, one entry per required permission. Re-checked every run.
    const names = await consent.required();
    let outcome = 'done'; const reasons = [];
    for (const name of names) {
      let s = await consent.status(name);
      const prior = rec.consents[name]?.status;
      if (s !== 'granted' && s !== 'unavailable' && (prior !== 'denied' || opts.retryConsent)) s = await consent.request(name);
      rec.consents[name] = { status: s, at: clock.wallNow() };
      if (s === 'denied') { outcome = 'denied'; reasons.push(`os-consent-denied:${name}`); }
      else if (s === 'unavailable') { if (outcome === 'done') outcome = 'blocked'; reasons.push(`os-consent-unavailable:${name}`); }
      else if (s !== 'granted') { if (outcome === 'done') outcome = 'needs-user'; reasons.push(`os-consent-pending:${name}`); }
    }
    set(rec, 'os-consent', outcome, reasons.length ? { reasons } : { evidence: { permissions: names } });
    persist(rec);
    if (outcome !== 'done' && !att0?.attached) return 'stop';

    // 6. Native firewall attachment (both directions requested; adapter reports what it actually attached).
    if (outcome === 'done') {
      let att = att0;
      const prev = rec.stages['firewall-attach'];
      if (!(att?.attached && att.healthy !== false)) {
        // Vendor-signed policy only with enrollment + current entitlement; otherwise the bundled
        // baseline (pinned sha256), which needs no server.
        let p = null;
        if (enrolled && perms.mayReceiveUpdates) { try { p = await policy.load({ deviceBinding: en.deviceBinding }); } catch { p = null; } }
        let compiled = null, source = null;
        try { const chosen = p || bundledBaseline(); compiled = effectivePolicy(chosen.policy, chosen.feed); source = chosen.source || 'vendor-signed'; } catch { compiled = null; }
        if (!compiled) {
          set(rec, 'firewall-attach', 'blocked', { reasons: ['signed-policy-unavailable'] });
          persist(rec);
          return 'stop';
        }
        set(rec, 'firewall-attach', 'in-progress', { attempts: (prev.attempts || 0) + 1 });
        persist(rec);
        try {
          att = await firewall.attach({ policy: compiled, source, directions: [...DIRECTIONS], deviceBinding: enrolled ? en.deviceBinding : null });
          if (!att?.attached) throw Object.assign(Error(att?.reason || 'attach-failed'), { code: att?.reason });
        } catch (e) {
          const code = e?.code === 'native-adapter-unimplemented' || /unimplemented/.test(e?.message || '') ? 'native-adapter-unimplemented' : 'attach-failed';
          set(rec, 'firewall-attach', 'failed', { reasons: [code], error: String(e?.message || e).slice(0, 200), attempts: rec.stages['firewall-attach'].attempts });
          persist(rec);
          return 'stop';
        }
      }
      set(rec, 'firewall-attach', 'done', { evidence: { adapterId: att.adapterId, kind: att.kind, directions: att.directions, policyRevision: att.policyRevision ?? null, policySource: att.policySource || rec.stages['firewall-attach']?.evidence?.policySource || null } });
      persist(rec);
    }

    // 7. Probes: verify coverage per direction/class. Only candidate classes are probed.
    const att = await liveAttachment();
    if (att?.attached) {
      try {
        const res = await probes.run({ adapterId: att.adapterId, classes: requiredProbeClasses(platform, declarationsOverride) });
        rec.probes = { kind: res?.kind === 'native' ? 'native' : 'simulation', at: clock.wallNow(), results: res?.results || {} };
        set(rec, 'probes', 'done', { evidence: { kind: rec.probes.kind } });
      } catch {
        rec.probes = null;
        set(rec, 'probes', 'failed', { reasons: ['probes-unavailable'] });
      }
      persist(rec);
    }
    return 'done';
  }

  async function status(rec = loadRecord(profileDir, platform)) {
    const attachment = await liveAttachment();
    const coverage = coverageReport({ platform, attachment, probes: rec.probes?.results || null, declarationsOverride });
    const consentLive = {};
    if (attachment?.attached) for (const name of Object.keys(rec.consents)) { try { consentLive[name] = await consent.status(name); } catch { consentLive[name] = 'unknown'; } }
    return { status: computeStatus({ record: rec, entitlementState: ent.status(), attachment, coverage, consentLive }), coverage, record: rec };
  }

  async function runOnce(opts) {
    const rec = loadRecord(profileDir, platform);
    // A crash inside a port propagates (as a real process death would); every stage was
    // persisted before its side effect, so the next run resumes from the recorded state.
    await step(rec, opts);
    const out = await status(rec);
    rec.lastStatus = { state: out.status.state, simulated: out.status.simulated, reasons: out.status.reasons, at: clock.wallNow() };
    persist(rec);
    // Persistent, user-facing status for the dashboard and for resume after restart.
    out.view = buildStatusView({ ...out, platform });
    saveStatusView(profileDir, out.view);
    return out;
  }

  return Object.freeze({
    /** Idempotent; concurrent calls share one run. */
    run(opts = {}) { running ??= runOnce(opts).finally(() => { running = null; }); return running; },
    status: () => status(),
    entitlement: ent,
  });
}
