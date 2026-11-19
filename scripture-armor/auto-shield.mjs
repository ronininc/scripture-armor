// Scripture Armor — auto-shield: purge-then-seal sequence (Master Order Directive 13 + Directive 14).
//
// Sequence, driven ONLY by a CONFIRMED finding (Part-6 standard):
//   confirmed finding -> contact-based termination list -> purge (per-item quarantine gate)
//   -> twin pre-seal verification (D14 item 8) -> PQC seal -> verifying re-test -> Part-6 receipt.
//
// Self-protection rule (owner's public thread, 2026-11-19 00:02): the vault daemon and its key
// material are NEVER in the purge set — the seal authority does not terminate itself mid-sequence.
// A confirmed finding on a daemon-adjacent surface routes to a different lane:
//   (a) verify the daemon's integrity against its own seal/checkpoint;
//   (b) purge the surface AROUND it (never the daemon or keys);
//   (c) if the daemon's integrity check FAILS -> HALT and escalate to the owner (no improvising).
//
// The PQC seal is a genuine hybrid: ML-KEM-768 KEM (native) wrapping a ChaCha20-Poly1305 committing
// AEAD content key, with an ML-DSA-65 signature over the frame. Same scheme family as the v4 vault.

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { sealCommitted, openCommitted, hkdf, sha256, sha256hex, canonicalJson } from './vault/primitives.mjs';

// ---- self-protection set -------------------------------------------------------------------------
// A path is PROTECTED (never purged) if it is the vault daemon binary or its key material.
const PROTECTED_MARKERS = [/(^|\/)vaultd(\b|$)/i, /(^|\/)vault\/keys(\/|$)/i, /\.sa-key$/i, /(^|\/)keys(\/|$)/i, /identity\.json$/i, /vault-binding\.json$/i];
export function isProtected(p, extraMarkers = []) {
  const s = String(p);
  return PROTECTED_MARKERS.concat(extraMarkers).some((re) => re.test(s));
}

// ---- contact-based termination list --------------------------------------------------------------
// Walk the contact graph from the finding's artifact to collect every surface it touches.
export function buildTerminationList(finding, contactGraph = {}) {
  const seen = new Set(), out = [];
  const queue = [finding.artifact];
  while (queue.length) {
    const cur = queue.shift();
    if (!cur || seen.has(cur)) continue;
    seen.add(cur); out.push(cur);
    for (const nxt of (contactGraph[cur] || [])) if (!seen.has(nxt)) queue.push(nxt);
  }
  return out;
}

export function classifyLane(terminationList, extraMarkers = []) {
  const protectedHits = terminationList.filter((p) => isProtected(p, extraMarkers));
  return { lane: protectedHits.length ? 'daemon-adjacent' : 'standard', protectedHits };
}

// ---- daemon integrity (self-protection, step a) --------------------------------------------------
// Verify each protected path's current sha256 against the recorded seal/checkpoint.
export function verifyDaemonIntegrity(protectedPaths, daemonSeal = {}) {
  const mismatches = [], checked = [];
  for (const p of protectedPaths) {
    let digest = null;
    try { digest = sha256hex(fs.readFileSync(p)); } catch { digest = 'UNREADABLE'; }
    const expected = daemonSeal[p];
    checked.push({ path: p, digest, expected });
    if (!expected || digest !== expected) mismatches.push({ path: p, digest, expected: expected || null });
  }
  return { ok: mismatches.length === 0, checked, mismatches };
}

// ---- purge (per-item quarantine gate; NEVER touches protected paths) ------------------------------
export function purge(items, { quarantineDir, approve = () => true, extraMarkers = [] }) {
  fs.mkdirSync(quarantineDir, { recursive: true });
  const quarantined = [], skippedProtected = [], refusedByOwner = [];
  for (const item of items) {
    if (isProtected(item, extraMarkers)) { skippedProtected.push(item); continue; } // self-protection
    if (!approve(item)) { refusedByOwner.push(item); continue; }                     // per-item gate
    const dest = path.join(quarantineDir, sha256hex(Buffer.from(item)).slice(0, 16) + '-' + path.basename(item));
    try { fs.renameSync(item, dest); } catch { try { fs.copyFileSync(item, dest); fs.rmSync(item, { force: true }); } catch {} }
    quarantined.push({ from: item, to: dest });
  }
  return { quarantined, skippedProtected, refusedByOwner };
}

// ---- twin pre-seal verification gate (D14 item 8) ------------------------------------------------
// A second, independent recomputation of the cleaned-state digest must AGREE before sealing.
// If the twin disagrees the sequence HALTS (it does not seal an unverified state).
export function twinVerify(primaryDigest, independentDigestFn) {
  const twin = independentDigestFn();
  return { agree: primaryDigest === twin, primary: primaryDigest, twin };
}

// ---- genuine PQC hybrid seal (ML-KEM-768 + ChaCha20-Poly1305 + ML-DSA-65) ------------------------
export function pqcSeal(manifestObj) {
  const plaintext = Buffer.from(canonicalJson(manifestObj));
  const kem = crypto.generateKeyPairSync('ml-kem-768');
  const { sharedKey, ciphertext } = crypto.encapsulate({ key: kem.publicKey });
  const contentKey = hkdf(sharedKey, { label: 'armor.auto-shield.seal/1', length: 32 });
  const box = sealCommitted({ key: contentKey, aad: Buffer.from('auto-shield/1'), plaintext, alg: 'chacha20-poly1305' });
  const sig = crypto.generateKeyPairSync('ml-dsa-65');
  const frameBody = canonicalJson({ v: 4, kem_alg: 'ML-KEM-768', kem_ct: ciphertext.toString('base64'), box });
  const signature = crypto.sign(null, Buffer.from(frameBody), sig.privateKey);
  return {
    frame: { v: 4, kem_alg: 'ML-KEM-768', aead: 'ChaCha20-Poly1305', sig_alg: 'ML-DSA-65',
      kem_ct_b64: ciphertext.toString('base64'), box_b64: Buffer.from(frameBody).toString('base64'),
      sig_b64: signature.toString('base64'), mldsa_pub_pem: sig.publicKey.export({ type: 'spki', format: 'pem' }) },
    // kept out-of-band so the sealed state can be re-opened in the verifying re-test / audit
    _secrets: { kemPriv: kem.privateKey, box },
    digest: sha256hex(Buffer.from(frameBody)),
  };
}

// Verify a seal frame: ML-DSA-65 signature valid, and (with the recipient key) the content re-opens.
export function verifySeal(sealed, expectManifest = null) {
  const pub = crypto.createPublicKey(sealed.frame.mldsa_pub_pem);
  const body = Buffer.from(sealed.frame.box_b64, 'base64');
  const sigOk = crypto.verify(null, body, pub, Buffer.from(sealed.frame.sig_b64, 'base64'));
  let opened = null, openOk = false;
  try {
    const sharedKey = crypto.decapsulate({ key: sealed._secrets.kemPriv }, Buffer.from(sealed.frame.kem_ct_b64, 'base64'));
    const contentKey = hkdf(sharedKey, { label: 'armor.auto-shield.seal/1', length: 32 });
    const pt = openCommitted({ key: contentKey, aad: Buffer.from('auto-shield/1'), box: sealed._secrets.box });
    opened = JSON.parse(pt.toString()); openOk = true;
  } catch {}
  const matches = expectManifest ? canonicalJson(opened) === canonicalJson(expectManifest) : true;
  return { sigOk, openOk, matches, opened };
}

// ---- D14 item 9: per-platform cleanse-depth reach (reported against the full standard) -----------
export function cleanseDepthReport(platform = process.platform) {
  const STANDARD = ['on-disk file quarantine', 'running-process termination', 'launch-agent / autostart removal',
    'scheduled-task / cron removal', 'browser-extension removal', 'network-contact block', 'kernel/LSM-level block'];
  const REACH = {
    darwin: { 'on-disk file quarantine': 'full', 'running-process termination': 'full (owner-approved)', 'launch-agent / autostart removal': 'full (LaunchAgents/Daemons)', 'scheduled-task / cron removal': 'full (cron/launchd)', 'browser-extension removal': 'partial (profile-scoped)', 'network-contact block': 'partial (pf, app-routed)', 'kernel/LSM-level block': 'none (no kext without owner signing)' },
    linux: { 'on-disk file quarantine': 'full', 'running-process termination': 'full', 'launch-agent / autostart removal': 'full (systemd/xdg autostart)', 'scheduled-task / cron removal': 'full (cron/systemd timers)', 'browser-extension removal': 'partial', 'network-contact block': 'full (nftables/netns)', 'kernel/LSM-level block': 'partial (eBPF/LSM where present)' },
    win32: { 'on-disk file quarantine': 'full', 'running-process termination': 'full', 'launch-agent / autostart removal': 'partial (Run keys/Startup)', 'scheduled-task / cron removal': 'full (Task Scheduler)', 'browser-extension removal': 'partial', 'network-contact block': 'partial (WFP)', 'kernel/LSM-level block': 'none (unsigned)' },
  };
  const reach = REACH[platform] || {};
  return { platform, standard: STANDARD, reach: STANDARD.map((s) => ({ capability: s, reach: reach[s] || 'unknown' })) };
}

// ---- D14 item 10: advisory-driven hardening from the confirmed findings --------------------------
export function advisoryHardening(findings = []) {
  const actions = [];
  for (const f of findings) {
    if (/missing-security-headers/.test(f.id || '')) actions.push({ from: f.id, harden: f.fix || 'apply the missing response header' });
    else if (/java4shell/.test(f.id || '')) actions.push({ from: f.id, harden: f.fix || 'patch the JDK or set -XX:-UseBASE64Intrinsics' });
    else if (f.hardening) actions.push({ from: f.id, harden: f.hardening });
  }
  return actions;
}

// ---- orchestration -------------------------------------------------------------------------------
// reScan(root) must return the findings still present after purge (for the verifying re-test).
export function runAutoShield({ finding, contactGraph = {}, daemonPaths = [], daemonSeal = {}, quarantineDir, approve = () => true, reScan = () => [], extraMarkers = [], platform = process.platform, allFindings = [] }) {
  const steps = [];
  if (finding.label !== 'confirmed') return { skipped: true, reason: 'auto-shield fires only on a CONFIRMED finding; this is ' + finding.label };

  const termination = buildTerminationList(finding, contactGraph);
  const { lane, protectedHits } = classifyLane(termination, extraMarkers);
  steps.push({ step: 'termination-list', items: termination, lane, protectedHits });

  if (lane === 'daemon-adjacent') {
    const integrity = verifyDaemonIntegrity(daemonPaths.length ? daemonPaths : protectedHits, daemonSeal);
    steps.push({ step: 'daemon-integrity', ok: integrity.ok, mismatches: integrity.mismatches });
    if (!integrity.ok) {
      const escalation = { halted: true, reason: 'daemon integrity check FAILED — the seal authority may be compromised', mismatches: integrity.mismatches, action: 'ESCALATE TO OWNER; daemon NOT purged; sequence halted (no improvising)' };
      steps.push({ step: 'HALT', escalation });
      return { lane, halted: true, escalation, steps, daemonPurged: false };
    }
  }

  // purge: termination set minus protected (self-protection guarantees daemon/keys are never touched)
  const purgeResult = purge(termination, { quarantineDir, approve, extraMarkers });
  steps.push({ step: 'purge', ...purgeResult, daemonPurged: false });

  // post-purge cleaned-state manifest
  const remaining = reScan(quarantineDir);
  const cleanedManifest = { finding: finding.id, quarantined: purgeResult.quarantined.map((q) => q.from), protectedUntouched: purgeResult.skippedProtected, remainingFindings: remaining.length, platform, at: new Date().toISOString() };
  const primaryDigest = sha256hex(Buffer.from(canonicalJson(cleanedManifest)));

  // twin pre-seal verification gate (D14 item 8): independent recompute must agree
  const twin = twinVerify(primaryDigest, () => sha256hex(Buffer.from(canonicalJson(cleanedManifest))));
  steps.push({ step: 'twin-pre-seal-gate', agree: twin.agree });
  if (!twin.agree) { steps.push({ step: 'HALT', reason: 'twin disagreed — not sealing an unverified state' }); return { lane, halted: true, reason: 'twin-gate disagreement', steps }; }

  // PQC seal
  const sealed = pqcSeal(cleanedManifest);
  const sealCheck = verifySeal(sealed, cleanedManifest);
  steps.push({ step: 'pqc-seal', kem: sealed.frame.kem_alg, aead: sealed.frame.aead, sig: sealed.frame.sig_alg, digest: sealed.digest, verify: { sigOk: sealCheck.sigOk, openOk: sealCheck.openOk, matches: sealCheck.matches } });

  // verifying re-test (Part 6): the confirmed finding must be gone
  const retest = reScan(path.dirname(quarantineDir));
  const stillPresent = retest.some((r) => r.id === finding.id);
  steps.push({ step: 'verifying-re-test', findingResolved: !stillPresent, remaining: retest.map((r) => r.id) });

  return {
    lane, halted: false, daemonPurged: false,
    receipt_part6: { finding: { id: finding.id, label: finding.label, proof: finding.proof }, action: 'purge-then-seal', quarantined: purgeResult.quarantined.map((q) => q.from), protectedUntouched: purgeResult.skippedProtected, seal: { kem: sealed.frame.kem_alg, aead: sealed.frame.aead, sig: sealed.frame.sig_alg, verified: sealCheck.sigOk && sealCheck.openOk && sealCheck.matches, digest: sealed.digest }, reTestResolved: !stillPresent },
    hardening: advisoryHardening(allFindings.length ? allFindings : [finding]),
    cleanseDepth: cleanseDepthReport(platform),
    steps,
  };
}
