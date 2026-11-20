// Scripture Armor — evidence bundle (engagement-layer order 4, 2026-11-19).
//
// Behind every report: the artifacts (extraction proof, chain logs, captures,
// retest + plug receipts — the sealed prove->plug->retest chain) gathered into
// ONE bundle, each artifact hashed and timestamped, the manifest sealed. The
// report references the bundle by id + seal; the bundle IS the chain of custody.
//
// VERIFIABLE WITHOUT TRUSTING THE APP: a third party with the artifact bytes +
// MANIFEST + SEAL recomputes every hash and the manifest digest with nothing but
// SHA-256 — no app, no network, no key needed for integrity. When the owner
// provisions the PQC/Ed25519 release key, inject it as `seal` to upgrade the
// integrity digest to a signature; the recompute path is unchanged.

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { canonicalJson } from './firewall/signing.mjs';

export const EVIDENCE_SCHEMA = 'scripture-armor.evidence-bundle/1';
export const ARTIFACT_KINDS = Object.freeze(['extraction-proof', 'chain-log', 'capture', 'retest-receipt', 'plug-receipt', 'report-ref']);

function sha256(buf) { return crypto.createHash('sha256').update(buf).digest('hex'); }
function toBytes(x) { return Buffer.isBuffer(x) ? x : Buffer.from(typeof x === 'string' ? x : JSON.stringify(x), 'utf8'); }
function now() { return Math.floor(Date.now() / 1000); }

// Default seal: a SHA-256 integrity digest over the canonical manifest. The app
// wraps this in the PQC output seal; inject `seal(manifest)->sealObj` to upgrade.
export function defaultSeal(manifest) {
  return { alg: 'sha256', digest: sha256(Buffer.from(canonicalJson(manifest), 'utf8')), note: 'integrity digest over the canonical manifest; recomputable with SHA-256 alone' };
}

/**
 * Build an evidence bundle from a list of artifacts.
 *   artifacts: [{ name, kind, content (string|Buffer|JSON), at? }]
 * Returns { manifest, seal, blobs } where blobs is name -> Buffer (the bytes).
 */
export function buildEvidenceBundle({ engagementId = null, findingId = null, artifacts = [], createdAt = now(), seal = defaultSeal, bundleId = null } = {}) {
  const blobs = new Map();
  const entries = [];
  const seen = new Set();
  for (const a of artifacts) {
    if (!a || !a.name) throw new Error('evidence refused: each artifact needs a name');
    if (seen.has(a.name)) throw new Error('evidence refused: duplicate artifact name: ' + a.name);
    seen.add(a.name);
    const kind = ARTIFACT_KINDS.includes(a.kind) ? a.kind : 'capture';
    const bytes = toBytes(a.content);
    blobs.set(a.name, bytes);
    entries.push({ name: a.name, kind, sha256: sha256(bytes), size: bytes.length, at: a.at != null ? Number(a.at) : createdAt });
  }
  const manifest = {
    schema: EVIDENCE_SCHEMA,
    bundleId: bundleId || ('ev-' + createdAt.toString(36) + '-' + Math.random().toString(36).slice(2, 8)),
    engagementId, findingId, createdAt,
    artifacts: entries.sort((a, b) => a.name.localeCompare(b.name)),
  };
  return { manifest, seal: seal(manifest), blobs };
}

/**
 * Build a bundle straight from a provePlugRetest chain (active-proof.mjs). Turns
 * each step into artifacts: the PROVE extraction proof + chain log, the PLUG
 * receipt, the RETEST receipt + chain log.
 */
export function bundleFromLoopChain(chain = {}, { engagementId = null, findingId = null, seal = defaultSeal } = {}) {
  const artifacts = [];
  for (const step of (chain.steps || [])) {
    const base = String(step.step || 'step').toLowerCase();
    if (step.step === 'PROVE' || step.step === 'RETEST') {
      if (step.receipt) artifacts.push({ name: base + '-receipt.txt', kind: step.step === 'PROVE' ? 'extraction-proof' : 'retest-receipt', content: String(step.receipt) });
      if (step.chainLog && step.chainLog.length) artifacts.push({ name: base + '-chain-log.json', kind: 'chain-log', content: JSON.stringify(step.chainLog, null, 2) });
      if (step.control) artifacts.push({ name: base + '-control.txt', kind: 'retest-receipt', content: String(step.control) });
    } else if (step.step === 'PLUG') {
      artifacts.push({ name: 'plug-receipt.json', kind: 'plug-receipt', content: JSON.stringify({ purged: step.purged || [], sealed: step.sealed || [], at: step.at || null }, null, 2) });
    }
  }
  artifacts.push({ name: 'chain-outcome.json', kind: 'report-ref', content: JSON.stringify({ outcome: chain.outcome, shipped: chain.shipped, headline: chain.headline }, null, 2) });
  return buildEvidenceBundle({ engagementId, findingId, artifacts, seal });
}

/** Verify an in-memory bundle: recompute every artifact hash + the seal digest. */
export function verifyEvidenceBundle({ manifest, seal, blobs }, { sealer = defaultSeal } = {}) {
  const problems = [];
  if (!manifest || manifest.schema !== EVIDENCE_SCHEMA) return { ok: false, problems: ['not an evidence bundle'] };
  for (const e of manifest.artifacts) {
    const bytes = blobs && (blobs.get ? blobs.get(e.name) : blobs[e.name]);
    if (!bytes) { problems.push('missing artifact bytes: ' + e.name); continue; }
    if (bytes.length !== e.size) problems.push('size mismatch: ' + e.name);
    else if (sha256(bytes) !== e.sha256) problems.push('sha256 mismatch: ' + e.name);
  }
  // Re-seal over the manifest and compare (integrity of the manifest itself).
  const expect = sealer(manifest);
  if (!seal || seal.alg !== expect.alg || seal.digest !== expect.digest) problems.push('seal mismatch (manifest altered or wrong seal)');
  return { ok: problems.length === 0, problems };
}

/** Write a bundle to disk as the on-disk chain of custody. */
export function writeBundleDir(dir, bundle) {
  const art = path.join(dir, 'artifacts');
  fs.mkdirSync(art, { recursive: true });
  for (const [name, bytes] of bundle.blobs) fs.writeFileSync(path.join(art, name), bytes);
  fs.writeFileSync(path.join(dir, 'MANIFEST.json'), JSON.stringify(bundle.manifest, null, 2) + '\n');
  fs.writeFileSync(path.join(dir, 'SEAL.json'), JSON.stringify(bundle.seal, null, 2) + '\n');
  return { dir, manifest: path.join(dir, 'MANIFEST.json'), seal: path.join(dir, 'SEAL.json') };
}

/** Verify a bundle from disk — the independent-verifier path (SHA-256 only). */
export function verifyBundleDir(dir, { sealer = defaultSeal } = {}) {
  const manifest = JSON.parse(fs.readFileSync(path.join(dir, 'MANIFEST.json'), 'utf8'));
  const seal = JSON.parse(fs.readFileSync(path.join(dir, 'SEAL.json'), 'utf8'));
  const blobs = new Map();
  for (const e of manifest.artifacts || []) {
    const p = path.join(dir, 'artifacts', e.name);
    if (fs.existsSync(p)) blobs.set(e.name, fs.readFileSync(p));
  }
  return verifyEvidenceBundle({ manifest, seal, blobs }, { sealer });
}

/** Two-layer record (plain + technical). The report references this. */
export function evidenceBundleRecord(bundle) {
  const m = bundle.manifest;
  return {
    plain: 'Evidence bundle ' + m.bundleId + ' — ' + m.artifacts.length + ' sealed artifact(s) captured ' + new Date(m.createdAt * 1000).toISOString() + '. Anyone can verify it with SHA-256 alone; no need to trust the app.',
    technical: { schema: m.schema, bundleId: m.bundleId, engagementId: m.engagementId, findingId: m.findingId, createdAt: m.createdAt, artifacts: m.artifacts, seal: bundle.seal },
  };
}
