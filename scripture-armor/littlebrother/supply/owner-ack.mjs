#!/usr/bin/env node
// owner-ack.mjs — the OWNER's path to acknowledge scan findings and admit a third-party tool/runtime through the
// supply-chain gate. Before this file existed, the gate could VERIFY an owner acknowledgement but nothing could produce
// one, so admission was impossible by construction. This tool adds no new trust and lowers no requirement: every
// record it drafts lists exactly what the gate computes (findingsToAcknowledge / the recorded licence decision), and
// `apply` stores a record only after the gate's own verifiers accept it under the pinned owner key.
//
//   keygen  --private <file>                     owner key pair; private key PKCS#8, passphrase-encrypted (aes-256-cbc)
//   draft-ack        --tool T --platform P --out F   unsigned acknowledgement of EVERY current scan finding
//   draft-admission  --tool T --platform P --out F   unsigned admission (tool, platform, bytes, licence decision 'yes')
//   sign    --draft F --private K --by NAME --statement TEXT --out F2
//   apply   --tool T --platform P (--ack F | --admission F)   verify with the pinned key, then record + recompute state
//   status  --tool T --platform P                gate decision and packaging admission, with every reason
//   sign-batch  --dir D --private K --by NAME --statement TEXT [--exclude t1,t2]
//                                                ONE passphrase entry + ONE typed confirmation signs every UNSIGNED
//                                                draft in the review folder D into *.signed.json (see below)
//   apply-batch --dir D                          verify every *.signed.json under the pinned key and record per entry
//                                                (all or nothing); prints what was admitted and what was refused, and why
//
// Options: --inventory <file> (default the gate's inventory.json), --owner-key <pub.pem> (default the pinned
// littlebrother/supply/owner-ack-key.pub.pem; for tests only), --passphrase-stdin (scripted use; tests: the passphrase
// is the first stdin line and, for sign-batch, the typed confirmation is the second).
// Installing the PUBLIC key at littlebrother/supply/owner-ack-key.pub.pem is a deliberate owner action (copy the
// keygen's .pub.pem there and commit it); this tool never does it.
import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import { generateKeyPairSync, createPrivateKey, createPublicKey, sign as cryptoSign, createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import {
  OWNER_ACK_SCHEMA, ADMISSION_SCHEMA, OWNER_ACK_KEY_FILE, canonicalJson, findingsToAcknowledge, verifyOwnerAck,
  verifyAdmission, decide, packagingAdmission, loadInventory, recordInventory, readOwnerKey,
} from '../../lb-supply-gate.mjs';

const INVENTORY_DEFAULT = path.join(path.dirname(fileURLToPath(import.meta.url)), 'inventory.json');
const fail = (code, msg) => { const e = new Error(`${code}: ${msg}`); e.code = code; throw e; };

export function keyFingerprint(publicPem) {
  const der = createPublicKey(publicPem).export({ type: 'spki', format: 'der' });
  return createHash('sha256').update(der).digest('hex');
}

export function keygen({ privateFile, passphrase }) {
  if (!passphrase || passphrase.length < 12) fail('PASSPHRASE_TOO_WEAK', 'use at least 12 characters');
  if (fs.existsSync(privateFile)) fail('KEY_EXISTS', `${privateFile} exists; refusing to overwrite an owner key`);
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const priv = privateKey.export({ type: 'pkcs8', format: 'pem', cipher: 'aes-256-cbc', passphrase });
  const pub = publicKey.export({ type: 'spki', format: 'pem' });
  fs.writeFileSync(privateFile, priv, { mode: 0o600, flag: 'wx' });
  fs.writeFileSync(`${privateFile}.pub.pem`, pub, { mode: 0o644, flag: 'wx' });
  return { privateFile, publicFile: `${privateFile}.pub.pem`, fingerprint: keyFingerprint(pub) };
}

function record(inventoryFile, tool, platform) {
  const rec = loadInventory(inventoryFile).tools?.[tool]?.[platform];
  if (!rec) fail('NO_RECORD', `no supply-gate record for ${tool}/${platform} in ${inventoryFile}`);
  return rec;
}

export function draftAck({ inventoryFile, tool, platform }) {
  const rec = record(inventoryFile, tool, platform);
  const findings = findingsToAcknowledge(rec.scans ?? []);
  return { schema: OWNER_ACK_SCHEMA, tool, platform, artifact_sha256: rec.origin?.sha256 ?? null, findings,
    acknowledged_by: '', acknowledged_at: '', statement: '' };
}

export function draftAdmission({ inventoryFile, tool, platform }) {
  const rec = record(inventoryFile, tool, platform);
  const lic = rec.licence ?? {};
  if (lic.redistribution !== 'yes') fail('LICENCE_NOT_CLEARED', `recorded licence decision for ${tool}/${platform} is '${lic.redistribution ?? 'none'}'; an admission requires an evidence-backed 'yes' first`);
  return { schema: ADMISSION_SCHEMA, tool, platform, artifact_sha256: rec.origin?.sha256 ?? null, licence_decision: 'yes',
    licence_evidence_sha256: (lic.evidence ?? []).map((e) => e.sha256).sort(), acknowledged_by: '', acknowledged_at: '', statement: '' };
}

/**
 * SIGN-TIME FINGERPRINT (owner order 2026-11-20): before anything is signed, the fingerprint of the key ABOUT to sign
 * is printed and matched against the pinned owner key (littlebrother/supply/owner-ack-key.pub.pem, 47dd256c…cadf).
 * A mismatch — or no pinned key — refuses, so a wrong key copy can never produce a signature.
 */
export function pinnedSigner(privateKey, pinnedPem, { log = (m) => process.stderr.write(`${m}\n`) } = {}) {
  if (!pinnedPem) fail('KEY_NOT_PINNED', 'no pinned owner key (littlebrother/supply/owner-ack-key.pub.pem); nothing was signed');
  const signing = keyFingerprint(createPublicKey(privateKey).export({ type: 'spki', format: 'pem' }));
  const pinned = keyFingerprint(pinnedPem);
  log(`signing key fingerprint: ${signing}`); log(`pinned owner fingerprint: ${pinned}`);
  if (signing !== pinned) fail('KEY_MISMATCH', `the key about to sign (${signing.slice(0, 16)}…) is not the pinned owner key (${pinned.slice(0, 16)}…); nothing was signed`);
  log('fingerprints match — signing');
  return signing;
}

export function signDraft({ draft, privatePem, passphrase, by, statement, now = () => new Date(), pinnedPem = readOwnerKey(OWNER_ACK_KEY_FILE), log }) {
  if (!by || !statement) fail('SIGN_FIELDS', 'an acknowledgement must name who (--by) and what (--statement)');
  if (![OWNER_ACK_SCHEMA, ADMISSION_SCHEMA].includes(draft?.schema)) fail('NOT_A_DRAFT', 'not an acknowledgement or admission draft');
  const body = { ...draft, acknowledged_by: by, acknowledged_at: now().toISOString(), statement };
  delete body.signature;
  const key = createPrivateKey({ key: privatePem, passphrase });
  pinnedSigner(key, pinnedPem, log ? { log } : {});
  return { ...body, signature: cryptoSign(null, Buffer.from(canonicalJson(body)), key).toString('base64') };
}

/** Verify with the pinned key and the gate's own verifiers; store only if valid; recompute the gate status. */
export function apply({ inventoryFile, tool, platform, ack = null, admission = null, ownerKeyPem }) {
  const rec = structuredClone(record(inventoryFile, tool, platform));
  if (ack) {
    const v = verifyOwnerAck(ack, { tool, artifactSha256: rec.origin?.sha256, findings: findingsToAcknowledge(rec.scans ?? []), ownerKeyPem });
    if (!v.valid) return { applied: false, reasons: v.reasons };
    rec.scanAck = ack;
  }
  if (admission) {
    const v = verifyAdmission(admission, { tool, platform, artifactSha256: rec.origin?.sha256, licence: rec.licence ?? {}, ownerKeyPem });
    if (!v.valid) return { applied: false, reasons: v.reasons };
    rec.admission = admission;
  }
  const d = decide(rec, { ack: rec.scanAck ?? null, ownerKeyPem });
  const securityClear = d.status === 'admitted' || d.status === 'owner-released';
  rec.gate = { ...(rec.gate ?? {}), status: securityClear && rec.admission ? 'admitted' : d.status, decidedAt: new Date().toISOString(), reasons: d.reasons };
  recordInventory(tool, platform, rec, inventoryFile);
  // The package step re-verifies everything again against the EXACT bytes its catalog pins (packagingAdmission);
  // report that decision for every scanned file so the owner sees which bytes would package.
  const packaging = Object.fromEntries((rec.scans ?? []).map((s) => [s.path, packagingAdmission(rec, { tool, platform, sha256: s.sha256, ownerKeyPem })]));
  return { applied: true, gate: rec.gate.status, packaging };
}

export function status({ inventoryFile, tool, platform, ownerKeyPem }) {
  const rec = record(inventoryFile, tool, platform);
  return { decision: decide(rec, { ack: rec.scanAck ?? null, ownerKeyPem }), packaging: packagingAdmission(rec, { tool, platform, sha256: rec.origin?.sha256, ownerKeyPem }),
    findingsToAcknowledge: findingsToAcknowledge(rec.scans ?? []).length, ownerKeyProvisioned: Boolean(ownerKeyPem) };
}

// ---------------------------------------------------------------------------------------------------------------
// One-sitting batch (2026-11-18): the owner reviews a folder of drafts, then signs every draft with ONE passphrase
// entry and ONE typed confirmation, and applies them in one step. Lowers no requirement: every signed record is still
// verified by the gate's own verifyOwnerAck / verifyAdmission under the PINNED key, a provenance failure is still
// refused whatever is signed, and a licence decision is recorded ONLY together with a valid owner-signed admission
// that names exactly the licence proposal's evidence files.
//
// Batch folder layout: <dir>/<entry>/licence-proposal.json   (schema PROPOSAL_SCHEMA: tool, platform, artifact bytes,
//                                                            licence evidence path+sha256, obligations; `decision`
//                                                            stays null — the owner decides by signing the admission)
//                      <dir>/<entry>/ack.UNSIGNED.json        exactly draftAck() output
//                      <dir>/<entry>/admission.UNSIGNED.json  exactly draftAdmission() output for a 'yes' with that evidence
// sign-batch writes ack.signed.json / admission.signed.json next to them; apply-batch reads ONLY *.signed.json.
export const PROPOSAL_SCHEMA = 'scripture-armor.lb-supply-licence-proposal/1';
export const BATCH_DRAFTS = Object.freeze({ ack: 'ack.UNSIGNED.json', admission: 'admission.UNSIGNED.json' });
export const BATCH_SIGNED = Object.freeze({ ack: 'ack.signed.json', admission: 'admission.signed.json' });
const HEX64 = /^[a-f0-9]{64}$/;
/** sha256 of the canonical JSON of a licence proposal (bound into each signed admission's statement). */
export const proposalDigest = (p) => createHash('sha256').update(canonicalJson(p)).digest('hex');
const proposalTag = (digest) => `[licence proposal sha256:${digest}]`;
const sortedShas = (list) => [...(list ?? [])].map(String).sort();
const readJson = (f) => JSON.parse(fs.readFileSync(f, 'utf8'));

/** The admission draft a proposal implies: draftAdmission() output for licence 'yes' with exactly the proposal's evidence. */
export function admissionDraftFor(rec, proposal) {
  return { schema: ADMISSION_SCHEMA, tool: proposal.tool, platform: proposal.platform, artifact_sha256: rec.origin?.sha256 ?? null, licence_decision: 'yes',
    licence_evidence_sha256: (proposal.evidence ?? []).map((e) => e.sha256).sort(), acknowledged_by: '', acknowledged_at: '', statement: '' };
}

/** Problems with a licence proposal against the gate record (empty = consistent). */
export function proposalProblems(proposal, rec) {
  const bad = [];
  if (proposal?.schema !== PROPOSAL_SCHEMA) return ['not a licence proposal'];
  if (!rec) return [`no supply-gate record for ${proposal.tool}/${proposal.platform}`];
  if (proposal.artifact_sha256 !== rec.origin?.sha256) bad.push('proposal names different artifact bytes than the gate record');
  if (proposal.decision !== null && proposal.decision !== undefined) bad.push('proposal.decision must stay null: the owner decides by signing the admission, never by editing a file');
  for (const e of proposal.evidence ?? []) if (!e?.path || !HEX64.test(e?.sha256 ?? '')) bad.push(`malformed evidence entry ${JSON.stringify(e)}`);
  return bad;
}

/** Read and check a batch folder against the inventory. Never writes. */
export function readBatch({ dir, inventoryFile }) {
  const inv = loadInventory(inventoryFile);
  const entries = [];
  for (const name of fs.readdirSync(dir).sort()) {
    const ed = path.join(dir, name); const pf = path.join(ed, 'licence-proposal.json');
    if (!fs.statSync(ed).isDirectory() || !fs.existsSync(pf)) continue;
    const proposal = readJson(pf);
    const rec = inv.tools?.[proposal.tool]?.[proposal.platform] ?? null;
    const problems = proposalProblems(proposal, rec);
    const drafts = {};
    for (const [kind, file] of Object.entries(BATCH_DRAFTS)) {
      const f = path.join(ed, file); if (!fs.existsSync(f)) continue;
      const draft = readJson(f); drafts[kind] = { file: f, draft };
      if (!rec) continue;
      // The draft must be EXACTLY what the gate computes now: a dropped finding or an edited field refuses the batch.
      const want = kind === 'ack' ? { ...draftAck({ inventoryFile, tool: proposal.tool, platform: proposal.platform }) } : admissionDraftFor(rec, proposal);
      if (canonicalJson(draft) !== canonicalJson(want)) problems.push(`${file} differs from what the gate computes now (tampered or stale draft)`);
      if (kind === 'admission' && !(proposal.evidence ?? []).length) problems.push('an admission draft needs licence evidence in the proposal');
    }
    const d0 = rec ? decide(rec, {}) : null;
    const findings = rec ? findingsToAcknowledge(rec.scans ?? []) : [];
    const bySeverity = {}; for (const f of findings) bySeverity[f.severity] = (bySeverity[f.severity] ?? 0) + 1;
    entries.push({ name, dir: ed, tool: proposal.tool, platform: proposal.platform, proposal, digest: proposalDigest(proposal), drafts, problems,
      findings: findings.length, bySeverity, unacknowledgeable: d0?.status === 'quarantined' && d0?.releasable === false ? d0.reasons.filter((r) => !(rec.scans ?? []).some((s) => r.startsWith(`${s.path}:`))) : [] });
  }
  return entries;
}

/** Plain-text summary the owner reads before typing the confirmation. */
export function batchSummary(entries, { exclude = [] } = {}) {
  const sel = entries.filter((e) => !exclude.includes(e.tool) && !exclude.includes(e.name));
  const n = sel.reduce((a, e) => a + Object.keys(e.drafts).length, 0);
  const lines = [`ONE-SITTING SIGNING — ${sel.length} entries, ${n} drafts to sign${exclude.length ? ` (excluded: ${exclude.join(', ')})` : ''}`, ''];
  for (const e of sel) {
    const sev = Object.entries(e.bySeverity).map(([k, v]) => `${k} ${v}`).join(', ') || 'none';
    const adm = e.drafts.admission ? `LICENCE DECISION 'yes' (${e.proposal.licence?.spdx ?? '?'}; ${e.proposal.evidence.length} evidence file(s))` : 'no admission (no licence decision made)';
    lines.push(`- ${e.tool}/${e.platform} ${e.proposal.version ?? ''}: ack of ${e.findings} finding(s) [${sev}]${e.drafts.ack ? '' : ' (no ack draft)'}; ${adm}`);
    if (e.proposal.recommendation) lines.push(`    recommendation: ${e.proposal.recommendation}`);
    for (const r of e.unacknowledgeable) lines.push(`    WILL BE REFUSED at apply (not acknowledgeable): ${r}`);
  }
  const confirmation = `SIGN ${n} DRAFTS FOR ${sel.length} ENTRIES`;
  lines.push('', `To sign all of the above, type exactly: ${confirmation}`);
  return { text: lines.join('\n'), confirmation, selected: sel, drafts: n };
}

/**
 * Sign every UNSIGNED draft in the batch with one passphrase. `confirm(summary)` must return the typed confirmation.
 * Order: decrypt the key (a wrong passphrase stops here), check every draft (any problem stops here), show the
 * summary and require the exact confirmation, refuse if any .signed.json exists, then sign all and write all.
 */
export async function signBatch({ dir, inventoryFile, privatePem, passphrase, by, statement, confirm, exclude = [], now = () => new Date(), pinnedPem = readOwnerKey(OWNER_ACK_KEY_FILE), log }) {
  if (!by || !statement) fail('SIGN_FIELDS', 'a batch signature must name who (--by) and what (--statement)');
  let key; try { key = createPrivateKey({ key: privatePem, passphrase }); } catch { fail('BAD_PASSPHRASE', 'the passphrase does not unlock this private key; nothing was signed'); }
  pinnedSigner(key, pinnedPem, log ? { log } : {});
  const entries = readBatch({ dir, inventoryFile });
  const problems = entries.flatMap((e) => e.problems.map((p) => `${e.name}: ${p}`));
  if (problems.length) fail('BATCH_REFUSED', `nothing was signed:\n  ${problems.join('\n  ')}`);
  const summary = batchSummary(entries, { exclude });
  if (!summary.drafts) fail('BATCH_EMPTY', 'no drafts to sign');
  const typed = String(await confirm(summary) ?? '').trim();
  if (typed !== summary.confirmation) fail('NOT_CONFIRMED', 'confirmation not typed exactly; nothing was signed');
  const at = now();
  const out = [];
  for (const e of summary.selected) {
    for (const [kind, { draft }] of Object.entries(e.drafts)) {
      const dest = path.join(e.dir, BATCH_SIGNED[kind]);
      if (fs.existsSync(dest)) fail('SIGNED_EXISTS', `${dest} exists; refusing to overwrite (nothing was signed)`);
      // An admission's statement carries the proposal digest, so the signature also covers obligations and evidence paths.
      const st = kind === 'admission' ? `${statement} ${proposalTag(e.digest)}` : statement;
      const body = { ...draft, acknowledged_by: by, acknowledged_at: at.toISOString(), statement: st };
      out.push({ dest, signed: { ...body, signature: cryptoSign(null, Buffer.from(canonicalJson(body)), key).toString('base64') } });
    }
  }
  for (const o of out) fs.writeFileSync(o.dest, `${JSON.stringify(o.signed, null, 2)}\n`, { flag: 'wx', mode: 0o644 });
  return { signed: out.map((o) => o.dest), entries: summary.selected.length, drafts: out.length };
}

/**
 * Apply every SIGNED record in the batch through the gate's own verifiers under the pinned key. Per entry it is all or
 * nothing: every signed file present must verify, or nothing is recorded for that entry. A licence decision
 * (redistribution 'yes' + the proposal's evidence) is recorded ONLY together with a valid owner-signed admission whose
 * licence_evidence_sha256 equals the proposal's evidence and whose statement names the proposal's digest.
 * UNSIGNED drafts are never read. Returns one result per entry: admitted | security-released | refused | not-signed.
 */
export function applyBatch({ dir, inventoryFile, ownerKeyPem }) {
  const results = [];
  for (const name of fs.readdirSync(dir).sort()) {
    const ed = path.join(dir, name); const pf = path.join(ed, 'licence-proposal.json');
    if (!fs.statSync(ed).isDirectory() || !fs.existsSync(pf)) continue;
    const proposal = readJson(pf); const { tool, platform } = proposal;
    const res = { entry: name, tool, platform, result: 'refused', recorded: false, reasons: [] };
    results.push(res);
    const rec0 = loadInventory(inventoryFile).tools?.[tool]?.[platform] ?? null; // re-read: earlier entries were recorded
    const signed = Object.fromEntries(Object.entries(BATCH_SIGNED).filter(([, f]) => fs.existsSync(path.join(ed, f))).map(([k, f]) => [k, readJson(path.join(ed, f))]));
    if (!Object.keys(signed).length) { res.result = 'not-signed'; res.reasons.push('no signed acknowledgement or admission (UNSIGNED drafts are never applied)'); continue; }
    const pp = proposalProblems(proposal, rec0);
    if (pp.length) { res.reasons.push(...pp); continue; }
    if (!ownerKeyPem) { res.reasons.push('owner key not provisioned (littlebrother/supply/owner-ack-key.pub.pem): nothing can be applied'); continue; }
    const rec = structuredClone(rec0);
    const d0 = decide(rec, {});
    if (d0.status === 'quarantined' && d0.releasable === false) {
      res.reasons.push(...d0.reasons.filter((r) => !(rec.scans ?? []).some((s) => r.startsWith(`${s.path}:`))).map((r) => `not acknowledgeable (provenance/extraction): ${r}`));
      continue;
    }
    if (signed.ack) {
      const v = verifyOwnerAck(signed.ack, { tool, artifactSha256: rec.origin?.sha256, findings: findingsToAcknowledge(rec.scans ?? []), ownerKeyPem });
      if (signed.ack.platform !== undefined && signed.ack.platform !== platform) v.reasons.push('acknowledgement names a different platform');
      if (v.reasons.length) res.reasons.push(...v.reasons.map((r) => `ack: ${r}`));
    }
    let licence = null;
    if (signed.admission) {
      const adm = signed.admission; const digest = proposalDigest(proposal);
      if (!(proposal.evidence ?? []).length) res.reasons.push('admission: the licence proposal has no licence-file evidence; a licence \'yes\' cannot be recorded');
      if (JSON.stringify(sortedShas(adm.licence_evidence_sha256)) !== JSON.stringify(sortedShas((proposal.evidence ?? []).map((e) => e.sha256)))) res.reasons.push('admission: licence_evidence_sha256 does not match the licence proposal\'s evidence');
      if (!String(adm.statement ?? '').includes(proposalTag(digest))) res.reasons.push('admission: the signed statement does not name this licence proposal (proposal edited after signing, or signed outside sign-batch)');
      licence = { ...(rec.licence ?? {}), redistribution: 'yes', evidence: (proposal.evidence ?? []).map((e) => ({ path: e.path, sha256: e.sha256, ...(e.size ? { size: e.size } : {}) })),
        decidedBy: adm.acknowledged_by, decidedAt: adm.acknowledged_at, decisionBasis: 'owner-signed admission (owner-ack.mjs apply-batch)', proposalSha256: digest,
        ...(proposal.obligations ? { obligations: proposal.obligations } : {}) };
      const v = verifyAdmission(adm, { tool, platform, artifactSha256: rec.origin?.sha256, licence, ownerKeyPem });
      if (!v.valid) res.reasons.push(...v.reasons.map((r) => `admission: ${r}`));
    }
    if (signed.admission && !signed.ack && findingsToAcknowledge(rec.scans ?? []).length) res.reasons.push(`admission without a signed acknowledgement of the ${findingsToAcknowledge(rec.scans ?? []).length} scan finding(s): security would not clear`);
    if (res.reasons.length) continue; // all or nothing: nothing recorded for this entry
    if (signed.ack) rec.scanAck = signed.ack;
    if (signed.admission) { rec.licence = licence; rec.admission = signed.admission; }
    const d = decide(rec, { ack: rec.scanAck ?? null, ownerKeyPem });
    const securityClear = d.status === 'admitted' || d.status === 'owner-released';
    rec.gate = { ...(rec.gate ?? {}), status: securityClear && rec.admission ? 'admitted' : d.status, decidedAt: new Date().toISOString(), reasons: d.reasons, appliedFrom: `owner-ack.mjs apply-batch (${name})` };
    recordInventory(tool, platform, rec, inventoryFile);
    res.recorded = true;
    const files = (rec.scans ?? []).filter((s) => !s.path.startsWith('(archive) '));
    const pk = files.map((s) => packagingAdmission(rec, { tool, platform, sha256: s.sha256, ownerKeyPem }));
    res.result = rec.gate.status === 'admitted' ? 'admitted' : securityClear ? 'security-released' : 'refused';
    res.gate = rec.gate.status;
    res.packaging = { admittedFiles: pk.filter((p) => p.admitted).length, files: files.length, ...(pk.some((p) => !p.admitted) ? { firstRefusal: pk.find((p) => !p.admitted).reasons.slice(0, 3) } : {}) };
    if (res.result === 'refused') res.reasons.push(...d.reasons.slice(0, 5));
  }
  return results;
}

let stdinIter = null;
async function stdinLine() {
  stdinIter ??= readline.createInterface({ input: process.stdin })[Symbol.asyncIterator]();
  const { value, done } = await stdinIter.next(); return done ? '' : value;
}
async function readLineTty(prompt) {
  const rl = readline.createInterface({ input: process.stdin, output: process.stderr });
  return new Promise((res) => rl.question(prompt, (a) => { rl.close(); res(a); }));
}

async function readSecret(prompt, fromStdin) {
  if (fromStdin) return stdinLine();
  if (!process.stdin.isTTY) fail('NO_TTY', 'run in a terminal (the passphrase is read without echo) or pass --passphrase-stdin');
  process.stderr.write(`${prompt}: `);
  return new Promise((res) => { let b = ''; process.stdin.setRawMode(true); process.stdin.resume(); process.stdin.setEncoding('utf8');
    process.stdin.on('data', function on(ch) { for (const c of ch) { if (c === '\r' || c === '\n') { process.stdin.setRawMode(false); process.stdin.pause(); process.stdin.off('data', on); process.stderr.write('\n'); res(b); return; } if (c === '\u0003') process.exit(130); b = c === '\u007f' ? b.slice(0, -1) : b + c; } }); });
}

async function main(argv) {
  const [cmd, ...rest] = argv; const f = {};
  for (let i = 0; i < rest.length; i++) if (rest[i].startsWith('--')) f[rest[i].slice(2)] = rest[i + 1] && !rest[i + 1].startsWith('--') ? rest[++i] : true;
  const inventoryFile = f.inventory ? path.resolve(f.inventory) : INVENTORY_DEFAULT;
  const ownerKeyPem = f['owner-key'] ? fs.readFileSync(path.resolve(f['owner-key']), 'utf8') : readOwnerKey(OWNER_ACK_KEY_FILE);
  const out = (o) => process.stdout.write(`${JSON.stringify(o, null, 2)}\n`);
  const writeOut = (o) => { if (!f.out) fail('USAGE', '--out <file> required'); fs.writeFileSync(path.resolve(f.out), `${JSON.stringify(o, null, 2)}\n`, { flag: 'wx' }); return path.resolve(f.out); };
  if (cmd === 'keygen') { const pass = await readSecret('new owner key passphrase', f['passphrase-stdin']); out(keygen({ privateFile: path.resolve(f.private), passphrase: pass })); return 0; }
  if (cmd === 'draft-ack') { const d = draftAck({ inventoryFile, tool: f.tool, platform: f.platform }); out({ written: writeOut(d), findings: d.findings.length }); return 0; }
  if (cmd === 'draft-admission') { const d = draftAdmission({ inventoryFile, tool: f.tool, platform: f.platform }); out({ written: writeOut(d) }); return 0; }
  if (cmd === 'sign') {
    const draft = JSON.parse(fs.readFileSync(path.resolve(f.draft), 'utf8'));
    const pass = await readSecret('owner key passphrase', f['passphrase-stdin']);
    const signed = signDraft({ draft, privatePem: fs.readFileSync(path.resolve(f.private), 'utf8'), passphrase: pass, by: f.by, statement: f.statement, pinnedPem: ownerKeyPem });
    out({ written: writeOut(signed) }); return 0;
  }
  if (cmd === 'apply') {
    const read = (k) => (f[k] ? JSON.parse(fs.readFileSync(path.resolve(f[k]), 'utf8')) : null);
    const r = apply({ inventoryFile, tool: f.tool, platform: f.platform, ack: read('ack'), admission: read('admission'), ownerKeyPem });
    out(r); return r.applied ? 0 : 1;
  }
  if (cmd === 'sign-batch') {
    if (!f.dir || !f.private) fail('USAGE', 'sign-batch --dir <review folder> --private <owner key> --by NAME --statement TEXT [--exclude a,b]');
    const pass = await readSecret('owner key passphrase (asked once for the whole batch)', f['passphrase-stdin']);
    const r = await signBatch({ dir: path.resolve(f.dir), inventoryFile, privatePem: fs.readFileSync(path.resolve(f.private), 'utf8'), passphrase: pass, by: f.by, statement: f.statement, pinnedPem: ownerKeyPem,
      exclude: typeof f.exclude === 'string' ? f.exclude.split(',').map((x) => x.trim()).filter(Boolean) : [],
      confirm: async (s) => { process.stderr.write(`${s.text}\n`); return f['passphrase-stdin'] ? stdinLine() : readLineTty('> '); } });
    out(r); return 0;
  }
  if (cmd === 'apply-batch') {
    if (!f.dir) fail('USAGE', 'apply-batch --dir <review folder>');
    const results = applyBatch({ dir: path.resolve(f.dir), inventoryFile, ownerKeyPem });
    const count = (k) => results.filter((x) => x.result === k).length;
    out({ inventory: inventoryFile, admitted: count('admitted'), securityReleased: count('security-released'), refused: count('refused'), notSigned: count('not-signed'), results });
    return results.some((x) => x.result === 'refused') ? 1 : 0;
  }
  if (cmd === 'status') { out(status({ inventoryFile, tool: f.tool, platform: f.platform, ownerKeyPem })); return 0; }
  process.stderr.write('usage: owner-ack.mjs keygen|draft-ack|draft-admission|sign|apply|status|sign-batch|apply-batch … (see header)\n'); return 2;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).then((c) => { process.exitCode = c; }, (e) => { process.stderr.write(`${e.message}\n`); process.exitCode = 1; });
}
