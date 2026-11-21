// One-sitting batch signing (owner-ack.mjs sign-batch / apply-batch). Synthetic gate records and TEST keys generated
// in-test only (never the owner's key, never the real inventory). Proves the batch path lowers no requirement:
// one passphrase + one typed confirmation, every record still verified by the gate's own verifiers under the pinned
// key, a licence decision recorded only with a matching owner-signed admission, provenance failures still refused.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { keygen, draftAck, admissionDraftFor, signBatch, applyBatch, signDraft, readBatch, PROPOSAL_SCHEMA, BATCH_DRAFTS, BATCH_SIGNED } from '../littlebrother/supply/owner-ack.mjs';
import { INVENTORY_SCHEMA, packagingAdmission, decide } from '../lb-supply-gate.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PASS = 'TEST owner passphrase 2026';
const P = 'darwin-arm64';
const hex = (c) => c.repeat(64);

function rec(tool, { artifact, bin, checksum = 'verified', licSha }) {
  return {
    tool, platform: P, origin: { sha256: artifact, url: `https://example.invalid/${tool}.tgz` }, checksum: { status: checksum }, signatures: [{ kind: 'sha256', status: 'verified' }],
    scans: [
      { path: `(archive) ${tool}.tgz`, sha256: artifact, scan: { verdict: 'not-applicable', findings: [] } },
      { path: tool, sha256: bin, scan: { verdict: 'critical', findings: [{ rule: 'sink-reachability', severity: 'critical', location: 'runtime.osinit_hack_trampoline -> execve' }, { rule: 'dangerous-import', severity: 'high', location: 'import: socket' }] } },
    ],
    notices: [{ path: 'LICENSE', sha256: licSha, size: 1000 }], licence: { spdx: 'MIT', class: 'permissive' }, gate: { status: 'quarantined' },
  };
}

/** Synthetic inventory + review folder (the same layout owner-review.mjs writes) + a TEST key pair. */
function fixture(t) {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'owner-batch-TEST-'));
  t.after(() => fs.rmSync(d, { recursive: true, force: true }));
  const tools = {
    alpha: rec('alpha', { artifact: hex('a'), bin: hex('b'), licSha: hex('c') }),
    beta: rec('beta', { artifact: hex('d'), bin: hex('e'), licSha: hex('f') }),
    // provenance failure: checksum mismatch — never acknowledgeable, whatever is signed
    gamma: rec('gamma', { artifact: hex('1'), bin: hex('2'), licSha: hex('3'), checksum: 'mismatch' }),
  };
  const inventoryFile = path.join(d, 'inventory.json');
  fs.writeFileSync(inventoryFile, JSON.stringify({ schema: INVENTORY_SCHEMA, tools: Object.fromEntries(Object.entries(tools).map(([k, v]) => [k, { [P]: v }])) }, null, 2));
  const dir = path.join(d, 'review');
  for (const [tool, r] of Object.entries(tools)) {
    const ed = path.join(dir, tool); fs.mkdirSync(ed, { recursive: true });
    const proposal = { schema: PROPOSAL_SCHEMA, tool, platform: P, version: '1.0.0', artifact_sha256: r.origin.sha256, licence: { spdx: 'MIT', class: 'permissive' },
      evidence: r.notices.map((n) => ({ path: n.path, sha256: n.sha256, size: n.size })), obligations: ['ship LICENSE'], proposed_decision: 'yes', recommendation: 'TEST', decision: null };
    fs.writeFileSync(path.join(ed, 'licence-proposal.json'), JSON.stringify(proposal, null, 2));
    fs.writeFileSync(path.join(ed, BATCH_DRAFTS.ack), JSON.stringify(draftAck({ inventoryFile, tool, platform: P }), null, 2));
    fs.writeFileSync(path.join(ed, BATCH_DRAFTS.admission), JSON.stringify(admissionDraftFor(r, proposal), null, 2));
  }
  const k = keygen({ privateFile: path.join(d, 'TEST-owner.key'), passphrase: PASS });
  return { d, dir, inventoryFile, k, priv: fs.readFileSync(k.privateFile, 'utf8'), pub: fs.readFileSync(k.publicFile, 'utf8') };
}
const confirmExactly = async (s) => s.confirmation;
const sign = (f, extra = {}) => signBatch({ dir: f.dir, inventoryFile: f.inventoryFile, privatePem: f.priv, pinnedPem: f.pub, log: () => {}, passphrase: PASS, by: 'TEST owner', statement: 'TEST batch review', confirm: confirmExactly, ...extra });
const signedFiles = (dir) => fs.readdirSync(dir, { recursive: true }).filter((p) => String(p).endsWith('.signed.json'));
const invRec = (f, tool) => JSON.parse(fs.readFileSync(f.inventoryFile, 'utf8')).tools[tool][P];

test('batch round trip: one passphrase, one confirmation; admitted tools package, licence recorded with the proposal evidence', async (t) => {
  const f = fixture(t);
  let shown = null;
  const r = await sign(f, { confirm: async (s) => { shown = s; return s.confirmation; } });
  assert.equal(r.drafts, 6); assert.equal(signedFiles(f.dir).length, 6);
  assert.match(shown.text, /alpha\/darwin-arm64 1\.0\.0: ack of 2 finding\(s\) \[critical 1, high 1\]; LICENCE DECISION 'yes' \(MIT; 1 evidence file\(s\)\)/);
  assert.match(shown.text, /gamma[\s\S]*WILL BE REFUSED at apply \(not acknowledgeable\): checksum mismatch/);
  assert.equal(shown.confirmation, 'SIGN 6 DRAFTS FOR 3 ENTRIES');
  const res = applyBatch({ dir: f.dir, inventoryFile: f.inventoryFile, ownerKeyPem: f.pub });
  const by = Object.fromEntries(res.map((x) => [x.tool, x]));
  assert.equal(by.alpha.result, 'admitted', JSON.stringify(by.alpha)); assert.equal(by.beta.result, 'admitted');
  const a = invRec(f, 'alpha');
  assert.equal(a.licence.redistribution, 'yes'); assert.deepEqual(a.licence.evidence.map((e) => e.sha256), [hex('c')]); assert.equal(a.licence.decidedBy, 'TEST owner');
  assert.equal(packagingAdmission(a, { tool: 'alpha', platform: P, sha256: hex('b'), ownerKeyPem: f.pub }).admitted, true);
  assert.equal(packagingAdmission(a, { tool: 'alpha', platform: P, sha256: hex('9'), ownerKeyPem: f.pub }).admitted, false, 'bytes the gate never scanned never package');
  // a different (non-pinned) key: the same signed files do not verify
  const other = keygen({ privateFile: path.join(f.d, 'other.key'), passphrase: PASS });
  assert.equal(packagingAdmission(a, { tool: 'alpha', platform: P, sha256: hex('b'), ownerKeyPem: fs.readFileSync(other.publicFile, 'utf8') }).admitted, false);
});

test('a provenance-failure tool is still refused with valid signatures, and nothing is recorded for it', async (t) => {
  const f = fixture(t);
  const before = JSON.stringify(invRec(f, 'gamma'));
  await sign(f);
  const g = applyBatch({ dir: f.dir, inventoryFile: f.inventoryFile, ownerKeyPem: f.pub }).find((x) => x.tool === 'gamma');
  assert.equal(g.result, 'refused'); assert.equal(g.recorded, false); assert.match(g.reasons.join(';'), /not acknowledgeable.*checksum mismatch/);
  assert.equal(JSON.stringify(invRec(f, 'gamma')), before, 'no licence decision, ack or admission recorded for a provenance failure');
  const rg = invRec(f, 'gamma');
  assert.equal(decide(rg, { ownerKeyPem: f.pub }).status, 'quarantined');
});

test('wrong passphrase: refused before anything is shown or signed', async (t) => {
  const f = fixture(t);
  let asked = false;
  await assert.rejects(signBatch({ dir: f.dir, inventoryFile: f.inventoryFile, privatePem: f.priv, pinnedPem: f.pub, log: () => {}, passphrase: 'wrong passphrase 999', by: 'TEST owner', statement: 's', confirm: async () => { asked = true; return ''; } }), /BAD_PASSPHRASE/);
  assert.equal(asked, false); assert.equal(signedFiles(f.dir).length, 0);
});

test('confirmation not typed exactly: nothing signed; --exclude leaves an entry unsigned and apply-batch records nothing for it', async (t) => {
  const f = fixture(t);
  await assert.rejects(sign(f, { confirm: async () => 'yes' }), /NOT_CONFIRMED/);
  assert.equal(signedFiles(f.dir).length, 0);
  const r = await sign(f, { exclude: ['beta'] });
  assert.equal(r.drafts, 4);
  const before = JSON.stringify(invRec(f, 'beta'));
  const b = applyBatch({ dir: f.dir, inventoryFile: f.inventoryFile, ownerKeyPem: f.pub }).find((x) => x.tool === 'beta');
  assert.equal(b.result, 'not-signed'); assert.equal(b.recorded, false); assert.equal(JSON.stringify(invRec(f, 'beta')), before);
});

test('tampered drafts: an edited UNSIGNED draft refuses the whole batch; an edited signed file is refused at apply', async (t) => {
  const f = fixture(t);
  const ackF = path.join(f.dir, 'alpha', BATCH_DRAFTS.ack);
  const orig = fs.readFileSync(ackF, 'utf8'); const j = JSON.parse(orig); j.findings = j.findings.slice(1);
  fs.writeFileSync(ackF, JSON.stringify(j));
  await assert.rejects(sign(f), /BATCH_REFUSED[\s\S]*alpha: ack\.UNSIGNED\.json differs from what the gate computes now/);
  assert.equal(signedFiles(f.dir).length, 0, 'nothing signed when any draft is tampered');
  fs.writeFileSync(ackF, orig);
  const admF = path.join(f.dir, 'beta', BATCH_DRAFTS.admission); const a = JSON.parse(fs.readFileSync(admF, 'utf8'));
  fs.writeFileSync(admF, JSON.stringify({ ...a, licence_evidence_sha256: [hex('7')] }));
  await assert.rejects(sign(f), /beta: admission\.UNSIGNED\.json differs/);
  fs.writeFileSync(admF, JSON.stringify(a));
  await sign(f);
  const sf = path.join(f.dir, 'alpha', BATCH_SIGNED.ack); const s = JSON.parse(fs.readFileSync(sf, 'utf8'));
  fs.writeFileSync(sf, JSON.stringify({ ...s, findings: s.findings.slice(1) }));
  const before = JSON.stringify(invRec(f, 'alpha'));
  const r = applyBatch({ dir: f.dir, inventoryFile: f.inventoryFile, ownerKeyPem: f.pub }).find((x) => x.tool === 'alpha');
  assert.equal(r.result, 'refused'); assert.match(r.reasons.join(';'), /owner signature does not verify/);
  assert.equal(JSON.stringify(invRec(f, 'alpha')), before, 'all or nothing: the valid admission is not recorded either');
});

test('licence evidence mismatch is refused: proposal edited after signing, or an admission naming other evidence', async (t) => {
  const f = fixture(t);
  await sign(f);
  // (1) proposal evidence swapped after signing (the signed admission still names the old file)
  const pf = path.join(f.dir, 'alpha', 'licence-proposal.json'); const p = JSON.parse(fs.readFileSync(pf, 'utf8'));
  fs.writeFileSync(pf, JSON.stringify({ ...p, evidence: [{ path: 'OTHER-LICENSE', sha256: hex('8') }] }));
  // (2) proposal obligations edited after signing (evidence unchanged): the admission's statement names the old digest
  const pb = path.join(f.dir, 'beta', 'licence-proposal.json'); const q = JSON.parse(fs.readFileSync(pb, 'utf8'));
  fs.writeFileSync(pb, JSON.stringify({ ...q, obligations: ['none'] }));
  const res = applyBatch({ dir: f.dir, inventoryFile: f.inventoryFile, ownerKeyPem: f.pub });
  const al = res.find((x) => x.tool === 'alpha'); const be = res.find((x) => x.tool === 'beta');
  assert.equal(al.result, 'refused'); assert.match(al.reasons.join(';'), /licence_evidence_sha256 does not match the licence proposal/);
  assert.equal(be.result, 'refused'); assert.match(be.reasons.join(';'), /does not name this licence proposal/);
  for (const tool of ['alpha', 'beta']) { const r = invRec(f, tool); assert.equal(r.licence.redistribution, undefined); assert.equal(r.admission, undefined); assert.equal(r.scanAck, undefined); }
  // (3) an owner-signed admission (correct key) for different evidence, dropped in as admission.signed.json
  const g = fixture(t); await sign(g);
  const rogue = signDraft({ draft: { ...admissionDraftFor(invRec(g, 'alpha'), JSON.parse(fs.readFileSync(path.join(g.dir, 'alpha', 'licence-proposal.json'), 'utf8'))), licence_evidence_sha256: [hex('8')] }, privatePem: g.priv, pinnedPem: g.pub, log: () => {}, passphrase: PASS, by: 'TEST owner', statement: 'other evidence' });
  fs.writeFileSync(path.join(g.dir, 'alpha', BATCH_SIGNED.admission), JSON.stringify(rogue));
  const r3 = applyBatch({ dir: g.dir, inventoryFile: g.inventoryFile, ownerKeyPem: g.pub }).find((x) => x.tool === 'alpha');
  assert.equal(r3.result, 'refused'); assert.match(r3.reasons.join(';'), /does not match the licence proposal/);
  assert.equal(invRec(g, 'alpha').licence.redistribution, undefined);
});

test('nothing is recorded without a signature: UNSIGNED drafts are never applied, even renamed as signed; no key -> nothing', async (t) => {
  const f = fixture(t);
  const before = fs.readFileSync(f.inventoryFile, 'utf8');
  const r0 = applyBatch({ dir: f.dir, inventoryFile: f.inventoryFile, ownerKeyPem: f.pub });
  assert.ok(r0.every((x) => x.result === 'not-signed' && !x.recorded));
  assert.equal(fs.readFileSync(f.inventoryFile, 'utf8'), before, 'inventory bytes unchanged');
  for (const tool of ['alpha', 'beta']) for (const k of ['ack', 'admission']) fs.copyFileSync(path.join(f.dir, tool, BATCH_DRAFTS[k]), path.join(f.dir, tool, BATCH_SIGNED[k]));
  const r1 = applyBatch({ dir: f.dir, inventoryFile: f.inventoryFile, ownerKeyPem: f.pub });
  for (const tool of ['alpha', 'beta']) { const x = r1.find((y) => y.tool === tool); assert.equal(x.result, 'refused'); assert.match(x.reasons.join(';'), /signature/); }
  assert.equal(fs.readFileSync(f.inventoryFile, 'utf8'), before);
  const g = fixture(t); await sign(g);
  const r2 = applyBatch({ dir: g.dir, inventoryFile: g.inventoryFile, ownerKeyPem: null });
  assert.ok(r2.every((x) => x.result === 'refused' && /not provisioned/.test(x.reasons.join(';'))));
});

test('readBatch: proposal.decision must stay null (the owner decides only by signing)', (t) => {
  const f = fixture(t);
  const pf = path.join(f.dir, 'alpha', 'licence-proposal.json'); const p = JSON.parse(fs.readFileSync(pf, 'utf8'));
  fs.writeFileSync(pf, JSON.stringify({ ...p, decision: 'yes' }));
  assert.match(readBatch({ dir: f.dir, inventoryFile: f.inventoryFile }).find((e) => e.tool === 'alpha').problems.join(';'), /decision must stay null/);
});

test('CLI: sign-batch reads the passphrase once and the typed confirmation; apply-batch reports per tool', (t) => {
  const f = fixture(t);
  const cli = (args, input = '') => spawnSync(process.execPath, [path.join(ROOT, 'littlebrother/supply/owner-ack.mjs'), ...args], { input, encoding: 'utf8' });
  const common = ['--inventory', f.inventoryFile, '--owner-key', f.k.publicFile];
  const bad = cli(['sign-batch', '--dir', f.dir, '--private', f.k.privateFile, '--by', 'TEST owner', '--statement', 'TEST', '--passphrase-stdin', ...common], `${PASS}\nSIGN 1 DRAFTS\n`);
  assert.equal(bad.status, 1); assert.match(bad.stderr, /NOT_CONFIRMED/); assert.equal(signedFiles(f.dir).length, 0);
  const s = cli(['sign-batch', '--dir', f.dir, '--private', f.k.privateFile, '--by', 'TEST owner', '--statement', 'TEST', '--passphrase-stdin', ...common], `${PASS}\nSIGN 6 DRAFTS FOR 3 ENTRIES\n`);
  assert.equal(s.status, 0, s.stderr); assert.match(s.stderr, /ONE-SITTING SIGNING — 3 entries, 6 drafts/);
  const a = cli(['apply-batch', '--dir', f.dir, ...common]);
  assert.equal(a.status, 1, 'exit 1 because gamma is refused'); const j = JSON.parse(a.stdout);
  assert.equal(j.admitted, 2); assert.equal(j.refused, 1);
});
