// Toolkit staging FROM THE SUPPLY-GATE INVENTORY (lb-assemble-toolkit.mjs --payload-dir) and the build-time re-check
// (assertToolkitAdmitted, called by build-standalone --lb-toolkit). Synthetic stub bytes (never executed) and a TEST owner
// key generated in-process; the real owner key does not exist. Proves: an admitted single-binary release is staged from
// its exact gated bytes; an unsigned one is excluded with its reasons; a provenance failure is excluded although signed;
// a hand-made toolkit dir that the gate does not admit is refused at build time.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash, generateKeyPairSync, sign as cryptoSign } from 'node:crypto';
import { assembleLbToolkit, assertToolkitAdmitted, inventoryCandidates } from '../lb-assemble-toolkit.mjs';
import { ADMISSION_SCHEMA, OWNER_ACK_SCHEMA, INVENTORY_SCHEMA, canonicalJson, findingsToAcknowledge } from '../lb-supply-gate.mjs';
import { loadPackagedToolkit, stageLbToolkit } from '../lb-toolkit.mjs';

const P = 'darwin-arm64';
const sha = (p) => createHash('sha256').update(fs.readFileSync(p)).digest('hex');
const TEST_OWNER = generateKeyPairSync('ed25519');
const PEM = TEST_OWNER.publicKey.export({ type: 'spki', format: 'pem' });
const signed = (body) => ({ ...body, signature: cryptoSign(null, Buffer.from(canonicalJson(body)), TEST_OWNER.privateKey).toString('base64') });

/** payload/<tool>/{<tool>.tgz, <tool>/<tool>, <tool>/LICENSE} + a gate record; admitted (signed) unless told otherwise. */
function tool(payload, name, { sign = true, checksum = 'verified' } = {}) {
  const d = path.join(payload, name, name); fs.mkdirSync(d, { recursive: true });
  const bin = path.join(d, name); fs.writeFileSync(bin, `#!/bin/sh\necho TEST stub ${name}\n`, { mode: 0o755 });
  const lic = path.join(d, 'LICENSE'); fs.writeFileSync(lic, `MIT License (TEST ${name})\n`);
  const arc = path.join(payload, name, `${name}.tgz`); fs.writeFileSync(arc, `TEST archive ${name}`);
  const rec = { tool: name, platform: P, kind: 'upstream-binary-release', version: '1.0.0', upstream: `https://example.invalid/${name}`,
    origin: { sha256: sha(arc), url: `https://example.invalid/${name}/releases/${name}.tgz` }, checksum: { status: checksum }, signatures: [{ kind: 'gh-attestation', status: 'none-published' }],
    scans: [{ path: `(archive) ${name}.tgz`, sha256: sha(arc), scan: { verdict: 'not-applicable' } },
      { path: name, sha256: sha(bin), scan: { cls: 'binary', verdict: 'warn', findings: [{ rule: 'dangerous-import', severity: 'high', location: 'import: socket' }] } }],
    notices: [{ path: 'LICENSE', sha256: sha(lic) }], licence: { spdx: 'MIT', class: 'permissive' }, gate: { status: 'quarantined' } };
  if (sign) {
    const at = '2026-11-18T00:00:00.000Z';
    rec.scanAck = signed({ schema: OWNER_ACK_SCHEMA, tool: name, platform: P, artifact_sha256: rec.origin.sha256, findings: findingsToAcknowledge(rec.scans), acknowledged_by: 'TEST owner', acknowledged_at: at, statement: 'TEST' });
    rec.licence = { ...rec.licence, redistribution: 'yes', evidence: [{ path: 'LICENSE', sha256: sha(lic) }], proposalSha256: 'f'.repeat(64) };
    rec.admission = signed({ schema: ADMISSION_SCHEMA, tool: name, platform: P, artifact_sha256: rec.origin.sha256, licence_decision: 'yes', licence_evidence_sha256: [sha(lic)], acknowledged_by: 'TEST owner', acknowledged_at: at, statement: 'TEST' });
    rec.gate = { status: 'admitted' };
  }
  return rec;
}
function setup(t) {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'lb-asm-inv-TEST-')));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const payload = path.join(root, 'payload');
  const tools = { alpha: tool(payload, 'alpha'), beta: tool(payload, 'beta', { sign: false }), gamma: tool(payload, 'gamma', { checksum: 'mismatch' }) };
  // a recorded tool whose bytes are not present locally, and a multi-file (source) record: never proposed
  tools.delta = { ...tool(path.join(root, 'elsewhere'), 'delta') };
  tools.epsilon = { tool: 'epsilon', kind: 'upstream-source-tag', scans: [], gate: { status: 'quarantined' } };
  const inventoryFile = path.join(root, 'inventory.json');
  fs.writeFileSync(inventoryFile, JSON.stringify({ schema: INVENTORY_SCHEMA, tools: Object.fromEntries(Object.entries(tools).map(([k, v]) => [k, { [P]: v }])) }));
  return { root, payload, inventoryFile, inv: JSON.parse(fs.readFileSync(inventoryFile, 'utf8')) };
}

test('inventoryCandidates: proposes single-binary releases whose exact gated bytes and licence text are present; says why not otherwise', (t) => {
  const f = setup(t);
  const c = inventoryCandidates(f.inv, { payloadDir: f.payload, platform: P });
  assert.deepEqual(c.tools.map((x) => x.name).sort(), ['alpha', 'beta', 'gamma']);
  const a = c.tools.find((x) => x.name === 'alpha');
  assert.equal(a.platforms[P].status, 'upstream-release'); assert.equal(a.platforms[P].sha256, f.inv.tools.alpha[P].scans[1].sha256);
  assert.equal(a.licenceDecision.approvedBy, 'TEST owner');
  assert.match(c.notes.find((n) => n.name === 'delta').why, /not present under/);
  assert.equal(c.notes.find((n) => n.name === 'epsilon'), undefined, 'source records are not binary releases');
  // a swapped binary at the same path is not the gated bytes
  fs.appendFileSync(path.join(f.payload, 'alpha', 'alpha', 'alpha'), 'tampered');
  assert.match(inventoryCandidates(f.inv, { payloadDir: f.payload, platform: P }).notes.find((n) => n.name === 'alpha').why, /not present/);
});

test('assembly from the inventory: the signed tool is staged; the unsigned one and the provenance failure are excluded with reasons; the result verifies when packaged', (t) => {
  const f = setup(t);
  const out = path.join(f.root, 'toolkit');
  const a = assembleLbToolkit({ out, platform: P, inventoryFile: f.inventoryFile, ownerKeyPem: PEM, payloadDir: f.payload });
  assert.deepEqual(a.included.map((x) => x.name), ['alpha']);
  const ex = Object.fromEntries(a.excluded.map((x) => [x.name, x]));
  assert.equal(ex.beta.status, 'not-admitted-by-supply-gate'); assert.match(ex.beta.why, /no owner admission acknowledgement|not 'admitted'/);
  assert.equal(ex.gamma.status, 'not-admitted-by-supply-gate'); assert.match(ex.gamma.why, /checksum mismatch/);
  assert.equal(a.releaseReady, false, 'notices still missing for inventory candidates');
  // build-time re-check passes for the assembled dir, and the packaged layout verifies
  assert.deepEqual(assertToolkitAdmitted(out, { platform: P, inventoryFile: f.inventoryFile, ownerKeyPem: PEM }).tools, ['alpha']);
  const bundle = path.join(f.root, 'bundle'); fs.mkdirSync(bundle);
  stageLbToolkit(out, bundle, { platform: P });
  const files = [];
  const walk = (d) => { for (const e of fs.readdirSync(d, { withFileTypes: true })) { const p = path.join(d, e.name); if (e.isDirectory()) walk(p); else files.push({ path: path.relative(bundle, p), sha256: sha(p), size: fs.statSync(p).size }); } };
  walk(bundle);
  fs.writeFileSync(path.join(bundle, 'BUNDLE.json'), JSON.stringify({ schema: 'scripture-armor.standalone-bundle/1', files }));
  const v = loadPackagedToolkit({ bundleRoot: bundle, platform: P });
  assert.equal(v.status, 'verified', JSON.stringify(v.reasons)); assert.deepEqual(Object.keys(v.tools), ['alpha']);
  // nothing admitted at all (no key) -> the assembly refuses and writes nothing
  const out2 = path.join(f.root, 'toolkit2');
  assert.throws(() => assembleLbToolkit({ out: out2, platform: P, inventoryFile: f.inventoryFile, ownerKeyPem: null, payloadDir: f.payload }), /no shippable tool/);
  assert.equal(fs.existsSync(out2), false);
});

test('build-time re-check: a hand-made toolkit dir the gate does not admit is refused; so is one whose gate state changed', (t) => {
  const f = setup(t);
  const out = path.join(f.root, 'toolkit');
  assembleLbToolkit({ out, platform: P, inventoryFile: f.inventoryFile, ownerKeyPem: PEM, payloadDir: f.payload });
  // add the unsigned beta by hand (manifest + bytes + licence): build refuses
  const m = JSON.parse(fs.readFileSync(path.join(out, 'toolkit.json'), 'utf8'));
  const betaBin = path.join(f.payload, 'beta', 'beta', 'beta');
  fs.copyFileSync(betaBin, path.join(out, 'bin', P, 'beta')); fs.copyFileSync(path.join(f.payload, 'beta', 'beta', 'LICENSE'), path.join(out, 'licenses', 'beta.LICENSE'));
  m.tools.push({ ...m.tools[0], name: 'beta', path: `littlebrother/bin/${P}/beta`, sha256: sha(betaBin), size: fs.statSync(betaBin).size, licenceFile: 'littlebrother/licenses/beta.LICENSE' });
  fs.writeFileSync(path.join(out, 'toolkit.json'), JSON.stringify(m));
  assert.throws(() => assertToolkitAdmitted(out, { platform: P, inventoryFile: f.inventoryFile, ownerKeyPem: PEM }), /release refused: Little Brother toolkit not admitted by the supply gate: beta:/);
  // a different pinned key (e.g. the build tree has no TEST key): alpha is refused too
  const other = generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'pem' });
  assert.throws(() => assertToolkitAdmitted(out, { platform: P, inventoryFile: f.inventoryFile, ownerKeyPem: other }), /alpha: .*owner (admission|signature)/);
  assert.throws(() => assertToolkitAdmitted(out, { platform: P, inventoryFile: path.join(f.root, 'missing.json'), ownerKeyPem: PEM }), /release refused: .*unreadable/);
});

test('build: the pinned owner PUBLIC key is a build-time trust anchor and is not staged into the bundle (the .pem leak check stays)', async (t) => {
  const { stagedSourceFilter, assertNoBundleLeaks, BUILD_TIME_ONLY_FILES } = await import('../build-standalone.mjs');
  const here = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
  assert.deepEqual(BUILD_TIME_ONLY_FILES, ['littlebrother/supply/owner-ack-key.pub.pem']);
  assert.equal(stagedSourceFilter(path.join(here, 'littlebrother/supply/owner-ack-key.pub.pem')), false);
  for (const keep of ['littlebrother/supply/inventory.json', 'littlebrother/lib/littlebrother.mjs', 'littlebrother/supply/other.pub.pem']) assert.equal(stagedSourceFilter(path.join(here, keep)), true, keep);
  // the leak check itself is unchanged: any other .pem that reaches the bundle still refuses the build
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'leak-TEST-')); t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  fs.mkdirSync(path.join(root, 'littlebrother/supply'), { recursive: true }); fs.writeFileSync(path.join(root, 'littlebrother/supply/owner-ack-key.pub.pem'), 'x');
  assert.throws(() => assertNoBundleLeaks(root, [{ path: 'littlebrother/supply/owner-ack-key.pub.pem', size: 1 }]), /key material would ship/);
});

test('third-party notices (--notices-dir): a supplied <tool>.THIRD-PARTY-NOTICES ships beside the licence, is recorded with its sha256, clears missingNotices, survives packaging; a link is refused', (t) => {
  const f = setup(t);
  const notes = path.join(f.root, 'notices'); fs.mkdirSync(notes);
  fs.writeFileSync(path.join(notes, 'alpha.THIRD-PARTY-NOTICES'), 'THIRD-PARTY NOTICES — alpha\nexample.com/mod v1.0.0 MIT\n');
  const out = path.join(f.root, 'toolkit');
  const a = assembleLbToolkit({ out, platform: P, inventoryFile: f.inventoryFile, ownerKeyPem: PEM, payloadDir: f.payload, noticesDir: notes });
  assert.deepEqual(a.missingNotices, []);
  assert.equal(a.included.find((x) => x.name === 'alpha').notices, 'present');
  const shipped = path.join(out, 'licenses', 'alpha.THIRD-PARTY-NOTICES');
  const m = JSON.parse(fs.readFileSync(path.join(out, 'toolkit.json'), 'utf8'));
  assert.equal(m.tools[0].noticesFile, 'littlebrother/licenses/alpha.THIRD-PARTY-NOTICES');
  assert.equal(m.tools[0].noticesSha256, sha(shipped));
  assert.deepEqual(assertToolkitAdmitted(out, { platform: P, inventoryFile: f.inventoryFile, ownerKeyPem: PEM }).tools, ['alpha']);
  const bundle = path.join(f.root, 'bundle'); fs.mkdirSync(bundle);
  stageLbToolkit(out, bundle, { platform: P });
  assert.equal(sha(path.join(bundle, 'littlebrother', 'licenses', 'alpha.THIRD-PARTY-NOTICES')), sha(shipped));
  // no notices file for the tool -> status stays missing (nothing is invented)
  const empty = path.join(f.root, 'empty'); fs.mkdirSync(empty);
  const b = assembleLbToolkit({ out: path.join(f.root, 'toolkit-b'), platform: P, inventoryFile: f.inventoryFile, ownerKeyPem: PEM, payloadDir: f.payload, noticesDir: empty });
  assert.deepEqual(b.missingNotices.map((x) => x.name), ['alpha']);
  // a symlinked notices file is refused
  const linked = path.join(f.root, 'linked'); fs.mkdirSync(linked);
  fs.symlinkSync(path.join(notes, 'alpha.THIRD-PARTY-NOTICES'), path.join(linked, 'alpha.THIRD-PARTY-NOTICES'));
  assert.throws(() => assembleLbToolkit({ out: path.join(f.root, 'toolkit-c'), platform: P, inventoryFile: f.inventoryFile, ownerKeyPem: PEM, payloadDir: f.payload, noticesDir: linked }), /not a regular file/);
  assert.throws(() => assembleLbToolkit({ out: path.join(f.root, 'toolkit-d'), platform: P, inventoryFile: f.inventoryFile, ownerKeyPem: PEM, payloadDir: f.payload, noticesDir: 'relative' }), /--notices-dir must be/);
});
