// The owner acknowledgement / admission path (littlebrother/supply/owner-ack.mjs). Synthetic gate records and TEST
// keys generated in-test only. Proves the path now exists AND that it lowers no requirement.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { keygen, draftAck, draftAdmission, signDraft, apply, status, keyFingerprint } from '../littlebrother/supply/owner-ack.mjs';
import { INVENTORY_SCHEMA, decide, packagingAdmission } from '../lb-supply-gate.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PASS = 'TEST owner passphrase 2026';
const SHA = 'a'.repeat(64);
function fixture(t, { licence = 'yes', checksum = 'verified' } = {}) {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'owner-ack-'));
  t.after(() => fs.rmSync(d, { recursive: true, force: true }));
  const rec = {
    tool: 'synthetic-tool', origin: { sha256: SHA, url: 'https://example.invalid/t.tgz' },
    checksum: { status: checksum }, signatures: [{ kind: 'sha256', status: 'verified' }],
    scans: [
      { path: 'bin/tool', sha256: 'b'.repeat(64), scan: { verdict: 'warn', findings: [{ rule: 'network-exec-capability', severity: 'medium', location: '0x10' }, { rule: 'src-child-process', severity: 'medium', location: 'L4' }] } },
      { path: 'README', sha256: 'c'.repeat(64), scan: { verdict: 'pass', findings: [] } },
    ],
    licence: { redistribution: licence, evidence: [{ path: 'LICENSE', sha256: 'd'.repeat(64) }] },
    gate: { status: 'quarantined' },
  };
  const inventoryFile = path.join(d, 'inventory.json');
  fs.writeFileSync(inventoryFile, JSON.stringify({ schema: INVENTORY_SCHEMA, tools: { 'synthetic-tool': { 'darwin-arm64': rec } } }));
  const k = keygen({ privateFile: path.join(d, 'owner.key'), passphrase: PASS });
  return { d, inventoryFile, k, priv: fs.readFileSync(k.privateFile, 'utf8'), pub: fs.readFileSync(k.publicFile, 'utf8'), id: { tool: 'synthetic-tool', platform: 'darwin-arm64' } };
}

test('keygen: passphrase-encrypted PKCS#8 private key, weak passphrase refused, never overwrites', (t) => {
  const f = fixture(t);
  assert.match(f.priv, /BEGIN ENCRYPTED PRIVATE KEY/);
  assert.equal((fs.statSync(f.k.privateFile).mode & 0o777), 0o600);
  assert.match(f.k.fingerprint, /^[0-9a-f]{64}$/);
  assert.throws(() => keygen({ privateFile: f.k.privateFile, passphrase: PASS }), /KEY_EXISTS/);
  assert.throws(() => keygen({ privateFile: path.join(f.d, 'x.key'), passphrase: 'short' }), /PASSPHRASE_TOO_WEAK/);
});

test('no owner key provisioned: nothing can be applied; status says so', (t) => {
  const f = fixture(t);
  const ack = signDraft({ draft: draftAck({ inventoryFile: f.inventoryFile, ...f.id }), privatePem: f.priv, pinnedPem: f.pub, log: () => {}, passphrase: PASS, by: 'TEST owner', statement: 'reviewed' });
  const r = apply({ inventoryFile: f.inventoryFile, ...f.id, ack, ownerKeyPem: null });
  assert.equal(r.applied, false); assert.match(r.reasons.join(';'), /not provisioned/);
  assert.equal(status({ inventoryFile: f.inventoryFile, ...f.id, ownerKeyPem: null }).ownerKeyProvisioned, false);
});

test('draft lists exactly the gate findings; signed ack releases security only with the pinned key', (t) => {
  const f = fixture(t);
  const draft = draftAck({ inventoryFile: f.inventoryFile, ...f.id });
  assert.equal(draft.findings.length, 2); assert.equal(draft.artifact_sha256, SHA);
  assert.throws(() => signDraft({ draft, privatePem: f.priv, pinnedPem: f.pub, log: () => {}, passphrase: 'wrong passphrase 999', by: 'x', statement: 'y' }));
  const ack = signDraft({ draft, privatePem: f.priv, pinnedPem: f.pub, log: () => {}, passphrase: PASS, by: 'TEST owner', statement: 'each finding reviewed' });
  // a different key is rejected
  const other = keygen({ privateFile: path.join(f.d, 'other.key'), passphrase: PASS });
  assert.equal(apply({ inventoryFile: f.inventoryFile, ...f.id, ack, ownerKeyPem: fs.readFileSync(other.publicFile, 'utf8') }).applied, false);
  // dropping a finding is rejected
  const partial = signDraft({ draft: { ...draft, findings: draft.findings.slice(1) }, privatePem: f.priv, pinnedPem: f.pub, log: () => {}, passphrase: PASS, by: 'TEST owner', statement: 's' });
  assert.match(apply({ inventoryFile: f.inventoryFile, ...f.id, ack: partial, ownerKeyPem: f.pub }).reasons.join(';'), /not acknowledged/);
  // a tampered signed body is rejected
  assert.equal(apply({ inventoryFile: f.inventoryFile, ...f.id, ack: { ...ack, statement: 'edited' }, ownerKeyPem: f.pub }).applied, false);
  const ok = apply({ inventoryFile: f.inventoryFile, ...f.id, ack, ownerKeyPem: f.pub });
  assert.equal(ok.applied, true); assert.equal(ok.gate, 'owner-released', 'security released, but NOT admitted for packaging without an admission');
  assert.equal(ok.packaging['bin/tool'].admitted, false);
});

test('admission: refused while licence is not "yes"; with ack + admission the tool is admitted and re-verifies', (t) => {
  const bad = fixture(t, { licence: 'needs-owner-decision' });
  assert.throws(() => draftAdmission({ inventoryFile: bad.inventoryFile, ...bad.id }), /LICENCE_NOT_CLEARED/);
  const f = fixture(t);
  const ack = signDraft({ draft: draftAck({ inventoryFile: f.inventoryFile, ...f.id }), privatePem: f.priv, pinnedPem: f.pub, log: () => {}, passphrase: PASS, by: 'TEST owner', statement: 'reviewed' });
  apply({ inventoryFile: f.inventoryFile, ...f.id, ack, ownerKeyPem: f.pub });
  const adm = signDraft({ draft: draftAdmission({ inventoryFile: f.inventoryFile, ...f.id }), privatePem: f.priv, pinnedPem: f.pub, log: () => {}, passphrase: PASS, by: 'TEST owner', statement: 'admit for packaging' });
  const r = apply({ inventoryFile: f.inventoryFile, ...f.id, admission: adm, ownerKeyPem: f.pub });
  assert.equal(r.applied, true); assert.equal(r.gate, 'admitted'); assert.equal(r.packaging['bin/tool'].admitted, true, JSON.stringify(r.packaging));
  const rec = JSON.parse(fs.readFileSync(f.inventoryFile, 'utf8')).tools['synthetic-tool']['darwin-arm64'];
  assert.equal(packagingAdmission(rec, { tool: 'synthetic-tool', platform: 'darwin-arm64', sha256: 'b'.repeat(64), ownerKeyPem: f.pub }).admitted, true);
  assert.equal(packagingAdmission(rec, { tool: 'synthetic-tool', platform: 'darwin-arm64', sha256: 'e'.repeat(64), ownerKeyPem: f.pub }).admitted, false, 'bytes the gate never scanned never package');
});

test('provenance failures can never be acknowledged away', (t) => {
  const f = fixture(t, { checksum: 'mismatch' });
  const ack = signDraft({ draft: draftAck({ inventoryFile: f.inventoryFile, ...f.id }), privatePem: f.priv, pinnedPem: f.pub, log: () => {}, passphrase: PASS, by: 'TEST owner', statement: 'reviewed' });
  const adm = signDraft({ draft: draftAdmission({ inventoryFile: f.inventoryFile, ...f.id }), privatePem: f.priv, pinnedPem: f.pub, log: () => {}, passphrase: PASS, by: 'TEST owner', statement: 'admit' });
  const r = apply({ inventoryFile: f.inventoryFile, ...f.id, ack, admission: adm, ownerKeyPem: f.pub });
  assert.notEqual(r.gate, 'admitted'); assert.equal(r.packaging['bin/tool'].admitted, false);
  const rec = JSON.parse(fs.readFileSync(f.inventoryFile, 'utf8')).tools['synthetic-tool']['darwin-arm64'];
  assert.equal(decide(rec, { ack: rec.scanAck, ownerKeyPem: f.pub }).status, 'quarantined');
});

test('CLI round trip (keygen, draft-ack, sign, apply, status) with --passphrase-stdin', (t) => {
  const f = fixture(t);
  const cli = (args, input = '') => spawnSync(process.execPath, [path.join(ROOT, 'littlebrother/supply/owner-ack.mjs'), ...args], { input, encoding: 'utf8' });
  const kg = cli(['keygen', '--private', path.join(f.d, 'cli.key'), '--passphrase-stdin'], `${PASS}\n`);
  assert.equal(kg.status, 0, kg.stderr);
  const common = ['--inventory', f.inventoryFile, '--tool', 'synthetic-tool', '--platform', 'darwin-arm64', '--owner-key', path.join(f.d, 'cli.key.pub.pem')];
  assert.equal(cli(['draft-ack', ...common, '--out', path.join(f.d, 'draft.json')]).status, 0);
  const s = cli(['sign', '--draft', path.join(f.d, 'draft.json'), '--private', path.join(f.d, 'cli.key'), '--owner-key', path.join(f.d, 'cli.key.pub.pem'), '--by', 'TEST owner', '--statement', 'reviewed', '--out', path.join(f.d, 'ack.json'), '--passphrase-stdin'], `${PASS}\n`);
  assert.equal(s.status, 0, s.stderr);
  const a = cli(['apply', ...common, '--ack', path.join(f.d, 'ack.json')]);
  assert.equal(a.status, 0, a.stdout + a.stderr); assert.match(a.stdout, /owner-released/);
  assert.match(cli(['status', ...common]).stdout, /"ownerKeyProvisioned": true/);
});

// Owner order (2026-11-20): the signing flow prints the signing key's fingerprint and matches it against the pinned
// owner key before signing; a mismatch (or no pinned key) refuses — a wrong key copy can never produce a signature.
test('sign-time fingerprint: the key about to sign must be the pinned owner key, or nothing is signed', (t) => {
  const f = fixture(t); const other = keygen({ privateFile: path.join(f.d, 'other.key'), passphrase: PASS });
  const draft = draftAck({ inventoryFile: f.inventoryFile, ...f.id }); const lines = [];
  const ok = signDraft({ draft, privatePem: f.priv, pinnedPem: f.pub, log: (m) => lines.push(m), passphrase: PASS, by: 'TEST owner', statement: 'reviewed' });
  assert.ok(ok.signature);
  assert.equal(lines[0], `signing key fingerprint: ${keyFingerprint(f.pub)}`); assert.equal(lines[1], `pinned owner fingerprint: ${keyFingerprint(f.pub)}`); assert.match(lines[2], /match/);
  assert.throws(() => signDraft({ draft, privatePem: fs.readFileSync(other.privateFile, 'utf8'), pinnedPem: f.pub, log: () => {}, passphrase: PASS, by: 'x', statement: 'y' }), /KEY_MISMATCH/);
  assert.throws(() => signDraft({ draft, privatePem: f.priv, pinnedPem: null, log: () => {}, passphrase: PASS, by: 'x', statement: 'y' }), /KEY_NOT_PINNED/);
  // The repo's pinned key is the one the owner order names.
  assert.equal(keyFingerprint(fs.readFileSync(new URL('../littlebrother/supply/owner-ack-key.pub.pem', import.meta.url), 'utf8')).slice(0, 8), '47dd256c');
});

