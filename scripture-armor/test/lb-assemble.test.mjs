// Little Brother toolkit catalog (littlebrother/toolkit.json), the local-only assembly script, the catalog-only bundle
// state, and the opt-in container fallback's policy. No downloads; the only real binary touched is the developer
// Mac's Homebrew nuclei, which is hashed and copied into a temp dir (never executed here).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash, generateKeyPairSync, sign as cryptoSign } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { collectBundleRecords } from '../build-standalone.mjs';
import { assembleLbToolkit } from '../lb-assemble-toolkit.mjs';
import { ADMISSION_SCHEMA, canonicalJson, packagingAdmission } from '../lb-supply-gate.mjs';
import { loadPackagedToolkit, stageLbToolkit, validateToolkitCatalog, validateToolkitManifest } from '../lb-toolkit.mjs';
import { LB_CONTAINER_FALLBACK_LABEL, loadFallbackImages, planContainerFallback } from '../lb-container-fallback.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CATALOG = path.join(HERE, '..', 'littlebrother', 'toolkit.json');
const catalog = JSON.parse(fs.readFileSync(CATALOG, 'utf8'));
const sha = (p) => createHash('sha256').update(fs.readFileSync(p)).digest('hex');
const tmp = () => fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'lb-asm-')));

function syntheticCatalog(root, { tamper = false, link = false, onlySystem = false } = {}) {
  const bin = path.join(root, 'src-bin'); fs.mkdirSync(bin);
  const tool = path.join(bin, 'nuclei'); fs.writeFileSync(tool, '#!/bin/sh\necho stub\n', { mode: 0o755 });
  const lic = path.join(root, 'LICENSE.md'); fs.writeFileSync(lic, 'MIT License (synthetic)\n');
  const toolSha = sha(tool); const size = fs.statSync(tool).size;
  if (tamper) fs.appendFileSync(tool, '# changed\n');
  let localPath = tool;
  if (link) { localPath = path.join(bin, 'nuclei-link'); fs.symlinkSync(tool, localPath); }
  const c = structuredClone(catalog);
  const n = c.tools.find((t) => t.name === 'nuclei');
  n.licenceSource = { path: lic, sha256: sha(lic) };
  n.platforms['darwin-arm64'] = onlySystem ? { status: 'missing', need: 'x' } : { status: 'local-build', binary: 'nuclei', localPath, sha256: toolSha, size, provenance: 'synthetic stub for the assembly test' };
  const file = path.join(root, 'catalog.json'); fs.writeFileSync(file, JSON.stringify(c));
  return file;
}
// TEST-ONLY owner key, generated in-process for these tests and never written anywhere: the real owner key does not exist.
const TEST_OWNER = generateKeyPairSync('ed25519');
const TEST_OWNER_PEM = TEST_OWNER.publicKey.export({ type: 'spki', format: 'pem' });
const OTHER_KEY = generateKeyPairSync('ed25519');
const signWith = (key, body) => ({ ...body, signature: cryptoSign(null, Buffer.from(canonicalJson(body)), key.privateKey).toString('base64') });

/** A synthetic gate record for the synthetic stub bytes; by default fully ADMITTED (security, provenance, licence, owner admission). */
function syntheticRecord(root, { name = 'nuclei', status = 'admitted', verdict = 'pass', shaOverride = null, licence = 'yes', admission = 'valid', checksum = 'verified' } = {}) {
  const tool = path.join(root, 'src-bin', 'nuclei'); const lic = path.join(root, 'LICENSE.md');
  const toolSha = sha(tool); const licSha = sha(lic);
  const body = { schema: ADMISSION_SCHEMA, tool: name, platform: 'darwin-arm64', artifact_sha256: toolSha, licence_decision: 'yes', licence_evidence_sha256: [licSha],
    acknowledged_by: 'TEST OWNER (in-test key)', acknowledged_at: '2026-11-17T00:00:00Z', statement: 'test fixture admission' };
  const adm = admission === 'valid' ? signWith(TEST_OWNER, body) : admission === 'forged' ? signWith(OTHER_KEY, body)
    : admission === 'other-bytes' ? signWith(TEST_OWNER, { ...body, artifact_sha256: 'e'.repeat(64) }) : null;
  return { tool: name, origin: { sha256: toolSha }, checksum: { status: checksum }, signatures: [{ kind: 'gh-attestation', status: 'verified' }],
    scans: [{ path: name, sha256: shaOverride ?? toolSha, scan: { verdict } }], gate: { status, reasons: status === 'admitted' ? [] : ['bin/nuclei: warn'] },
    licence: { spdx: 'MIT', redistribution: licence, evidence: [{ path: 'LICENSE.md', sha256: licSha }] }, ...(adm ? { admission: adm } : {}) };
}
function syntheticInventory(root, opts = {}, extra = {}) {
  const file = path.join(root, 'inventory.json');
  fs.writeFileSync(file, JSON.stringify({ schema: 'scripture-armor.lb-supply-inventory/1', tools: { nuclei: { 'darwin-arm64': syntheticRecord(root, opts) }, ...extra } }));
  return file;
}

test('the committed catalog validates; nuclei is not shippable on macOS until the supply gate admits it; curl is system-only; nothing is Linux-only', () => {
  assert.deepEqual(validateToolkitCatalog(catalog), []);
  const nuclei = catalog.tools.find((t) => t.name === 'nuclei'); const curl = catalog.tools.find((t) => t.name === 'curl');
  assert.equal(nuclei.platforms['darwin-arm64'].status, 'missing'); assert.equal(nuclei.source.upstreamRelease, false);
  assert.match(nuclei.platforms['darwin-arm64'].need, /QUARANTINED/); assert.match(nuclei.platforms['darwin-arm64'].need, /never gated/);
  assert.equal(curl.platforms['darwin-arm64'].status, 'system-runtime-not-shippable'); assert.equal(curl.platforms['darwin-arm64'].runtimePath, '/usr/bin/curl');
  for (const p of ['linux-x64', 'linux-arm64']) assert.equal(curl.platforms[p].status, 'missing');
  assert.deepEqual(catalog.tools.filter((t) => t.linuxOnly).map((t) => t.name), []);
  for (const t of catalog.tools) assert.equal(t.adapter.preferred, 'native');
  const asSystem = structuredClone(catalog); asSystem.tools[1].platforms['darwin-arm64'] = { status: 'local-build', localPath: '/usr/bin/curl', sha256: 'a'.repeat(64), size: 1, provenance: 'x' }; asSystem.tools[1].licenceSource = { path: '/x', sha256: 'b'.repeat(64) };
  assert.match(validateToolkitCatalog(asSystem).join(), /platform system binary; it can never be shipped/);
  const linuxOnlyMac = structuredClone(catalog); linuxOnlyMac.tools[0].linuxOnly = true; linuxOnlyMac.tools[0].platforms['darwin-arm64'] = { status: 'local-build', localPath: '/x/nuclei', sha256: 'a'.repeat(64), size: 1, provenance: 'x' };
  assert.match(validateToolkitCatalog(linuxOnlyMac).join(), /linuxOnly tool has no native darwin-arm64 build/);
});

test('the committed catalog + committed supply inventory: the assembler refuses (nothing admitted for darwin-arm64), leaving no output', () => {
  const out = path.join(tmp(), 'toolkit');
  try {
    assert.throws(() => assembleLbToolkit({ out, platform: 'darwin-arm64' }), /no shippable tool for darwin-arm64 \(nuclei: missing, curl: system-runtime-not-shippable\)/);
    assert.equal(fs.existsSync(out), false);
  } finally { fs.rmSync(path.dirname(out), { recursive: true, force: true }); }
});

test('assembly → build staging → BUNDLE pins → Armor\'s verifier: verified packaged toolkit (synthetic stub bytes)', () => {
  const root = tmp();
  try {
    const out = path.join(root, 'toolkit');
    const a = assembleLbToolkit({ catalogFile: syntheticCatalog(root), inventoryFile: syntheticInventory(root), out, platform: 'darwin-arm64', ownerKeyPem: TEST_OWNER_PEM });
    assert.deepEqual(a.included.map((i) => i.name), ['nuclei']);
    const bundle = path.join(root, 'armor'); fs.mkdirSync(path.join(bundle, 'littlebrother'), { recursive: true });
    fs.copyFileSync(CATALOG, path.join(bundle, 'littlebrother', 'toolkit.json')); // what stageStandaloneSources copies
    stageLbToolkit(out, bundle, { platform: 'darwin-arm64' });
    fs.writeFileSync(path.join(bundle, 'BUNDLE.json'), JSON.stringify({ schema: 'scripture-armor.standalone-bundle/1', files: collectBundleRecords(bundle) }));
    const tk = loadPackagedToolkit({ bundleRoot: bundle, platform: 'darwin-arm64' });
    assert.equal(tk.status, 'verified', tk.reasons.join('; ')); assert.deepEqual(Object.keys(tk.tools), ['nuclei']);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('assembler refusals: existing output, changed bytes, links, nothing shippable, relative output', () => {
  const root = tmp();
  try {
    const exists = path.join(root, 'exists'); fs.mkdirSync(exists); fs.mkdirSync(path.join(root, 'a'));
    const good = syntheticCatalog(path.join(root, 'a'));
    assert.throws(() => assembleLbToolkit({ catalogFile: good, out: exists, platform: 'darwin-arm64' }), /already exists/);
    // Supply gate: quarantined and unscanned-other-bytes records exclude the tool (so nothing is shippable); an absent
    // inventory is unreadable gate state and refuses the whole assembly (fail closed) — stricter than the former exclusion.
    for (const [k, inv] of [['q', { status: 'quarantined', verdict: 'warn' }], ['s', { shaOverride: 'f'.repeat(64) }]]) {
      const invFile = syntheticInventory(path.join(root, 'a'), inv);
      assert.throws(() => assembleLbToolkit({ catalogFile: good, inventoryFile: invFile, out: path.join(root, `${k}-out`), platform: 'darwin-arm64', ownerKeyPem: TEST_OWNER_PEM }), /no shippable tool for darwin-arm64 \(nuclei: not-admitted-by-supply-gate/);
      assert.equal(fs.existsSync(path.join(root, `${k}-out`)), false);
    }
    assert.throws(() => assembleLbToolkit({ catalogFile: good, inventoryFile: path.join(root, 'no-such-inventory.json'), out: path.join(root, 'n-out'), platform: 'darwin-arm64', ownerKeyPem: TEST_OWNER_PEM }), /assembly refused: GATE_STATE_UNREADABLE/);
    assert.equal(fs.existsSync(path.join(root, 'n-out')), false);
    for (const [k, opts, re] of [['b', { tamper: true }, /does not match its catalog pin/], ['c', { link: true }, /not a regular file/], ['d', { onlySystem: true }, /no shippable tool for darwin-arm64/]]) {
      fs.mkdirSync(path.join(root, k)); const cat = syntheticCatalog(path.join(root, k), opts);
      assert.throws(() => assembleLbToolkit({ catalogFile: cat, inventoryFile: syntheticInventory(path.join(root, k)), out: path.join(root, `${k}-out`), platform: 'darwin-arm64', ownerKeyPem: TEST_OWNER_PEM }), re);
      assert.equal(fs.existsSync(path.join(root, `${k}-out`)), false, 'a refused assembly leaves no output');
    }
    assert.throws(() => assembleLbToolkit({ out: 'relative/out' }), /absolute/);
    assert.throws(() => assembleLbToolkit({ out: path.join(root, 'linux-out'), platform: 'linux-x64' }), /no shippable tool for linux-x64 \(nuclei: missing, curl: missing\)/);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

// ---------------------------------------------------------------------------------------------------------------
// Packaging rule (2026-11-17, owner requirement): ONLY gate state 'admitted' — security, provenance, licence and an
// owner admission all re-verified — reaches the build output; unreadable gate state fails the build closed.
// ---------------------------------------------------------------------------------------------------------------
/** Catalog with TWO shippable tools (nuclei + a katana clone over the same stub bytes) so inclusion and exclusion meet in one build. */
function twoToolCatalog(root) {
  const file = syntheticCatalog(root); const c = JSON.parse(fs.readFileSync(file, 'utf8'));
  const k = structuredClone(c.tools.find((t) => t.name === 'nuclei')); k.name = 'katana'; k.licenceFile = 'littlebrother/licenses/katana.LICENSE'; c.tools.push(k);
  fs.writeFileSync(file, JSON.stringify(c)); return file;
}

test('packaging: an admitted tool is included while a quarantined tool and a licence-undecided tool are excluded from the same build output', () => {
  for (const [label, katanaOpts, why] of [
    ['quarantined', { name: 'katana', status: 'quarantined', verdict: 'warn' }, /gate state is 'quarantined'/],
    ['licence-undecided', { name: 'katana', licence: 'needs-owner-decision' }, /licence redistribution in a paid commercial bundle: 'needs-owner-decision'/],
    ['licence-no', { name: 'katana', licence: 'no' }, /licence redistribution in a paid commercial bundle: 'no'/],
    ['owner-released-only', { name: 'katana', status: 'owner-released' }, /gate state is 'owner-released', not 'admitted'/],
  ]) {
    const root = tmp();
    try {
      const cat = twoToolCatalog(root);
      const inv = syntheticInventory(root, {}, { katana: { 'darwin-arm64': syntheticRecord(root, katanaOpts) } });
      const out = path.join(root, 'toolkit');
      const a = assembleLbToolkit({ catalogFile: cat, inventoryFile: inv, out, platform: 'darwin-arm64', ownerKeyPem: TEST_OWNER_PEM });
      assert.deepEqual(a.included.map((i) => i.name), ['nuclei'], label);
      const ex = a.excluded.find((x) => x.name === 'katana');
      assert.equal(ex?.status, 'not-admitted-by-supply-gate', label); assert.match(ex.why, why, label);
      assert.deepEqual(fs.readdirSync(path.join(out, 'bin', 'darwin-arm64')), ['nuclei'], `${label}: only the admitted binary is in the build output`);
      assert.deepEqual(fs.readdirSync(path.join(out, 'licenses')), ['nuclei.LICENSE']);
      assert.deepEqual(JSON.parse(fs.readFileSync(path.join(out, 'toolkit.json'), 'utf8')).tools.map((t) => t.name), ['nuclei']);
      assert.equal(a.releaseReady, false, 'an exclusion is never release-ready');
    } finally { fs.rmSync(root, { recursive: true, force: true }); }
  }
});

test('packaging: every missing condition excludes the tool — nothing is admitted on a status string alone', () => {
  const root = tmp();
  try {
    syntheticCatalog(root);
    const toolSha = sha(path.join(root, 'src-bin', 'nuclei'));
    const check = (opts, key, re) => {
      const a = packagingAdmission(syntheticRecord(root, opts), { tool: 'nuclei', platform: 'darwin-arm64', sha256: toolSha, ownerKeyPem: key });
      assert.equal(a.admitted, false, JSON.stringify(opts)); assert.match(a.reasons.join(' | '), re);
    };
    assert.equal(packagingAdmission(syntheticRecord(root), { tool: 'nuclei', platform: 'darwin-arm64', sha256: toolSha, ownerKeyPem: TEST_OWNER_PEM }).admitted, true, 'the fully cleared fixture is admitted');
    check({}, null, /owner key not provisioned/);
    check({ admission: 'none' }, TEST_OWNER_PEM, /no owner admission acknowledgement/);
    check({ admission: 'forged' }, TEST_OWNER_PEM, /owner signature on the admission does not verify/);
    check({ admission: 'other-bytes' }, TEST_OWNER_PEM, /admission names different artifact bytes/);
    check({ verdict: 'warn' }, TEST_OWNER_PEM, /security\/provenance do not clear/);
    check({ checksum: 'not-verified' }, TEST_OWNER_PEM, /security\/provenance do not clear: checksum not-verified/);
    check({ shaOverride: 'f'.repeat(64) }, TEST_OWNER_PEM, /not bytes the supply gate scanned/);
    check({ licence: 'needs-owner-decision' }, TEST_OWNER_PEM, /needs-owner-decision/);
    const noEvidence = syntheticRecord(root); noEvidence.licence.evidence = [];
    assert.match(packagingAdmission(noEvidence, { tool: 'nuclei', platform: 'darwin-arm64', sha256: toolSha, ownerKeyPem: TEST_OWNER_PEM }).reasons.join(' | '), /no licence-file evidence/);
    assert.match(packagingAdmission(null, { tool: 'nuclei', platform: 'darwin-arm64', sha256: toolSha, ownerKeyPem: TEST_OWNER_PEM }).reasons.join(), /no supply-gate record/);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('packaging fails CLOSED when the gate state is unreadable: missing, corrupt, wrong schema or permission-denied inventory → no output at all', () => {
  const root = tmp();
  try {
    const cat = syntheticCatalog(root); syntheticInventory(root);
    const bad = {
      missing: path.join(root, 'absent.json'),
      corrupt: (() => { const f = path.join(root, 'corrupt.json'); fs.writeFileSync(f, '{"schema": "scripture-armor.lb-supply-inventory/1", "tools": {'); return f; })(),
      schema: (() => { const f = path.join(root, 'schema.json'); fs.writeFileSync(f, JSON.stringify({ schema: 'something-else/1', tools: {} })); return f; })(),
      empty: (() => { const f = path.join(root, 'empty.json'); fs.writeFileSync(f, ''); return f; })(),
      ...(process.getuid?.() !== 0 ? { unreadable: (() => { const f = path.join(root, 'noperm.json'); fs.copyFileSync(path.join(root, 'inventory.json'), f); fs.chmodSync(f, 0o000); return f; })() } : {}),
    };
    for (const [k, f] of Object.entries(bad)) {
      const out = path.join(root, `out-${k}`);
      assert.throws(() => assembleLbToolkit({ catalogFile: cat, inventoryFile: f, out, platform: 'darwin-arm64', ownerKeyPem: TEST_OWNER_PEM }), /assembly refused: GATE_STATE_UNREADABLE: .*fails closed/, k);
      assert.equal(fs.existsSync(out), false, `${k}: no build output`);
    }
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('TODAY: the committed gate state admits zero third-party tools — every quarantined record is refused for packaging', () => {
  const inv = JSON.parse(fs.readFileSync(path.join(HERE, '..', 'littlebrother', 'supply', 'inventory.json'), 'utf8'));
  let records = 0;
  for (const [tool, plats] of Object.entries(inv.tools)) {
    for (const [platform, rec] of Object.entries(plats)) {
      for (const s of rec.scans ?? []) {
        records++;
        const a = packagingAdmission(rec, { tool, platform, sha256: s.sha256 });
        assert.equal(a.admitted, false, `${tool}/${platform} ${s.path} must not be packaged`);
      }
    }
  }
  assert.ok(records > 100, `inventory suspiciously small: ${records}`);
  // The owner-ack public key is now provisioned by the OWNER (an agent must never
  // create one). Packaging still admits ZERO — its presence alone bootstraps
  // nothing; admission needs the owner-signed ack + the full-scan standard.
  assert.equal(fs.existsSync(path.join(HERE, '..', 'littlebrother', 'supply', 'owner-ack-key.pub.pem')), true, 'owner-ack key provisioned by the owner');
});

test('a bundle carrying only the catalog reports the toolkit absent (not verified, not refused)', () => {
  const root = tmp();
  try {
    fs.mkdirSync(path.join(root, 'littlebrother')); fs.copyFileSync(CATALOG, path.join(root, 'littlebrother', 'toolkit.json'));
    fs.writeFileSync(path.join(root, 'BUNDLE.json'), JSON.stringify({ schema: 'scripture-armor.standalone-bundle/1', files: collectBundleRecords(root) }));
    const tk = loadPackagedToolkit({ bundleRoot: root, platform: 'darwin-arm64' });
    assert.equal(tk.status, 'absent'); assert.match(tk.reasons[0], /catalog only.*nuclei: missing, curl: system-runtime-not-shippable/);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('container fallback: opt-in, images.json tools only, content-id pinned, --network none, fixture-only, labelled NOT NATIVE', () => {
  // 2026-11-17: the fallback now names the real Linux arm64 tools already on the build Mac (littlebrother/fallback/images.json).
  // Fixture plans stay --network none; real targets need the proven boundary (test/lb-exec-boundary.test.mjs).
  const images = loadFallbackImages();
  assert.equal(images.tools.length, 30); assert.ok(images.tools.every((t) => t.linuxOnly === true));
  for (const im of Object.values(images.images)) assert.match(im.ref, /^sha256:[a-f0-9]{64}$/);
  const scope = { schema: 'scripture-armor.lb-scope/1', scopeId: 's', targets: ['http://10.0.0.5:8080'], addresses: ['10.0.0.5'], allowNonLoopback: true, expiresAt: Math.floor(Date.now() / 1000) + 60 };
  assert.match(planContainerFallback({ tool: 'nuclei', images, fixture: true, target: 'http://127.0.0.1:8000' }).reason, /opt-in only/);
  assert.match(planContainerFallback({ optIn: true, tool: 'not-a-tool', images, fixture: true, target: 'http://127.0.0.1:8000' }).reason, /not a Linux-only fallback tool/);
  const tagged = structuredClone(images); tagged.images['kali-bench'].ref = 'ronin-kali-bench:latest';
  assert.match(planContainerFallback({ optIn: true, tool: 'nuclei', images: tagged, fixture: true, target: 'http://127.0.0.1:8000' }).reason, /pinned by content id or digest/);
  // 2026-11-17: a real target is planned only inside the PROVEN container egress boundary (lb-exec-boundary.mjs); unproven → refused.
  assert.match(planContainerFallback({ optIn: true, tool: 'nuclei', images, scope, target: 'http://10.0.0.5:8080', restrictBoundary: () => 'not proven in this test' }).reason, /container-egress-scoping-not-proven/);
  assert.match(planContainerFallback({ optIn: true, tool: 'nuclei', images, scope, target: 'http://10.0.0.9:8080' }).reason, /outside the approved scope/);
  assert.match(planContainerFallback({ optIn: true, tool: 'nuclei', images, fixture: true, target: 'http://192.168.1.1' }).reason, /fixture target must be/);
  const ok = planContainerFallback({ optIn: true, tool: 'nuclei', images, fixture: true, target: 'http://127.0.0.1:8000', toolArgs: ['-duc', '-u'] });
  assert.equal(ok.ok, true); assert.equal(ok.label, LB_CONTAINER_FALLBACK_LABEL); assert.equal(ok.native, false);
  for (const f of ['--rm', '--pull=never', '--read-only', 'ALL', 'no-new-privileges', '65534:65534']) assert(ok.argv.includes(f), f);
  assert.deepEqual(ok.argv.slice(ok.argv.indexOf('--network'), ok.argv.indexOf('--network') + 2), ['--network', 'none']);
  assert.equal(ok.argv.at(-1), 'http://127.0.0.1:8000'); assert.equal(ok.image.ref, images.images['kali-bench'].ref);
});
