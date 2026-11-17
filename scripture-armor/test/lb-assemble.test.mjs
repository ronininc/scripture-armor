// Little Brother toolkit catalog (littlebrother/toolkit.json), the local-only assembly script, the catalog-only bundle
// state, and the opt-in container fallback's policy. No downloads; the only real binary touched is the developer
// Mac's Homebrew nuclei, which is hashed and copied into a temp dir (never executed here).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { collectBundleRecords } from '../build-standalone.mjs';
import { assembleLbToolkit } from '../lb-assemble-toolkit.mjs';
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
/** A synthetic supply-gate inventory admitting (or not) the synthetic nuclei stub bytes. */
function syntheticInventory(root, { status = 'admitted', verdict = 'pass', shaOverride = null } = {}) {
  const tool = path.join(root, 'src-bin', 'nuclei');
  const file = path.join(root, 'inventory.json');
  fs.writeFileSync(file, JSON.stringify({ schema: 'scripture-armor.lb-supply-inventory/1', tools: { nuclei: { 'darwin-arm64': { gate: { status, reasons: status === 'admitted' ? [] : ['bin/nuclei: warn'] }, scans: [{ path: 'nuclei', sha256: shaOverride ?? sha(tool), scan: { verdict } }] } } } }));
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
    const a = assembleLbToolkit({ catalogFile: syntheticCatalog(root), inventoryFile: syntheticInventory(root), out, platform: 'darwin-arm64' });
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
    // Supply gate: quarantined, unscanned-other-bytes and absent records all exclude the tool (so nothing is shippable).
    for (const [k, inv] of [['q', { status: 'quarantined', verdict: 'warn' }], ['s', { shaOverride: 'f'.repeat(64) }], ['n', null]]) {
      const invFile = inv ? syntheticInventory(path.join(root, 'a'), inv) : path.join(root, 'no-such-inventory.json');
      assert.throws(() => assembleLbToolkit({ catalogFile: good, inventoryFile: invFile, out: path.join(root, `${k}-out`), platform: 'darwin-arm64' }), /no shippable tool for darwin-arm64 \(nuclei: not-admitted-by-supply-gate/);
      assert.equal(fs.existsSync(path.join(root, `${k}-out`)), false);
    }
    for (const [k, opts, re] of [['b', { tamper: true }, /does not match its catalog pin/], ['c', { link: true }, /not a regular file/], ['d', { onlySystem: true }, /no shippable tool for darwin-arm64/]]) {
      fs.mkdirSync(path.join(root, k)); const cat = syntheticCatalog(path.join(root, k), opts);
      assert.throws(() => assembleLbToolkit({ catalogFile: cat, inventoryFile: syntheticInventory(path.join(root, k)), out: path.join(root, `${k}-out`), platform: 'darwin-arm64' }), re);
      assert.equal(fs.existsSync(path.join(root, `${k}-out`)), false, 'a refused assembly leaves no output');
    }
    assert.throws(() => assembleLbToolkit({ out: 'relative/out' }), /absolute/);
    assert.throws(() => assembleLbToolkit({ out: path.join(root, 'linux-out'), platform: 'linux-x64' }), /no shippable tool for linux-x64 \(nuclei: missing, curl: missing\)/);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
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
