// Little Brother PACKAGED toolkit: manifest-driven layout + in-place verification + engine resolving tools only from the
// canonical bundle path. The "binaries" are SYNTHETIC stubs (tiny node scripts written to a temp dir, hashed here) — no
// real tool is downloaded or run, and the only target is a 127.0.0.1 fixture.
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { collectBundleRecords } from '../build-standalone.mjs';
import { setupTestIssuer, provisionProfile } from './lb-test-trust.mjs';

// 2026-11-17: runs need Armor entitlement (TEST issuer via the test trust anchor — NOT PRODUCTION) and a device-signed
// scope record; packaged nuclei templates must be shipped in littlebrother/templates/.
const issuer = setupTestIssuer();
const { createLbEngine: rawEngine, createPackagedLbEngine: rawPackaged } = await import('../lb-engine.mjs');
const { approveScope } = await import('../lb-scope.mjs');
const { LB_TOOLKIT_SCHEMA, devToolkit, lbBinDir, loadPackagedToolkit, platformKey, stageLbToolkit, validateToolkitManifest } = await import('../lb-toolkit.mjs');
const profileDir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'lb-toolkit-profile-'))); provisionProfile(profileDir, issuer);
const createLbEngine = ({ authorization, ...o }) => rawEngine({ profileDir, scope: authorization, ...o });
const createPackagedLbEngine = ({ authorization, ...o }) => rawPackaged({ profileDir, scope: authorization, ...o });

const PLATFORM = platformKey();
const sha = (p) => createHash('sha256').update(fs.readFileSync(p)).digest('hex');
// Stubs speak just enough of each tool's output format for the adapters; they also echo the PATH they were given.
const STUBS = {
  curl: `#!${process.execPath}
const u = process.argv.at(-1); const r = await fetch(u, { redirect: 'manual' });
process.stdout.write('HTTP/1.1 ' + r.status + ' OK\\r\\nx-powered-by: ' + (r.headers.get('x-powered-by') ?? '') + '\\r\\nserver: stub-path=' + process.env.PATH + '\\r\\n\\r\\n' + await r.text());
`,
  nuclei: `#!${process.execPath}
const u = process.argv[process.argv.indexOf('-u') + 1]; const r = await fetch(u + '/.env'); const t = await r.text();
if (t.includes('DB_PASSWORD=')) console.log(JSON.stringify({ 'template-id': 'stub-exposed-env', 'matched-at': u + '/.env', info: { name: 'Exposed .env file (stub)', severity: 'high' } }));
`,
};

function prepareToolkitSource(root, { licence = 'MIT', extraBin = false, tools = Object.keys(STUBS) } = {}) {
  const src = path.join(root, 'lb-src'); const bin = path.join(src, 'bin', PLATFORM);
  fs.mkdirSync(bin, { recursive: true }); fs.mkdirSync(path.join(src, 'licenses'));
  const entries = tools.map((name) => {
    const file = path.join(bin, name); fs.writeFileSync(file, STUBS[name], { mode: 0o755 });
    fs.writeFileSync(path.join(src, 'licenses', `${name}.LICENSE`), `SYNTHETIC licence text for stub ${name}\n`);
    return { name, version: `stub-${name}-0.0.1`, path: `${lbBinDir(PLATFORM)}/${name}`, sha256: sha(file), size: fs.statSync(file).size, licence: name === 'curl' ? 'curl' : licence,
      licenceFile: `littlebrother/licenses/${name}.LICENSE`, sourceUrl: `https://example.invalid/${name}`, platforms: [PLATFORM], role: 'synthetic stub' };
  });
  if (extraBin) fs.writeFileSync(path.join(bin, 'stowaway'), '#!/bin/sh\n', { mode: 0o755 });
  fs.mkdirSync(path.join(src, 'templates')); fs.writeFileSync(path.join(src, 'templates', 'stub.yaml'), 'id: stub\n');
  fs.writeFileSync(path.join(src, 'toolkit.json'), JSON.stringify({ schema: LB_TOOLKIT_SCHEMA, platform: PLATFORM, tools: entries }, null, 2));
  return src;
}
/** A minimal standalone bundle the way build-standalone produces one: staged toolkit + BUNDLE.json pinning every file. */
function makeBundle(opts) {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'lb-toolkit-')));
  const out = path.join(root, 'armor'); fs.mkdirSync(out);
  fs.writeFileSync(path.join(out, 'armor.mjs'), '// placeholder\n');
  stageLbToolkit(prepareToolkitSource(root, opts), out);
  fs.writeFileSync(path.join(out, 'BUNDLE.json'), JSON.stringify({ schema: 'scripture-armor.standalone-bundle/1', version: '1.2.3', files: collectBundleRecords(out) }));
  return { root, out, binDir: path.join(out, ...lbBinDir(PLATFORM).split('/')), cleanup: () => fs.rmSync(root, { recursive: true, force: true }) };
}
async function fixture() {
  const server = http.createServer((req, res) => {
    if (req.url === '/.env') { res.writeHead(200, { 'content-type': 'text/plain' }); return res.end('DB_PASSWORD=synthetic-fixture-value\n'); }
    res.writeHead(200, { 'x-powered-by': 'FixtureApp/1.0' }); res.end('<h1>fixture</h1>');
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  return { origin: `http://127.0.0.1:${server.address().port}`, close: () => new Promise((r) => { server.closeAllConnections?.(); server.close(r); }) };
}
const auth = (origin) => approveScope({ profileDir, targets: [origin], purpose: 'synthetic fixture test', approvedBy: 'test owner', expiresAt: Math.floor(Date.now() / 1000) + 600 });
const shippedTemplate = (b) => path.join(b.out, 'littlebrother', 'templates', 'stub.yaml');

test('packaged run: tools resolve only from the verified bundle; child PATH is the bundle bin dir; scope still enforced', async () => {
  const b = makeBundle(); const fx = await fixture();
  try {
    const tk = loadPackagedToolkit({ bundleRoot: b.out });
    assert.equal(tk.status, 'verified', tk.reasons.join('; ')); assert.equal(tk.mode, 'packaged'); assert.deepEqual(Object.keys(tk.tools).sort(), ['curl', 'nuclei']);
    const engine = createPackagedLbEngine({ bundleRoot: b.out, authorization: auth(fx.origin) });
    const report = await engine.run([
      { adapter: 'http-probe', target: fx.origin },
      { adapter: 'nuclei', target: fx.origin, template: shippedTemplate(b) },
      { adapter: 'http-probe', target: 'http://127.0.0.1:1' },
    ]);
    assert.equal(report.toolkit.packaged, true); assert.equal(report.toolkit.mode, 'packaged');
    assert.equal(report.steps[0].status, 'completed', JSON.stringify(report.steps[0]));
    assert.match(report.findings[0].detail, /x-powered-by: FixtureApp\/1.0/);
    assert.match(report.findings[0].detail, new RegExp(`stub-path=${b.binDir.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}($|;)`), 'no PATH fallback: the child sees only the bundle bin dir');
    assert(report.findings.some((f) => f.tool === 'nuclei' && f.severity === 'high'));
    assert.equal(report.steps[2].status, 'refused'); assert.match(report.steps[2].reason, /outside the approved scope/);
    for (const s of report.steps.slice(0, 2)) { assert.equal(s.evidence.mode, 'packaged'); assert.match(s.evidence.source, /^packaged in Scripture Armor \(littlebrother\/bin\//); assert(s.evidence.binary.startsWith(b.binDir)); }
  } finally { await fx.close(); b.cleanup(); }
});

test('a tool missing from the bundle is unavailable — never looked up on PATH, even if installed on this machine', async () => {
  const b = makeBundle({ tools: ['curl'] }); const fx = await fixture();
  try {
    const r = await createPackagedLbEngine({ bundleRoot: b.out, authorization: auth(fx.origin) }).run([{ adapter: 'nuclei', target: fx.origin, template: shippedTemplate(b) }]);
    assert.equal(r.steps[0].status, 'unavailable'); assert.match(r.steps[0].reason, /not in this Scripture Armor toolkit/);
  } finally { await fx.close(); b.cleanup(); }
});

test('modified binary: refused at load, and refused by the engine if it changes after verification', async () => {
  const b = makeBundle(); const fx = await fixture();
  try {
    const engine = createPackagedLbEngine({ bundleRoot: b.out, authorization: auth(fx.origin) });
    fs.appendFileSync(path.join(b.binDir, 'curl'), '// tampered\n');
    const r = await engine.run([{ adapter: 'http-probe', target: fx.origin }]);
    assert.equal(r.steps[0].status, 'refused'); assert.match(r.steps[0].reason, /does not match its pin/);
    const again = loadPackagedToolkit({ bundleRoot: b.out });
    assert.equal(again.status, 'refused'); assert.match(again.reasons.join(), /curl: binary modified/);
  } finally { await fx.close(); b.cleanup(); }
});

test('unknown binary, unpinned/modified manifest, symlinked tool, wrong platform: whole toolkit refused', () => {
  const b = makeBundle();
  try {
    fs.writeFileSync(path.join(b.binDir, 'stowaway'), '#!/bin/sh\n', { mode: 0o755 });
    assert.match(loadPackagedToolkit({ bundleRoot: b.out }).reasons.join(), /unknown file\(s\).*stowaway/);
    fs.rmSync(path.join(b.binDir, 'stowaway'));
    assert.equal(loadPackagedToolkit({ bundleRoot: b.out }).status, 'verified');
    const mf = path.join(b.out, 'littlebrother', 'toolkit.json'); const orig = fs.readFileSync(mf);
    fs.writeFileSync(mf, orig.toString().replace('stub-curl-0.0.1', 'stub-curl-9.9.9'));
    assert.match(loadPackagedToolkit({ bundleRoot: b.out }).reasons.join(), /does not match its BUNDLE.json pin/);
    fs.writeFileSync(mf, orig);
    const real = path.join(b.root, 'elsewhere-curl'); fs.renameSync(path.join(b.binDir, 'curl'), real); fs.symlinkSync(real, path.join(b.binDir, 'curl'));
    assert.match(loadPackagedToolkit({ bundleRoot: b.out }).reasons.join(), /curl: not a regular file/);
    assert.match(loadPackagedToolkit({ bundleRoot: b.out, platform: 'linux-riscv64' }).reasons.join(), /toolkit is for/);
    assert.equal(loadPackagedToolkit({ bundleRoot: 'relative/armor' }).status, 'refused');
  } finally { b.cleanup(); }
});

test('engine refuses a packaged toolkit entry that points outside the bundle bin dir, and any unlabelled toolkit', async () => {
  const b = makeBundle(); const fx = await fixture();
  try {
    const tk = loadPackagedToolkit({ bundleRoot: b.out });
    const outside = path.join(b.root, 'curl-copy'); fs.copyFileSync(path.join(b.binDir, 'curl'), outside); fs.chmodSync(outside, 0o755);
    const forged = { ...tk, tools: { ...tk.tools, curl: { ...tk.tools.curl, path: outside } } };
    const r = await createLbEngine({ toolkit: forged, authorization: auth(fx.origin) }).run([{ adapter: 'http-probe', target: fx.origin }]);
    assert.equal(r.steps[0].status, 'refused'); assert.match(r.steps[0].reason, /not inside the packaged toolkit/);
    const u = await createLbEngine({ toolkit: { tools: tk.tools }, authorization: auth(fx.origin) }).run([{ adapter: 'http-probe', target: fx.origin }]);
    assert.equal(u.steps[0].status, 'unavailable'); assert.match(u.steps[0].reason, /no verified Little Brother toolkit/);
  } finally { await fx.close(); b.cleanup(); }
});

test('build-time staging and licence gates: unlisted binary, hash mismatch, copyleft without an owner decision, forbidden tool', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'lb-stage-'));
  try {
    assert.throws(() => stageLbToolkit(prepareToolkitSource(path.join(root, 'a'), { extraBin: true }), path.join(root, 'out-a')), /unlisted Little Brother binaries: stowaway/);
    const src = prepareToolkitSource(path.join(root, 'b')); fs.appendFileSync(path.join(src, 'bin', PLATFORM, 'nuclei'), '\n');
    assert.throws(() => stageLbToolkit(src, path.join(root, 'out-b')), /nuclei does not match its manifest sha256/);
    assert.throws(() => stageLbToolkit(prepareToolkitSource(path.join(root, 'c'), { licence: 'AGPL-3.0' }), path.join(root, 'out-c')), /AGPL-3.0 is not pre-cleared/);
    const base = { name: 'holehe', version: '1', path: `${lbBinDir(PLATFORM)}/holehe`, sha256: 'a'.repeat(64), size: 1, licence: 'MIT', licenceFile: 'littlebrother/licenses/holehe.LICENSE', sourceUrl: 'https://example.invalid', platforms: [PLATFORM] };
    assert.match(validateToolkitManifest({ schema: LB_TOOLKIT_SCHEMA, platform: PLATFORM, tools: [base] }).join(), /holehe: forbidden tool/);
    assert.deepEqual(validateToolkitManifest({ schema: LB_TOOLKIT_SCHEMA, platform: PLATFORM, tools: [{ ...base, name: 'ok', path: `${lbBinDir(PLATFORM)}/ok`, licenceFile: 'littlebrother/licenses/ok.LICENSE', licence: 'GPL-2.0', licenceDecision: { approvedBy: 'owner', reference: 'legal-ticket-1' } }] }), []);
    assert.match(validateToolkitManifest({ schema: LB_TOOLKIT_SCHEMA, platform: PLATFORM, tools: [{ ...base, name: 'x', path: '../../usr/bin/x', licenceFile: 'littlebrother/licenses/x.LICENSE' }] }).join(), /x: path must be/);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('dev toolkit: explicit absolute paths only, labelled NOT packaged', () => {
  assert.throws(() => devToolkit({ curl: { path: 'curl' } }), /absolute path \(no PATH lookup\)/);
  const tk = devToolkit({ curl: { path: process.execPath } });
  assert.equal(tk.mode, 'dev'); assert.match(tk.tools.curl.source, /DEV MODE .* NOT packaged/);
});

test('packaged runs use only nuclei templates shipped in the bundle (a caller-supplied template path is refused before the tool starts)', async () => {
  const b = makeBundle(); const fx = await fixture();
  try {
    const outside = path.join(b.root, 'caller-template.yaml'); fs.writeFileSync(outside, 'id: caller\n');
    const r = await createPackagedLbEngine({ bundleRoot: b.out, authorization: auth(fx.origin) }).run([{ adapter: 'nuclei', target: fx.origin, template: outside }]);
    assert.equal(r.steps[0].status, 'refused'); assert.match(r.steps[0].reason, /only templates shipped in littlebrother\/templates/);
  } finally { await fx.close(); b.cleanup(); }
});
