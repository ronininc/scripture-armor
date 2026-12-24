// The Uncial Antiqua face used to live as a base64 blob inside
// dashboard-view.mjs, which the staged-file check refuses as an embedded
// payload. It now ships as ui/uncial-antiqua.woff2. This test stages the
// real SOURCE_COMPONENTS and runs the same allowlist check the native
// build runs before signing.
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createArmorDashboard } from '../dashboard.mjs';
import {
  loadBundleAllowlist,
  loadBundleExcludeManifest,
  stageSourceComponents,
  stagedFileViolation,
  verifyStagedAllowlist,
} from '../build-standalone.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const FONT_REL = 'ui/uncial-antiqua.woff2';
const FONT = path.join(ROOT, FONT_REL);

function policy() {
  return {
    allowlist: loadBundleAllowlist(ROOT),
    manifest: loadBundleExcludeManifest(path.join(ROOT, 'bundle-exclude-manifest.json')),
  };
}

test('pins stay empty and the only static fonts are the two ui woff2 files', () => {
  const raw = JSON.parse(fs.readFileSync(path.join(ROOT, 'bundle-allowlist.json'), 'utf8'));
  assert.deepEqual(raw.pins, []);
  assert.deepEqual(raw.staticWoff2, [FONT_REL, 'ui/sealed-hand.woff2']);
  const { allowlist } = policy();
  assert.equal(allowlist.pins.size, 0);
  assert.deepEqual([...allowlist.staticWoff2], [FONT_REL, 'ui/sealed-hand.woff2']);
  const npm = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  assert.ok(npm.files.includes('ui'));
  assert.ok(npm.files.includes(FONT_REL));
});

test('a staticWoff2 entry that is not a ui/*.woff2 font refuses the release', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-font-policy-'));
  try {
    fs.copyFileSync(path.join(ROOT, 'tool-registry.json'), path.join(dir, 'tool-registry.json'));
    const base = JSON.parse(fs.readFileSync(path.join(ROOT, 'bundle-allowlist.json'), 'utf8'));
    assert.deepEqual(base.pins, []);
    for (const bad of ['dashboard-view.mjs', 'ui/../evil.woff2', 'ui/nested/evil.woff2', 'tools/colosseum/evil.woff2', '../ui/uncial-antiqua.woff2']) {
      fs.writeFileSync(path.join(dir, 'bundle-allowlist.json'), JSON.stringify({ ...base, staticWoff2: [bad] }));
      assert.throws(() => loadBundleAllowlist(dir), /ui\/\*\.woff2/, bad);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('the woff2 passes only with its magic header, and a script blob still refuses', () => {
  const { allowlist, manifest } = policy();
  const head = fs.readFileSync(FONT).subarray(0, 4).toString('latin1');
  assert.equal(head, 'wOF2');
  assert.equal(stagedFileViolation(FONT_REL, FONT, { allowlist, manifest }), null);
  assert.equal(stagedFileViolation('dashboard-view.mjs', path.join(ROOT, 'dashboard-view.mjs'), { allowlist, manifest }), null);
  assert.equal(fs.readFileSync(path.join(ROOT, 'dashboard-view.mjs'), 'utf8').includes('FONT_WOFF2_B64'), false);

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-font-rule-'));
  try {
    const plain = path.join(dir, 'plain.woff2');
    fs.writeFileSync(plain, 'this is not a font\n');
    assert.equal(stagedFileViolation(FONT_REL, plain, { allowlist, manifest }), 'font magic');

    const stuffed = path.join(dir, 'stuffed.woff2');
    fs.writeFileSync(stuffed, Buffer.concat([Buffer.from('wOF2'), Buffer.from(crypto.randomBytes(4096).toString('base64'))]));
    assert.match(stagedFileViolation(FONT_REL, stuffed, { allowlist, manifest }), /embedded payload/);

    const planted = path.join(dir, 'planted.mjs');
    fs.writeFileSync(planted, `const BLOB = "${crypto.randomBytes(4096).toString('base64')}";\n`);
    const widened = { ...allowlist, staticWoff2: new Set(['planted.mjs', FONT_REL]) };
    assert.match(stagedFileViolation('planted.mjs', planted, { allowlist: widened, manifest }), /embedded payload/);

    const link = path.join(dir, 'link.woff2');
    fs.symlinkSync(FONT, link);
    assert.equal(stagedFileViolation(FONT_REL, link, { allowlist, manifest }), 'symlink');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('staged SOURCE_COMPONENTS pass the native allowlist check with zero violations', () => {
  const out = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-font-stage-'));
  try {
    stageSourceComponents(out);
    const stagedFont = path.join(out, FONT_REL);
    assert.ok(fs.existsSync(stagedFont));
    assert.deepEqual(fs.readFileSync(stagedFont), fs.readFileSync(FONT));
    // --verify-allowlist in build-standalone.mjs calls this same function.
    const result = verifyStagedAllowlist(out, { policyDir: ROOT });
    assert.ok(result.files > 0);
    const { allowlist, manifest } = policy();
    assert.equal(stagedFileViolation(FONT_REL, stagedFont, { allowlist, manifest }), null);
  } finally {
    fs.rmSync(out, { recursive: true, force: true });
  }
});

function getUrl(url) {
  return new Promise((resolve, reject) => {
    const req = http.get(url, (res) => {
      const chunks = [];
      res.on('data', (chunk) => chunks.push(chunk));
      res.on('end', () => resolve({
        status: res.statusCode,
        type: res.headers['content-type'] || '',
        csp: res.headers['content-security-policy'] || '',
        body: Buffer.concat(chunks),
      }));
    });
    req.on('error', reject);
  });
}

test('the dashboard serves only the exact woff2 route and points @font-face at it', async () => {
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-font-http-'));
  const server = createArmorDashboard({ identityDir: path.join(temp, 'identity') });
  await new Promise((resolve) => server['listen'](0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    const fontRes = await getUrl(base + '/ui/uncial-antiqua.woff2');
    assert.equal(fontRes.status, 200);
    assert.equal(fontRes.type, 'font/woff2');
    assert.deepEqual(fontRes.body, fs.readFileSync(FONT));
    assert.equal(fontRes.body.subarray(0, 4).toString('latin1'), 'wOF2');

    const htmlRes = await getUrl(base + '/');
    assert.equal(htmlRes.status, 200);
    const html = htmlRes.body.toString('utf8');
    assert.match(htmlRes.csp, /font-src 'self'/);
    assert.doesNotMatch(htmlRes.csp, /font-src data:/);
    assert.match(html, /url\('\/ui\/uncial-antiqua\.woff2'\) format\('woff2'\)/);
    assert.doesNotMatch(html, /data:font\/woff2/);
    assert.doesNotMatch(html, /FONT_WOFF2_B64/);

    for (const route of [
      '/ui/../package.json',
      '/ui/uncial-antiqua.woff2/../../package.json',
      '/ui/%2e%2e/package.json',
      '/ui/%2e%2e/%2e%2e/dashboard.mjs',
      '/ui/UNCIAL-ANTIQUA-OFL.txt',
      '/ui/uncial-antiqua.woff2/extra',
      '/ui/uncial-antiqua.woff2%00',
      '/UI/uncial-antiqua.woff2',
    ]) {
      const refused = await getUrl(base + route);
      assert.equal(refused.status, 404, route);
      assert.equal(refused.body.includes(Buffer.from('wOF2')), false, route);
      assert.ok(refused.body.length < 1000, route);
    }
  } finally {
    await new Promise((resolve) => server.close(resolve));
    fs.rmSync(temp, { recursive: true, force: true });
  }
});
