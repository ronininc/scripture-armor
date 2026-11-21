// Gate additions for portable runtimes (2026-11-17): the Ghidra size cap never yields a pass, the keychain-free
// attestation path is origin-checked and fails closed, and per-platform recipes exist for every desktop runtime.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { armorScan, verifyGhAttestationBundle, decide, originFor, SCAN_OK } from '../lb-supply-gate.mjs';
import { RECIPES, NODE_VERSION, PYTHON_VERSION } from '../littlebrother/supply/recipes.mjs';

const tmp = () => fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'rt-gate-')));
const sha = (b) => createHash('sha256').update(b).digest('hex');

test('Ghidra size cap: an over-cap binary is unscanned-engine-error (never pass), the scanner is not called, a partial record stays beside it', async () => {
  const d = tmp();
  try {
    const bin = path.join(d, 'big'); const b = Buffer.alloc(2 * 1024 * 1024); b.writeUInt32BE(0xcffaedfe, 0); fs.writeFileSync(bin, b);
    let called = 0;
    const scanFileImpl = async () => { called++; return { cls: 'binary', record: { verdict: 'pass', findings: [] } }; };
    const partialScanImpl = async () => ({ verdict: 'partial', analysis_confidence: 'partial', findings: [{ rule: 'partial-analysis', severity: 'info', location: '(whole file)' }], counts: {} });
    const r = await armorScan(bin, { ghidraMaxBytes: 1024 * 1024, scanFileImpl, partialOnEngineError: true, partialScanImpl });
    assert.equal(called, 0, 'Ghidra (the scanner) was not invoked');
    assert.equal(r.verdict, 'unscanned-engine-error'); assert.match(r.error, /ENGINE_NOT_ATTEMPTED: 2097152 bytes exceeds this host's Ghidra cap/);
    assert.equal(r.partial.verdict, 'partial'); assert.equal(SCAN_OK(r), false);
    const under = await armorScan(bin, { ghidraMaxBytes: 4 * 1024 * 1024, scanFileImpl });
    assert.equal(called, 1); assert.equal(under.verdict, 'pass', 'under the cap the normal scan runs');
    const txt = path.join(d, 'big.txt'); fs.writeFileSync(txt, 'x'.repeat(2 * 1024 * 1024));
    await armorScan(txt, { ghidraMaxBytes: 1024, scanFileImpl }); assert.equal(called, 2, 'the cap never applies to a non-binary');
    const e = { tool: 'node', origin: { sha256: 'a'.repeat(64) }, checksum: { status: 'verified' }, signatures: [{ kind: 'openpgp', status: 'verified' }], extraction: { problems: [] }, scans: [{ path: 'bin/node', sha256: 'b'.repeat(64), scan: r }] };
    const dec = decide(e); assert.equal(dec.status, 'quarantined'); assert.match(dec.reasons.join(), /unscanned-engine-error.*partial: partial/);
  } finally { fs.rmSync(d, { recursive: true, force: true }); }
});

test('attestation via the public API bundle: origin allow-listed, 404 = none-published, other HTTP = verifier-unavailable, never a gh login', async () => {
  const d = tmp();
  try {
    const f = path.join(d, 'a.tar.gz'); fs.writeFileSync(f, 'bytes');
    const seen = [];
    const fetch404 = async (url, init) => { seen.push({ url, init }); return { status: 404 }; };
    let r = await verifyGhAttestationBundle(f, 'astral-sh/python-build-standalone', { tool: 'python-runtime', work: path.join(d, 'w1'), fetchImpl: fetch404 });
    assert.equal(r.status, 'none-published');
    assert.match(seen[0].url, /^https:\/\/api\.github\.com\/repos\/astral-sh\/python-build-standalone\/attestations\/sha256:[0-9a-f]{64}$/);
    assert.equal(seen[0].init.headers.authorization, undefined, 'unauthenticated');
    r = await verifyGhAttestationBundle(f, 'astral-sh/python-build-standalone', { tool: 'python-runtime', work: path.join(d, 'w2'), fetchImpl: async () => ({ status: 503 }) });
    assert.equal(r.status, 'verifier-unavailable');
    r = await verifyGhAttestationBundle(f, 'evil/repo', { tool: 'python-runtime', work: path.join(d, 'w3'), fetchImpl: fetch404 });
    assert.equal(r.status, 'refused-not-checked', '"failed" is reserved for a verification that ran'); assert.match(r.detail, /not an allow-listed origin.*not checked/);
    const g = decide({ origin: { sha256: 'a'.repeat(64) }, checksum: { status: 'verified' }, signatures: [r], extraction: { problems: [] }, scans: [{ path: 'x', scan: { verdict: 'pass' } }] });
    assert.equal(g.releasable, false, 'an unchecked attestation is never releasable'); assert.ok(g.reasons.some((x) => /refused-not-checked/.test(x)));
    // A bundle that does not match the file: gh (offline, scratch HOME/config, placeholder token) must reject it.
    const bogus = async () => ({ status: 200, json: async () => ({ attestations: [{ bundle: { mediaType: 'application/vnd.dev.sigstore.bundle.v0.3+json', verificationMaterial: {}, dsseEnvelope: { payload: '', payloadType: 'application/vnd.in-toto+json', signatures: [] } } }] }) });
    r = await verifyGhAttestationBundle(f, 'astral-sh/python-build-standalone', { tool: 'python-runtime', work: path.join(d, 'w4'), fetchImpl: bogus });
    assert.ok(['failed', 'verifier-unavailable'].includes(r.status), JSON.stringify(r));
    assert.notEqual(r.status, 'verified');
  } finally { fs.rmSync(d, { recursive: true, force: true }); }
});

// Gate Run 2 (2026-11-20): httpx stopped on "gh-attestation:failed" — the projectdiscovery tools never had the
// attestation API on their allow-list, so the lookup was refused before it ran. Upstream publishes none for httpx
// 1.12.0 (live API: 404): the honest record is none-published; "failed" is reserved for a verification that ran.
test('projectdiscovery tools: attestation API allow-listed; a 404 records none-published, not failed', async () => {
  const d = tmp();
  try {
    const f = path.join(d, 'a.zip'); fs.writeFileSync(f, 'bytes');
    // ffuf + dalfox (owner ruling, 2026-11-20): same gap, same fix.
    for (const [t, repo] of [['httpx', 'projectdiscovery/httpx'], ['nuclei', 'projectdiscovery/nuclei'], ['subfinder', 'projectdiscovery/subfinder'], ['katana', 'projectdiscovery/katana'], ['ffuf', 'ffuf/ffuf'], ['dalfox', 'hahwul/dalfox']]) {
      const seen = [];
      const r = await verifyGhAttestationBundle(f, repo, { tool: t, work: path.join(d, t), fetchImpl: async (url) => { seen.push(url); return { status: 404 }; } });
      assert.equal(r.status, 'none-published', `${t}: ${JSON.stringify(r)}`);
      assert.equal(seen[0], `https://api.github.com/repos/${repo}/attestations/sha256:${sha(fs.readFileSync(f))}`);
      // The check still runs and fails closed: a bundle that does not verify is never 'verified'.
      const bogus = await verifyGhAttestationBundle(f, repo, { tool: t, work: path.join(d, `${t}-b`), fetchImpl: async () => ({ status: 200, json: async () => ({ attestations: [{ bundle: { mediaType: 'application/vnd.dev.sigstore.bundle.v0.3+json', verificationMaterial: {}, dsseEnvelope: { payload: '', payloadType: 'application/vnd.in-toto+json', signatures: [] } } }] }) }) });
      assert.ok(['failed', 'verifier-unavailable'].includes(bogus.status), `${t}: ${JSON.stringify(bogus)}`);
      assert.equal(originFor(t, `https://api.github.com/repos/evil/${t}/attestations/sha256:${'0'.repeat(64)}`), null, `${t}: another repo stays refused`);
    }
  } finally { fs.rmSync(d, { recursive: true, force: true }); }
});

test('recipes: official Node and CPython for every desktop platform, allow-listed origins, signed checksums/attestations', () => {
  const want = ['darwin-arm64', 'darwin-x64', 'linux-x64', 'linux-arm64', 'win-x64'];
  for (const [tool, ver] of [['node', NODE_VERSION], ['python-runtime', PYTHON_VERSION]]) {
    const rs = RECIPES.filter((r) => r.tool === tool);
    assert.deepEqual(rs.map((r) => r.platform).sort(), [...want].sort(), tool);
    for (const r of rs) {
      assert.ok(r.version.startsWith(ver));
      assert.ok(originFor(tool, r.artifact.url), r.artifact.url);
      assert.ok(originFor(tool, r.checksum.url), r.checksum.url);
      assert.ok(r.signatures.length && r.signatures.every((s) => ['openpgp', 'gh-attestation'].includes(s.type)));
    }
  }
  assert.equal(NODE_VERSION, '26.13.1'); assert.equal(PYTHON_VERSION, '3.15.2');
  assert.equal(originFor('python-runtime', 'https://api.github.com/repos/astral-sh/python-build-standalone/attestations/sha256:' + 'a'.repeat(64)).kind, 'github-attestations');
  assert.equal(originFor('node', 'https://api.github.com/repos/nodejs/node/attestations/x'), null);
});
