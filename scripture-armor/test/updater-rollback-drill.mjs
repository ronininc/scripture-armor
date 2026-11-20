// BAD-UPDATE DRILL (owner "updates never brick", req 5). Runs the REAL apply path with a
// build rigged to fail first start and prints a self-certifying receipt: signed feed ->
// signed-bytes verify -> staged-build startup verify -> pointer flip (previous kept) ->
// first start fails -> pointer rolled back, old build running, failure reported, vault
// untouched. Any broken invariant throws, so a clean run IS the proof. Run: node test/updater-rollback-drill.mjs
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import assert from 'node:assert/strict';
import { signEnvelope, createKeyset, publicKeyToB64 } from '../firewall/signing.mjs';
import { fetchPlan, downloadArtifact, sha256, RELEASE_MANIFEST_KIND, RELEASE_MANIFEST_SCHEMA } from '../updater.mjs';
import { NODE_RUNTIME_SCHEMA, NODE_BIN_REL } from '../node-runtime.mjs';
import { commitStagedBuild, confirmFirstStart, readPointer, readFailureReport } from '../updater-rollback.mjs';

const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');
function makeBundle(root, version) { // a valid bundle: passes static startup verification (BUNDLE.json matches bytes)
  fs.mkdirSync(path.join(root, 'runtime/node/bin'), { recursive: true });
  const bytes = Buffer.from('#!scripture-armor node ' + version + '\n'); fs.writeFileSync(path.join(root, NODE_BIN_REL), bytes);
  const rec = { path: NODE_BIN_REL, sha256: sha(bytes), size: bytes.length };
  fs.writeFileSync(path.join(root, 'BUNDLE.json'), JSON.stringify({ version, runtime: { node: { schema: NODE_RUNTIME_SCHEMA, binary: NODE_BIN_REL, files: [rec] } }, files: [rec] }));
  return root;
}
const line = (s) => console.log(s);

const d = fs.mkdtempSync(path.join(os.tmpdir(), 'brick-drill-'));
const pointer = path.join(d, 'current.json'), report = path.join(d, 'update-failure.json');
const statePaths = [path.join(d, 'identity')];
// owner state made once, outside the bundle — the drill proves no update path touches it
const vault = path.join(d, 'identity', 'vault'); fs.mkdirSync(vault, { recursive: true });
const seal = path.join(vault, 'seal.key'); fs.writeFileSync(seal, 'owner-seal-made-once-never-rotated');
const sealBefore = fs.readFileSync(seal), sealMtime = fs.statSync(seal).mtimeMs;

line('=== BAD-UPDATE DRILL — updates never brick ===');

// 0. The currently-running, working build (v1.2.4), committed clean.
const cur = makeBundle(path.join(d, 'v1.2.4'), '1.2.4');
commitStagedBuild({ pointerPath: pointer, bundleRoot: cur, statePaths });
await confirmFirstStart({ pointerPath: pointer, statePaths, startupProbe: async () => ({ ok: true }) });
assert.equal(readPointer(pointer).version, '1.2.4'); assert.equal(readPointer(pointer).firstStartPending, false);
line('0. running build: v1.2.4 (committed clean)');

// 1. REAL apply path: signed release feed -> plan -> download -> signed-bytes verify.
const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519'); const KEYID = 'drill-key';
const KEYSET = createKeyset({ keys: { [KEYID]: { publicKey: publicKeyToB64(publicKey), label: 'NOT-PRODUCTION' } }, test: true, label: 'test' });
const artifactBytes = Buffer.from('a signed v1.2.6 release artifact ' + 'x'.repeat(300));
const MAC = { key: 'scripture-armor-1.2.6.dmg', sha256: sha256(artifactBytes), size: artifactBytes.length };
const manifest = signEnvelope({ kind: RELEASE_MANIFEST_KIND, keyId: KEYID, privateKey, body: { schema: RELEASE_MANIFEST_SCHEMA, product: 'standalone', version: '1.2.6', mac: MAC } });
const feed = 'https://www.ronininc.org/armor-releases/latest.json';
const fetchImpl = async (url) => { const p = new URL(url).pathname;
  if (p.endsWith('/latest.json')) return new Response(JSON.stringify(manifest), { status: 200, headers: { 'content-type': 'application/json' } });
  if (p.endsWith('/' + MAC.key)) return new Response(artifactBytes, { status: 200, headers: { 'content-length': String(MAC.size) } });
  return new Response('{}', { status: 404 }); };
const plan = await fetchPlan({ feedUrl: feed, fetchImpl, currentVersion: '1.2.4', entitlementState: 'owner', keyset: KEYSET, mode: 'test' });
assert.equal(plan.apply, true, 'signed feed verified, newer, entitled');
const bytes = await downloadArtifact({ plan, artifactUrl: new URL(MAC.key, feed).href, fetchImpl }); // verifies bytes vs SIGNED manifest, else throws
assert.equal(sha256(bytes), MAC.sha256);
line('1. signed feed verified; artifact downloaded; bytes match the SIGNED manifest (' + plan.version + ')');

// 2. The staged build passes its OWN startup verification, but is RIGGED to fail first start.
const staged = makeBundle(path.join(d, 'v1.2.6'), '1.2.6'); // static-valid bundle
const commit = commitStagedBuild({ pointerPath: pointer, bundleRoot: staged, statePaths });
assert.equal(commit.committed, true, 'staged build passed verify-before-apply'); assert.equal(commit.firstStartPending, true);
assert.equal(commit.rollbackTarget.version, '1.2.4');
line('2. verify-before-apply PASSED; pointer flipped to 1.2.6 (firstStartPending); previous 1.2.4 kept as rollback target');

// 3. First start: the new build does NOT come up (rigged). Auto-rollback.
const result = await confirmFirstStart({ pointerPath: pointer, reportPath: report, statePaths,
  startupProbe: async () => ({ ok: false, reason: 'the 1.2.6 daemon exited before binding its socket' }) });

// === RECEIPT (asserted invariants) ===
assert.equal(result.rolledBack, true);
assert.equal(readPointer(pointer).version, '1.2.4', 'pointer rolled back to the old build');
assert.equal(readPointer(pointer).bundleRoot, path.resolve(cur), 'the OLD build is what runs now');
assert.equal(readPointer(pointer).firstStartPending, false);
assert.equal(fs.existsSync(path.join(staged, 'BUNDLE.json')), true, 'the failed build is left installed, not deleted (no half-install)');
const rep = readFailureReport(report);
assert.equal(rep.rolledBack, true); assert.equal(rep.failedVersion, '1.2.6'); assert.equal(rep.runningVersion, '1.2.4');
assert.ok(rep.reason && /did not start|daemon/i.test(rep.reason));
assert.deepEqual(fs.readFileSync(seal), sealBefore, 'VAULT SEAL BYTES UNCHANGED');
assert.equal(fs.statSync(seal).mtimeMs, sealMtime, 'vault seal not even rewritten');

line('3. first start FAILED -> auto-rollback');
line('');
line('RECEIPT:');
line('  pointer rolled back to : ' + readPointer(pointer).version + '  (running build)');
line('  failed build           : ' + rep.failedVersion + '  (left installed, not current)');
line('  failure reported       : "' + rep.reason + '"');
line('  owner state (vault seal): UNTOUCHED (same bytes, same mtime)');
line('  no dead install, no silent exit, no owner rescue.');
line('=== DRILL PASSED ===');
fs.rmSync(d, { recursive: true, force: true });
