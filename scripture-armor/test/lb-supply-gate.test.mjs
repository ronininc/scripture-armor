// Supply-chain gate: origins, redirects, checksums, signatures (OpenPGP via a locally generated key when OpenPGP.js is
// available), sandboxed extraction, scan-driven quarantine, owner acknowledgement, sandboxed behaviour, inventory.
// No network: fetch is stubbed; the only real tools touched are /usr/bin/tar, unzip, sandbox-exec, otool, codesign.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import {
  originFor, fetchArtifact, parseChecksums, verifyChecksum, sandboxProfile, runSandboxed, extractInSandbox, listTree, mustScan,
  armorScan, decide, findingsToAcknowledge, verifyOwnerAck, canonicalJson, quarantine, linkedLibraries, recordInventory, loadInventory,
  INVENTORY_SCHEMA, OWNER_ACK_SCHEMA, inspectCodeSignature, verifyOpenPgp, SCAN_OK,
  ADMISSION_SCHEMA, packagingAdmission, readGateState, verifyAdmission, modeBlind, parseArchiveListing, archiveModes, needsMemberAnalysis, analyseArchiveMembers, applySignatureExceptions, namedException,
} from '../lb-supply-gate.mjs';
import { provenanceBlockers } from '../lb-supply-reverify.mjs';

const tmp = () => fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'lb-gate-')));
const sha = (b) => createHash('sha256').update(b).digest('hex');
const darwin = process.platform === 'darwin' && fs.existsSync('/usr/bin/sandbox-exec');
const OPENPGP = process.env.LB_SUPPLY_OPENPGP_MODULE;

test('origin allow-list: only official prefixes for the named tool, https only, no traversal or credentials', () => {
  assert.equal(originFor('nuclei', 'https://github.com/projectdiscovery/nuclei/releases/download/v3.11.1/nuclei_3.11.1_macOS_arm64.zip').kind, 'github-release');
  assert.equal(originFor('nuclei', 'https://github.com/evil/nuclei/releases/download/v1/x.zip'), null);
  assert.equal(originFor('nuclei', 'http://github.com/projectdiscovery/nuclei/releases/download/v1/x.zip'), null);
  assert.equal(originFor('nuclei', 'https://user:pw@github.com/projectdiscovery/nuclei/releases/download/v1/x.zip'), null);
  assert.equal(originFor('ffuf', 'https://github.com/projectdiscovery/nuclei/releases/download/v1/x.zip'), null, 'another tool\'s origin is refused');
  assert.equal(originFor('node', 'https://nodejs.org/dist/v26.4.0/node-v26.4.0-darwin-arm64.tar.gz').kind, 'nodejs-dist');
  assert.equal(originFor('node', 'https://nodejs.org.evil.example/dist/x'), null);
  assert.equal(originFor('unknown-tool', 'https://nodejs.org/dist/x'), null);
  assert.equal(originFor('exiftool', 'https://exiftool.org/../x'), null);
});

function stubFetch(map) {
  return async (url) => {
    const r = map[url];
    if (!r) return new Response('nope', { status: 404 });
    if (r.redirect) return new Response(null, { status: 302, headers: { location: r.redirect } });
    return new Response(r.body, { status: 200 });
  };
}

test('fetch records url, final url, hops, size, sha256; refuses redirects off the allow-listed hosts', async () => {
  const d = tmp(); const body = Buffer.from('release-bytes');
  const start = 'https://github.com/ffuf/ffuf/releases/download/v2.3.0/ffuf.tar.gz';
  const cdn = 'https://release-assets.githubusercontent.com/x/ffuf.tar.gz';
  const rec = await fetchArtifact('ffuf', start, path.join(d, 'a'), { fetchImpl: stubFetch({ [start]: { redirect: cdn }, [cdn]: { body } }) });
  assert.equal(rec.finalUrl, cdn); assert.deepEqual(rec.hops, [start, cdn]); assert.equal(rec.size, body.length); assert.equal(rec.sha256, sha(body));
  await assert.rejects(fetchArtifact('ffuf', start, path.join(d, 'b'), { fetchImpl: stubFetch({ [start]: { redirect: 'https://evil.example/x' } }) }), /REDIRECT_REFUSED/);
  await assert.rejects(fetchArtifact('ffuf', start, path.join(d, 'c'), { fetchImpl: stubFetch({ [start]: { redirect: 'http://release-assets.githubusercontent.com/x' } }) }), /REDIRECT_REFUSED/);
  await assert.rejects(fetchArtifact('ffuf', 'https://example.com/ffuf.tar.gz', path.join(d, 'd')), /ORIGIN_REFUSED/);
  const sf = 'https://sourceforge.net/projects/exiftool/files/Image-ExifTool-13.64.tar.gz/download';
  const mirror = 'https://cytranet.dl.sourceforge.net/project/exiftool/Image-ExifTool-13.64.tar.gz';
  assert.equal((await fetchArtifact('exiftool', sf, path.join(d, 'e'), { fetchImpl: stubFetch({ [sf]: { redirect: mirror }, [mirror]: { body } }) })).finalUrl, mirror);
  await assert.rejects(fetchArtifact('exiftool', sf, path.join(d, 'f'), { fetchImpl: stubFetch({ [sf]: { redirect: 'https://evil.dl.sourceforge.net.example.com/x' } }) }), /REDIRECT_REFUSED/);
  await assert.rejects(fetchArtifact('exiftool', sf, path.join(d, 'g'), { fetchImpl: stubFetch({ [sf]: { redirect: 'https://a.b.dl.sourceforge.net/x' } }) }), /REDIRECT_REFUSED/);
  await assert.rejects(fetchArtifact('ffuf', start, path.join(d, 'a'), { fetchImpl: stubFetch({}) }), /DEST_EXISTS/);
  assert.equal(fs.existsSync(path.join(d, 'b')), false, 'nothing written on refusal');
});

test('checksum files: GNU, BSD and single-hash forms; mismatch and not-listed are not verified', () => {
  const h = 'a'.repeat(64); const g = 'b'.repeat(64);
  const m = parseChecksums(`${h}  nuclei_3.11.1_macOS_arm64.zip\n${g} *other.zip\nSHA256 (node.tar.gz) = ${'c'.repeat(64)}\nSHA256(Image-ExifTool-13.50.tar.gz)= ${'d'.repeat(64)}\nSHA2-256(Image-ExifTool-13.64.tar.gz)= ${'e'.repeat(64)}\nSHA1(x.tar.gz)= ${'f'.repeat(40)}\n# comment\n`);
  assert.equal(m.get('Image-ExifTool-13.64.tar.gz'), 'e'.repeat(64)); assert.equal(m.has('x.tar.gz'), false);
  assert.equal(m.get('nuclei_3.11.1_macOS_arm64.zip'), h); assert.equal(m.get('other.zip'), g); assert.equal(m.get('node.tar.gz'), 'c'.repeat(64)); assert.equal(m.get('Image-ExifTool-13.50.tar.gz'), 'd'.repeat(64));
  assert.equal(verifyChecksum({ sha256: h }, `${h}  f.zip`, { name: 'f.zip', checksumSource: 's' }).status, 'verified');
  assert.equal(verifyChecksum({ sha256: h }, `${g}  f.zip`, { name: 'f.zip', checksumSource: 's' }).status, 'mismatch');
  assert.equal(verifyChecksum({ sha256: h }, `${h}  g.zip`, { name: 'f.zip', checksumSource: 's' }).status, 'not-listed');
  assert.equal(verifyChecksum({ sha256: h }, `${h}\n`, { name: 'f.zip', checksumSource: 'f.zip.sha256' }).status, 'verified');
});

test('sandbox profile: no network except one fixture port, writes only to the named roots; refuses broad roots', () => {
  const d = tmp();
  const p = sandboxProfile({ writable: [d] });
  assert.match(p, /\(deny network\*\)/); assert.match(p, /\(deny file-write\*\)/); assert.doesNotMatch(p, /remote ip/);
  assert.match(sandboxProfile({ writable: [d], loopbackPort: 18080 }), /remote ip "localhost:18080"/);
  assert.throws(() => sandboxProfile({ writable: ['/'] }), /SANDBOX_SCOPE/);
  assert.throws(() => sandboxProfile({ writable: [os.homedir()] }), /SANDBOX_SCOPE/);
  assert.throws(() => sandboxProfile({ writable: [d], loopbackPort: 80 }), /SANDBOX_SCOPE/);
});

test('sandboxed process cannot write outside its root nor reach the network; the fixture port is reachable', { skip: !darwin && 'sandbox-exec (macOS) not available' }, async () => {
  const d = tmp(); const outside = tmp();
  const ok = await runSandboxed(['/bin/sh', '-c', `echo in > ${d}/f && echo out > ${outside}/f`], { writable: [d] });
  assert.equal(fs.readFileSync(path.join(d, 'f'), 'utf8'), 'in\n'); assert.equal(fs.existsSync(path.join(outside, 'f')), false); assert.notEqual(ok.code, 0);
  const srv = http.createServer((q, r) => r.end('fixture-ok')); await new Promise((r) => srv.listen(0, '127.0.0.1', r)); const port = srv.address().port;
  const other = http.createServer((q, r) => r.end('other')); await new Promise((r) => other.listen(0, '127.0.0.1', r));
  try {
    const allowed = await runSandboxed(['/usr/bin/curl', '-s', '--max-time', '5', `http://127.0.0.1:${port}/`], { writable: [d], loopbackPort: port });
    assert.equal(allowed.stdout, 'fixture-ok');
    const denied = await runSandboxed(['/usr/bin/curl', '-s', '--max-time', '5', `http://127.0.0.1:${other.address().port}/`], { writable: [d], loopbackPort: port });
    assert.notEqual(denied.code, 0); assert.equal(denied.stdout, '');
    const ext = await runSandboxed(['/usr/bin/curl', '-s', '--max-time', '5', 'https://1.1.1.1/'], { writable: [d] });
    assert.notEqual(ext.code, 0);
  } finally { srv.close(); other.close(); }
});

test('extraction runs in the sandbox into a new dir; escaping links and setuid bits are reported', { skip: !darwin && 'macOS only' }, async () => {
  const d = tmp(); const src = path.join(d, 'src'); fs.mkdirSync(path.join(src, 'pkg'), { recursive: true });
  fs.writeFileSync(path.join(src, 'pkg', 'tool'), '#!/bin/sh\necho hi\n', { mode: 0o755 }); fs.writeFileSync(path.join(src, 'pkg', 'README'), 'readme');
  fs.symlinkSync('../../../../etc/passwd', path.join(src, 'pkg', 'escape'));
  assert.equal(spawnSync('/usr/bin/tar', ['-czf', path.join(d, 'a.tar.gz'), '-C', src, 'pkg']).status, 0);
  const t = await extractInSandbox(path.join(d, 'a.tar.gz'), path.join(d, 'x'), 'tar');
  assert.deepEqual(t.files.map((f) => f.path).sort(), ['pkg/README', 'pkg/tool']);
  assert.ok(t.problems.some((p) => /leaves the extraction root/.test(p)));
  assert.deepEqual(t.files.filter((f) => mustScan(t.root, f)).map((f) => f.path), ['pkg/tool']);
  await assert.rejects(extractInSandbox(path.join(d, 'a.tar.gz'), path.join(d, 'x'), 'tar'), /DEST_EXISTS/);
  await assert.rejects(extractInSandbox(path.join(d, 'a.tar.gz'), path.join(d, 'y'), 'rar'), /EXTRACT_KIND/);
});

// Gate Run 1 (2026-11-20): staged on the SD card's FAT filesystem (msdos, noowners: every file reads 0700), the walk took
// the executable bit from the disk, so 473 node docs/man pages/JSON (0644 in the signed tarball) became
// executable-not-analysed. On a mode-blind staging filesystem the archive header is the mode authority.
test('mode-blind staging: member modes come from the archive header, never from a FAT disk', { skip: !darwin && 'macOS only' }, async () => {
  const listing = [
    'drwxr-xr-x  0 admin  staff       0 Nov 10 17:17 node-v1/',
    '-rw-r--r--  0 admin  staff  156386 Nov 10 17:17 node-v1/LICENSE',
    '-rwxr-xr-x  0 admin  staff     999 Nov 10 17:17 ./node-v1/bin/node',
    'lrwxr-xr-x  0 admin  staff       0 Nov 10 17:17 node-v1/bin/npm -> ../lib/npm-cli.js',
    'hrw-r--r--  0 admin  staff       0 Nov 10 17:17 node-v1/doc copy.md link to node-v1/LICENSE',
    '-rwsr-xr-x  0 root   wheel     10 Jan  1  2025 node-v1/bin/su',
  ].join('\n');
  const m = parseArchiveListing(listing);
  assert.deepEqual([...m.keys()].sort(), ['node-v1/LICENSE', 'node-v1/bin/node', 'node-v1/bin/su', 'node-v1/doc copy.md']);
  assert.equal(m.get('node-v1/LICENSE'), 0o644); assert.equal(m.get('node-v1/bin/node'), 0o755); assert.equal(m.get('node-v1/bin/su'), 0o4755);
  // A FAT-like tree: every file on disk reads 0700.
  const d = tmp(); const root = path.join(d, 't'); fs.mkdirSync(path.join(root, 'node-v1', 'bin'), { recursive: true });
  for (const f of ['node-v1/LICENSE', 'node-v1/bin/node', 'node-v1/stray.txt']) { fs.writeFileSync(path.join(root, f), 'x'); fs.chmodSync(path.join(root, f), 0o700); }
  const disk = listTree(root);
  assert.ok(disk.files.every((f) => f.executable), 'the disk alone marks everything executable (the Run 1 defect)');
  const t = listTree(root, { declaredModes: m }); const by = Object.fromEntries(t.files.map((f) => [f.path, f]));
  assert.equal(by['node-v1/LICENSE'].executable, false); assert.equal(by['node-v1/LICENSE'].modeSource, 'archive-header');
  assert.equal(by['node-v1/bin/node'].executable, true);
  assert.equal(by['node-v1/stray.txt'].executable, true, 'a file the archive does not list is never downgraded'); assert.equal(by['node-v1/stray.txt'].modeSource, 'unlisted');
  // The real listing path: bsdtar in the sandbox over a real archive.
  const src = path.join(d, 'src'); fs.mkdirSync(path.join(src, 'pkg'), { recursive: true });
  fs.writeFileSync(path.join(src, 'pkg', 'tool'), '#!/bin/sh\n', { mode: 0o755 }); fs.writeFileSync(path.join(src, 'pkg', 'README.md'), 'r', { mode: 0o644 });
  assert.equal(spawnSync('/usr/bin/tar', ['-czf', path.join(d, 'a.tar.gz'), '-C', src, 'pkg']).status, 0);
  const am = await archiveModes(path.join(d, 'a.tar.gz'), path.join(d, 'scratch'));
  assert.equal(am.get('pkg/tool') & 0o111, 0o111); assert.equal(am.get('pkg/README.md'), 0o644);
  assert.equal(fs.existsSync(path.join(d, 'scratch')), false, 'the listing scratch dir is removed');
  // POSIX staging is unchanged: modes from the disk, recorded as such; the probe leaves nothing behind.
  assert.equal(modeBlind(d), false);
  const x = await extractInSandbox(path.join(d, 'a.tar.gz'), path.join(d, 'x'), 'tar');
  assert.deepEqual(x.modes, { stagingFs: 'posix', source: 'filesystem' });
  assert.deepEqual(x.files.map((f) => [f.path, f.executable]).sort(), [['pkg/README.md', false], ['pkg/tool', true]]);
});

// Gate Run 2 (2026-11-20): Ghidra refused exiftool's fixture t/images/EXE.a as a whole, so its Mach-O member test.o
// was never analysed. Owner ruling: fixture archive code members are analysed one by one; data members are data.
test('fixture archive members: code members are analysed, the archive passes only when every member is', { skip: !darwin && 'macOS only' }, async () => {
  const d = tmp(); const src = path.join(d, 'src'); fs.mkdirSync(src);
  const macho = Buffer.alloc(64); macho.writeUInt32BE(0xcffaedfe, 0); fs.writeFileSync(path.join(src, 'code.o'), macho);
  // Written byte-for-byte (common ar format): macOS `ar rc` runs ranlib, which drops members that are not real objects.
  const hdr = (name, size) => Buffer.from(`${name.padEnd(16)}${'0'.padEnd(12)}${'0'.padEnd(6)}${'0'.padEnd(6)}${'100644'.padEnd(8)}${String(size).padEnd(10)}\`\n`, 'latin1');
  const data = Buffer.from('plain data');
  fs.writeFileSync(path.join(d, 'EXE.a'), Buffer.concat([Buffer.from('!<arch>\n'), hdr('code.o', macho.length), macho, hdr('notes.txt', data.length), data]));
  const refused = { verdict: 'unscanned-engine-error', error: 'GHIDRA_FAILED: import-refused: Ghidra could not load the file as a program (No load spec found)' };
  const a = path.join(d, 'EXE.a');
  assert.equal(needsMemberAnalysis('pkg/t/images/EXE.a', a, refused), true);
  assert.equal(needsMemberAnalysis('pkg/lib/EXE.a', a, refused), false, 'outside a fixture tree an engine error stays a cold stop');
  assert.equal(needsMemberAnalysis('pkg/t/images/EXE.a', a, { verdict: 'unscanned-engine-error', error: 'ENGINE_TIMEOUT' }), false, 'only an import refusal qualifies');
  const seen = [];
  const ok = await analyseArchiveMembers(a, refused, { scratch: path.join(d, 's1'), scanMember: async (m, kind) => { seen.push([path.basename(m), kind]); return { verdict: 'warn', engine: 'ghidra-stub', findings: [{ rule: 'r', severity: 'medium', location: '0x10' }] }; } });
  assert.deepEqual(seen, [['code.o', 'macho']], 'only the code member goes to the engine');
  assert.equal(ok.verdict, 'warn'); assert.equal(ok.cls, 'binary');
  assert.deepEqual(ok.findings.map((f) => f.location), ['code.o: 0x10']);
  assert.equal(ok.memberAnalysis.archiveRefusal, refused.error);
  assert.deepEqual(ok.memberAnalysis.members.map((m) => [m.member, m.verdict]).sort(), [['code.o', 'warn'], ['notes.txt', 'not-applicable']]);
  const bad = await analyseArchiveMembers(a, refused, { scratch: path.join(d, 's2'), scanMember: async () => ({ verdict: 'unscanned-engine-error', error: 'GHIDRA_FAILED' }) });
  assert.equal(bad.verdict, 'unscanned-engine-error', 'a member that is not analysed keeps the archive incomplete');
  assert.deepEqual(bad.memberAnalysis.incomplete, ['code.o']);
  assert.deepEqual(fs.readdirSync(path.join(d, 's1')), [], 'member extraction leaves nothing behind');
});

const scanStub = (verdict, findings = [], cls = 'source') => async () => ({ cls, record: { verdict, findings, analysis_confidence: 'full', counts: {}, engine: { name: 'lexical', version: 't', rules: 'r' }, shortfalls: [] } });
const goodEntry = (scans) => ({ tool: 'ffuf', origin: { sha256: 'e'.repeat(64) }, checksum: { status: 'verified' }, signatures: [{ kind: 'gh-attestation', status: 'none-published' }], extraction: { problems: [] }, scans });

test('armorScan maps scanner output; scanner errors and executable data files are not a pass', async () => {
  const pass = await armorScan('/x', { scanFileImpl: scanStub('pass') }); assert.equal(pass.verdict, 'pass'); assert.match(pass.summary, /no findings by Armor scan/); assert.doesNotMatch(pass.summary, /malware/i);
  const err = await armorScan('/x', { scanFileImpl: async () => { const e = new Error('no ghidra'); e.code = 'GHIDRA_NOT_FOUND'; throw e; } });
  assert.equal(err.verdict, 'unscanned-engine-error'); assert.match(err.error, /GHIDRA_NOT_FOUND/); assert.equal(SCAN_OK(err), false);
  assert.equal((await armorScan('/x', { scanFileImpl: scanStub('not-applicable', [], 'data'), executable: true })).verdict, 'executable-not-analysed');
  assert.equal((await armorScan('/x', { scanFileImpl: scanStub('not-applicable', [], 'data') })).verdict, 'not-applicable');
  const hung = await armorScan('/x', { scanFileImpl: () => new Promise(() => {}), watchdogMs: 50 });
  assert.equal(hung.verdict, 'unscanned-engine-error'); assert.match(hung.error, /gate watchdog/);
});

test('decision: provenance failures are hard quarantine; scan findings quarantine; clean entries are admitted', async () => {
  const pass = { path: 'bin/ffuf', sha256: '1'.repeat(64), scan: await armorScan('/x', { scanFileImpl: scanStub('pass') }) };
  const warn = { path: 'bin/ffuf', sha256: '1'.repeat(64), scan: await armorScan('/x', { scanFileImpl: scanStub('warn', [{ rule: 'sink-reachability', severity: 'high', location: 'main -> exec' }]) }) };
  assert.equal(decide(goodEntry([pass])).status, 'admitted');
  const q = decide(goodEntry([warn])); assert.equal(q.status, 'quarantined'); assert.equal(q.releasable, true); assert.match(q.reasons.join(), /warn/);
  assert.equal(decide({ ...goodEntry([pass]), checksum: { status: 'mismatch' } }).status, 'quarantined');
  assert.equal(decide({ ...goodEntry([pass]), checksum: undefined }).status, 'quarantined');
  assert.equal(decide({ ...goodEntry([pass]), signatures: [{ kind: 'openpgp', status: 'verifier-unavailable', publisherSigns: true }] }).releasable, false);
  assert.equal(decide({ ...goodEntry([pass]), signatures: [{ kind: 'gh-attestation', status: 'failed' }] }).status, 'quarantined');
  assert.equal(decide({ ...goodEntry([pass]), signatures: [] }).status, 'quarantined', 'signature status must be stated');
  assert.equal(decide({ ...goodEntry([pass]), extraction: { problems: ['link x leaves the extraction root'] } }).status, 'quarantined');
  assert.equal(decide(goodEntry([])).status, 'quarantined', 'nothing scanned = not admitted');
  assert.equal(decide(goodEntry([{ path: 'a', sha256: '2'.repeat(64), scan: { verdict: 'unscanned-engine-error', error: 'ENGINE_TIMEOUT' } }])).status, 'quarantined');
});

test('owner acknowledgement: only an Ed25519 signature by the pinned key covering EVERY finding releases; never for provenance', async () => {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519'); const pem = publicKey.export({ type: 'spki', format: 'pem' });
  const other = generateKeyPairSync('ed25519');
  const scans = [{ path: 'bin/ffuf', sha256: '1'.repeat(64), scan: await armorScan('/x', { scanFileImpl: scanStub('warn', [{ rule: 'sink-reachability', severity: 'high', location: 'a' }, { rule: 'x', severity: 'medium', location: 'b' }]) }) }];
  const entry = goodEntry(scans); const findings = findingsToAcknowledge(scans); assert.equal(findings.length, 2);
  const mk = (fs_, key = privateKey) => { const body = { schema: OWNER_ACK_SCHEMA, tool: 'ffuf', artifact_sha256: entry.origin.sha256, findings: fs_, acknowledged_by: 'owner', acknowledged_at: '2026-11-17T00:00:00Z', statement: 'I accept these findings' }; return { ...body, signature: sign(null, Buffer.from(canonicalJson(body)), key).toString('base64') }; };
  assert.equal(decide(entry, { ack: mk(findings), ownerKeyPem: pem }).status, 'owner-released');
  assert.match(decide(entry, { ack: mk(findings.slice(0, 1)), ownerKeyPem: pem }).reasons.join(), /not acknowledged/);
  assert.match(decide(entry, { ack: mk(findings, other.privateKey), ownerKeyPem: pem }).reasons.join(), /does not verify/);
  const tampered = mk(findings); tampered.statement = 'changed'; assert.equal(verifyOwnerAck(tampered, { tool: 'ffuf', artifactSha256: entry.origin.sha256, findings, ownerKeyPem: pem }).valid, false);
  assert.match(decide(entry, { ack: mk(findings), ownerKeyPem: null }).reasons.join(), /not provisioned/);
  assert.equal(decide({ ...entry, checksum: { status: 'mismatch' } }, { ack: mk(findings), ownerKeyPem: pem }).status, 'quarantined', 'provenance failures cannot be acknowledged away');
});

test('quarantine moves files (never deletes) and records the decision; inventory merges per tool/platform', () => {
  const d = tmp(); const f = path.join(d, 'artifact.zip'); fs.writeFileSync(f, 'x');
  const r = quarantine(d, 'ffuf', [f], { status: 'quarantined', reasons: ['r'] });
  assert.equal(fs.existsSync(f), false); assert.equal(fs.readFileSync(path.join(d, 'quarantine', 'ffuf', 'artifact.zip'), 'utf8'), 'x');
  assert.equal(JSON.parse(fs.readFileSync(path.join(r.dir, 'QUARANTINE.json'), 'utf8')).decision.reasons[0], 'r');
  const inv = path.join(d, 'inv.json');
  recordInventory('ffuf', 'darwin-arm64', { version: '2.3.0' }, inv); recordInventory('ffuf', 'linux-arm64', { version: '2.3.0' }, inv);
  const got = loadInventory(inv); assert.equal(got.schema, INVENTORY_SCHEMA); assert.deepEqual(Object.keys(got.tools.ffuf).sort(), ['darwin-arm64', 'linux-arm64']);
});

test('committed inventory, if present, uses the schema and never claims "malware-free"', () => {
  const file = path.join(path.dirname(new URL(import.meta.url).pathname), '..', 'littlebrother', 'supply', 'inventory.json');
  if (!fs.existsSync(file)) return;
  const text = fs.readFileSync(file, 'utf8'); const inv = JSON.parse(text);
  assert.equal(inv.schema, INVENTORY_SCHEMA); assert.doesNotMatch(text, /malware[- ]free/i);
  for (const [tool, plats] of Object.entries(inv.tools)) for (const [plat, rec] of Object.entries(plats)) {
    if (rec.gate?.status === 'admitted') {
      assert.ok(rec.checksum?.status === 'verified', `${tool}/${plat} admitted without a verified checksum`);
      assert.ok(rec.scans?.length && rec.scans.every((s) => SCAN_OK(s.scan)), `${tool}/${plat} admitted with a non-pass scan`);
    }
  }
});

test('otool dependency classification and read-only code-signature inspection', { skip: !darwin && 'macOS only' }, () => {
  const l = linkedLibraries('/bin/ls'); assert.equal(l.status, 'ok'); assert.ok(l.libs.every((x) => x.class === 'system'));
  const c = inspectCodeSignature('/bin/ls'); assert.ok(['developer-id', 'unknown'].includes(c.status) || c.authority.length > 0);
});

test('OpenPGP detached signature verification against a locally generated key', { skip: !OPENPGP && 'set LB_SUPPLY_OPENPGP_MODULE to a verified OpenPGP.js dist/node/openpgp.mjs' }, async () => {
  const openpgp = await import(OPENPGP); const d = tmp();
  const { privateKey, publicKey } = await openpgp.generateKey({ type: 'ecc', curve: 'curve25519Legacy', userIDs: [{ name: 'test' }], format: 'armored' });
  const other = await openpgp.generateKey({ type: 'ecc', curve: 'curve25519Legacy', userIDs: [{ name: 'other' }], format: 'armored' });
  const data = path.join(d, 'SHASUMS256.txt'); fs.writeFileSync(data, 'abc  file\n');
  const sig = await openpgp.sign({ message: await openpgp.createMessage({ binary: fs.readFileSync(data) }), signingKeys: await openpgp.readKey({ armoredKey: privateKey }), detached: true });
  fs.writeFileSync(path.join(d, 'x.asc'), sig);
  assert.equal((await verifyOpenPgp({ dataFile: data, signatureFile: path.join(d, 'x.asc'), keys: [publicKey], openpgpModule: OPENPGP })).status, 'verified');
  assert.notEqual((await verifyOpenPgp({ dataFile: data, signatureFile: path.join(d, 'x.asc'), keys: [other.publicKey], openpgpModule: OPENPGP })).status, 'verified');
  fs.appendFileSync(data, 'tampered\n');
  assert.notEqual((await verifyOpenPgp({ dataFile: data, signatureFile: path.join(d, 'x.asc'), keys: [publicKey], openpgpModule: OPENPGP })).status, 'verified');
});

test.todo('owner-ack key provisioning: littlebrother/supply/owner-ack-key.pub.pem is the owner\'s to create; until then no quarantined tool can be released');

test('bundle-vs-official comparison: identical, pruned (manifest-covered), unexpected missing, extra and differing files are separated', async () => {
  const { compareTrees, machoSegmentHashes } = await import('../littlebrother/supply/compare-bundle.mjs');
  const d = tmp(); const a = path.join(d, 'official'); const b = path.join(d, 'bundle');
  for (const r of [a, b]) fs.mkdirSync(path.join(r, 'support'), { recursive: true });
  fs.mkdirSync(path.join(a, 'docs')); fs.writeFileSync(path.join(a, 'docs', 'help.html'), 'h');
  for (const r of [a, b]) fs.writeFileSync(path.join(r, 'support', 'same.txt'), 'same');
  fs.writeFileSync(path.join(a, 'support', 'gone.txt'), 'x'); fs.writeFileSync(path.join(a, 'support', 'changed.txt'), 'a'); fs.writeFileSync(path.join(b, 'support', 'changed.txt'), 'b');
  fs.writeFileSync(path.join(b, 'support', 'added.txt'), 'n');
  const r = compareTrees(a, b, { pruneDeny: ['docs'] });
  assert.deepEqual(r.summary, { officialFiles: 4, bundleFiles: 3, identical: 1, pruned: 1, machoResigned: 0, differs: 1, missingUnexpected: 1, extraInBundle: 1 });
  assert.equal(r.verdict, 'unexplained-differences');
  assert.equal(machoSegmentHashes(Buffer.from('not a mach-o file at all, really')), null);
  if (process.platform === 'darwin') { const h = machoSegmentHashes(fs.readFileSync('/bin/ls')); assert.ok(h.length >= 1 && Object.keys(h[0].segs).some((k) => k.startsWith('__TEXT,__text'))); }
});

test('bundle comparison straight from a release zip (no extraction) matches the directory comparison', { skip: !darwin && 'macOS zip tool' }, async () => {
  const { compareTrees } = await import('../littlebrother/supply/compare-bundle.mjs');
  const d = tmp(); const a = path.join(d, 'rel'); const b = path.join(d, 'bundle');
  fs.mkdirSync(path.join(a, 'support'), { recursive: true }); fs.mkdirSync(path.join(b, 'support'), { recursive: true });
  fs.writeFileSync(path.join(a, 'support', 'same.txt'), 'same'.repeat(500)); fs.writeFileSync(path.join(b, 'support', 'same.txt'), 'same'.repeat(500));
  fs.writeFileSync(path.join(a, 'support', 'diff.txt'), 'a'); fs.writeFileSync(path.join(b, 'support', 'diff.txt'), 'b');
  assert.equal(spawnSync('/usr/bin/zip', ['-qr', path.join(d, 'r.zip'), 'rel'], { cwd: d }).status, 0);
  const z = compareTrees(null, b, { officialZip: path.join(d, 'r.zip'), zipRoot: 'rel/' });
  assert.deepEqual(z.summary, compareTrees(a, b).summary); assert.equal(z.summary.identical, 1); assert.equal(z.summary.differs, 1);
});

test('selective sandboxed extraction takes only the requested members', { skip: !darwin && 'macOS only' }, async () => {
  const d = tmp(); const rel = path.join(d, 'g', 'Ghidra', 'Features', 'Decompiler', 'os', 'mac_arm_64'); fs.mkdirSync(rel, { recursive: true });
  fs.writeFileSync(path.join(rel, 'decompile'), 'bin'); fs.mkdirSync(path.join(d, 'g', 'docs')); fs.writeFileSync(path.join(d, 'g', 'docs', 'big.html'), 'x'); fs.writeFileSync(path.join(d, 'g', 'LICENSE'), 'L');
  assert.equal(spawnSync('/usr/bin/zip', ['-qr', path.join(d, 'g.zip'), 'g'], { cwd: d }).status, 0);
  const t = await extractInSandbox(path.join(d, 'g.zip'), path.join(d, 'x'), 'zip', { include: ['*/os/*', '*LICENSE*', '*NO-SUCH-NOTICE*'] });
  assert.deepEqual(t.files.map((f) => f.path).sort(), ['g/Ghidra/Features/Decompiler/os/mac_arm_64/decompile', 'g/LICENSE']);
});

// ---------------------------------------------------------------------------------------------------------------
// Packaging admission + fail-closed gate state (2026-11-17). Build-output tests live in test/lb-assemble.test.mjs.
// ---------------------------------------------------------------------------------------------------------------
test('a corrupt inventory is never read as empty nor overwritten by recordInventory (it throws INVENTORY_UNREADABLE)', () => {
  const d = tmp(); const inv = path.join(d, 'inv.json');
  fs.writeFileSync(inv, '{"schema": "scripture-armor.lb-supply-inventory/1", "tools": {"ffuf": ');
  assert.throws(() => loadInventory(inv), /INVENTORY_UNREADABLE/);
  assert.throws(() => recordInventory('x', 'darwin-arm64', { v: 1 }, inv), /INVENTORY_UNREADABLE/);
  assert.match(fs.readFileSync(inv, 'utf8'), /"ffuf": $/, 'the corrupt file is left exactly as it was for a human to inspect');
  assert.deepEqual(loadInventory(path.join(d, 'absent.json')).tools, {}, 'a missing inventory is an empty one (first record creates it)');
  for (const bad of ['', '[]', '{"schema":"other/1","tools":{}}']) { fs.writeFileSync(inv, bad); assert.throws(() => readGateState(inv), /GATE_STATE_UNREADABLE/); }
  assert.throws(() => readGateState(path.join(d, 'absent.json')), /GATE_STATE_UNREADABLE: .*fails closed/);
});

test('packaging admission: security + provenance + licence + owner admission (pinned key) are all required; a quarantined or licence-undecided tool is never admitted', () => {
  const owner = generateKeyPairSync('ed25519'); const pem = owner.publicKey.export({ type: 'spki', format: 'pem' }); // TEST-ONLY key, in-memory
  const art = 'a'.repeat(64); const licSha = 'b'.repeat(64);
  const body = { schema: ADMISSION_SCHEMA, tool: 't', platform: 'darwin-arm64', artifact_sha256: art, licence_decision: 'yes', licence_evidence_sha256: [licSha], acknowledged_by: 'TEST OWNER', acknowledged_at: '2026-11-17T00:00:00Z', statement: 'test' };
  const admission = { ...body, signature: sign(null, Buffer.from(canonicalJson(body)), owner.privateKey).toString('base64') };
  const rec = (o = {}) => ({ tool: 't', origin: { sha256: art }, checksum: { status: 'verified' }, signatures: [{ kind: 'gh-attestation', status: 'verified' }], scans: [{ path: 't', sha256: art, scan: { verdict: 'pass' } }],
    gate: { status: 'admitted' }, licence: { redistribution: 'yes', evidence: [{ path: 'LICENSE', sha256: licSha }] }, admission, ...o });
  const adm = (r, key = pem) => packagingAdmission(r, { tool: 't', platform: 'darwin-arm64', sha256: art, ownerKeyPem: key });
  assert.equal(adm(rec()).admitted, true);
  assert.equal(adm(rec(), null).admitted, false, 'no owner key provisioned → nothing admitted');
  assert.match(adm(rec({ gate: { status: 'quarantined' } })).reasons.join(), /not 'admitted'/);
  assert.match(adm(rec({ licence: { redistribution: 'needs-owner-decision', evidence: [{ path: 'LICENSE', sha256: licSha }] } })).reasons.join(), /needs-owner-decision/);
  assert.match(adm(rec({ licence: {} })).reasons.join(), /no licence redistribution decision/);
  assert.match(adm(rec({ checksum: { status: 'not-verified' } })).reasons.join(), /security\/provenance do not clear/);
  assert.match(adm(rec({ signatures: [{ kind: 'openpgp', status: 'weak-hash-rejected', publisherSigns: true }] })).reasons.join(), /security\/provenance do not clear/);
  assert.match(adm(rec({ scans: [{ path: 't', sha256: art, scan: { verdict: 'warn', findings: [{ rule: 'x', severity: 'high', location: 'l' }] } }] })).reasons.join(), /security\/provenance do not clear/);
  assert.match(adm(rec({ admission: { ...admission, statement: 'changed after signing' } })).reasons.join(), /does not verify/);
  assert.equal(verifyAdmission(admission, { tool: 't', platform: 'darwin-arm64', artifactSha256: art, licence: { redistribution: 'yes', evidence: [{ sha256: 'c'.repeat(64) }] }, ownerKeyPem: pem }).valid, false, 'admission must name exactly the recorded licence evidence');
});

test('provenance blockers: SHA-1-only signatures, unpublished keys and unverified checksums are hard blockers; none-published (publisher never signs) is not', () => {
  assert.deepEqual(provenanceBlockers({ checksum: { status: 'verified' }, signatures: [{ kind: 'gh-attestation', status: 'none-published' }] }), []);
  assert.match(provenanceBlockers({ checksum: { status: 'verified' }, signatures: [{ kind: 'openpgp', status: 'weak-hash-rejected', publisherSigns: true }] }).join(), /SHA-1/);
  assert.match(provenanceBlockers({ checksum: { status: 'verified' }, signatures: [{ kind: 'openpgp', status: 'unknown-signer', publisherSigns: true, signer: { keyID: 'F860001E7E0108E9' } }] }).join(), /F860001E7E0108E9.*not published/);
  assert.match(provenanceBlockers({ checksum: { status: 'not-verified', detail: 'x' }, signatures: [] }).join(), /checksum not-verified/);
});

// Owner ruling (2026-11-20): clamav's Talos OpenPGP leg is SHA-1 (weak-hash-rejected) but the Apple .pkg signature
// verifies. The leg is noted, not a blocker — for clamav only, and only while the .pkg signature verifies.
test('signature exception: clamav SHA-1 OpenPGP leg is weak-hash-noted only beside a verified Apple .pkg signature', () => {
  const pkg = { kind: 'apple-pkg-signature', status: 'verified' }; const weak = { kind: 'openpgp', status: 'weak-hash-rejected', publisherSigns: true };
  const base = (tool, sigs) => ({ tool, origin: { sha256: 'e'.repeat(64) }, checksum: { status: 'verified' }, signatures: sigs, extraction: { problems: [] }, scans: [{ path: 'x', scan: { verdict: 'warn', findings: [{ rule: 'r', severity: 'medium', location: 'l' }] } }] });
  const noted = applySignatureExceptions('clamav', [pkg, weak]);
  assert.equal(noted[1].status, 'weak-hash-noted'); assert.equal(noted[1].originalStatus, 'weak-hash-rejected'); assert.match(noted[1].exception, /clamav only/);
  const g = decide(base('clamav', noted));
  assert.equal(g.releasable, true, JSON.stringify(g.reasons)); assert.ok(!g.reasons.some((r) => /openpgp/.test(r)));
  // Not for any other tool, even with the same legs and a hand-written label.
  assert.equal(applySignatureExceptions('john', [pkg, weak])[1].status, 'weak-hash-rejected');
  assert.equal(decide(base('john', [pkg, { ...weak, status: 'weak-hash-noted' }])).releasable, false);
  // Not for clamav once the .pkg signature does not verify.
  assert.equal(applySignatureExceptions('clamav', [{ ...pkg, status: 'failed' }, weak])[1].status, 'weak-hash-rejected');
  assert.equal(decide(base('clamav', [{ ...pkg, status: 'failed' }, { ...weak, status: 'weak-hash-noted' }])).releasable, false);
});

// Part 2 (owner rulings, 2026-11-20): decide() and the ack list judge by the same named exceptions the chain used,
// so apply-batch accepts exactly what the owner signs.
test('named exceptions: fixture data files and fuzz-corpus no-observations are listed for the ack; anything else unanalysed blocks', () => {
  const ena = (p, cls = 'data') => ({ path: p, sha256: sha(p), scan: { verdict: 'executable-not-analysed', cls } });
  const noobs = (p, h = sha(p)) => ({ path: p, sha256: h, scan: { verdict: 'unscanned-engine-error', error: 'GHIDRA_FAILED: exporter produced no observations (exit 0)' } });
  const warn = { path: 'x/bin/tool', sha256: sha('t'), scan: { verdict: 'warn', findings: [{ rule: 'r', severity: 'medium', location: 'l' }] } };
  const entry = (scans) => ({ tool: 'exiftool', origin: { sha256: 'e'.repeat(64) }, checksum: { status: 'verified' }, signatures: [{ kind: 'gh-attestation', status: 'none-published' }], extraction: { problems: [] }, scans });
  const ok = decide(entry([warn, ena('Image-ExifTool-13.64/t/images/MP3.mp3'), noobs('yara-4.6.0/tests/oss-fuzz/elf_fuzzer_corpus/crash-1')]));
  assert.equal(ok.releasable, true, JSON.stringify(ok.reasons));
  assert.deepEqual(ok.namedExceptions.map((e) => e.kind).sort(), ['fixture-exception', 'fuzz-corpus-exception']);
  const toAck = findingsToAcknowledge(entry([warn, ena('Image-ExifTool-13.64/t/images/MP3.mp3')]).scans);
  assert.deepEqual(toAck.map((f) => f.rule).sort(), ['fixture-exception', 'r'], 'each excepted file is named individually in the ack list');
  // Outside a fixture tree, or content that is code, or a fuzz file whose bytes also ship: never owner-releasable.
  assert.equal(decide(entry([warn, ena('pkg/lib/data.bin')])).releasable, false);
  assert.equal(decide(entry([warn, ena('pkg/t/images/x.bin', 'binary')])).releasable, false);
  assert.equal(decide(entry([warn, noobs('yara-4.6.0/tests/data/bad', 'h1'), { path: 'yara-4.6.0/libyara/bad', sha256: 'h1', scan: { verdict: 'pass' } }])).releasable, false);
  assert.equal(decide(entry([warn, { ...noobs('yara-4.6.0/tests/oss-fuzz/c'), scan: { verdict: 'unscanned-engine-error', error: 'ENGINE_TIMEOUT' } }])).releasable, false, 'only a no-observations outcome is a fuzz exception');
  assert.equal(namedException(noobs('pkg/src/fuzz/x')), null, 'fuzz exceptions live only under tests/oss-fuzz/ or tests/data/');
});

