import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { resolveArmorRoot } from './server.mjs';

const SERVER = path.join(path.dirname(fileURLToPath(import.meta.url)), 'server.mjs');
const REPO_ARMOR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..', 'scripture-armor');

// Keep source fixtures and the synthetic home as disjoint sibling trees;
// a fixture scope must never encompass the server's protected home.
const TEST_ROOT = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'armor-mcp-test-root-')));
const TEST_HOME = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'armor-mcp-test-home-')));
test.after(() => { for (const p of [TEST_ROOT, TEST_HOME]) fs.rmSync(p, { recursive: true, force: true }); });

function tempDir(prefix) {
  // The server deliberately canonicalizes report and bundle paths. Darwin's
  // TMPDIR is commonly the /var alias for /private/var; compare paths in the
  // same namespace rather than weakening assertions.
  return fs.mkdtempSync(path.join(TEST_ROOT, prefix));
}

function fakeArmorRoot(root) {
  fs.writeFileSync(path.join(root, 'code-scan-loop.mjs'), `
    import fs from 'node:fs';
    import path from 'node:path';
    const args = process.argv.slice(2);
    const target = args[0];
    process.stderr.write('pass 1 (common) 0/1 files, 0 found   ');
    const hold = path.join(target, '.hold');
    while (fs.existsSync(hold)) await new Promise((resolve) => setTimeout(resolve, 25));
    if (fs.existsSync(path.join(target, '.fail'))) {
      process.stderr.write('No sealed box for this account: install the udmap package');
      process.exit(1);
    }
    if (fs.existsSync(path.join(target, '.badjson'))) {
      process.stdout.write('not json');
      process.exit(0);
    }
    const findings = [{ severity: 'high', cls: 'sql-injection', file: 'src/app.mjs', line: 5, detail: 'A request value becomes part of a database command.', foundBy: ['sqlmap'] }];
    process.stdout.write(JSON.stringify({
      target: { label: target.split('/').pop() },
      summary: '1 finding in 1 file.',
      coverage: { files: { read: 1, total: 1 }, tools: { ran: 5, registered: 274 } },
      findings,
    }));
  `);
  fs.writeFileSync(path.join(root, 'sandbox-review.mjs'), `
    export async function reviewUploadedFile(bytes, name) {
      return {
        schema: 'scripture-armor.file-review/1',
        format: 'text', kind: 'text', status: 'reviewed_static', limitations: [],
        findings: [{ rule: 'debug-on', severity: 'moderate', title: 'Debug is on', basis: 'pattern', location: name, detail: 'DEBUG=true' }],
        targetExecuted: false, commandAuthority: false,
        sandbox: 'macos-seatbelt',
        isolation: { network: false, vault: false, ownerKeysCopied: false, workspaceDestroyedOnReturn: true },
      };
    }
  `);
}

function startServer(env, serverPath = SERVER) {
  // No developer's installed home tools or config should silently satisfy
  // a missing-tool fixture; individual tests may supply their own fake HOME.
  const baseEnv = { ...process.env, HOME: TEST_HOME, USERPROFILE: TEST_HOME,
    XDG_CONFIG_HOME: path.join(TEST_HOME, '.config') };
  delete baseEnv.INTIGRITI_API_KEY;
  delete baseEnv.INTIGRITI_TOKEN;
  const child = spawn(process.execPath, [serverPath], { env: { ...baseEnv, ...env }, stdio: ['pipe', 'pipe', 'pipe'] });
  let buffer = '';
  const pending = new Map();
  let nextId = 1;
  child.stdout.setEncoding('utf8');
  child.stdout.on('data', (chunk) => {
    buffer += chunk;
    let cut;
    while ((cut = buffer.indexOf('\n')) >= 0) {
      const line = buffer.slice(0, cut).trim();
      buffer = buffer.slice(cut + 1);
      if (!line) continue;
      const msg = JSON.parse(line);
      const waiter = pending.get(msg.id);
      if (waiter) { pending.delete(msg.id); waiter(msg); }
    }
  });
  const rpc = (method, params) => new Promise((resolve, reject) => {
    const id = nextId++;
    pending.set(id, resolve);
    child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id, method, params })}\n`);
    setTimeout(() => { if (pending.delete(id)) reject(new Error(`no reply to ${method}`)); }, 15000).unref();
  });
  const call = async (name, args) => {
    const reply = await rpc('tools/call', { name, arguments: args });
    return { isError: reply.result.isError === true, text: reply.result.content[0].text, json: reply.result.isError ? null : JSON.parse(reply.result.content[0].text) };
  };
  const stop = () => new Promise((resolve) => { child.once('close', resolve); child.stdin.end(); });
  return { rpc, call, stop, child };
}

test('resolveArmorRoot finds Armor inside the bundled Mac app layout', () => {
  const root = tempDir('armor-mcp-bundle-root-');
  try {
    const armor = path.join(root, 'Contents', 'Resources', 'armor');
    const here = path.join(armor, 'tools', 'armor-bughunt-mcp');
    fs.mkdirSync(here, { recursive: true });
    fs.writeFileSync(path.join(armor, 'armor.mjs'), '// fixture\n');
    assert.equal(resolveArmorRoot({ armorRoot: '' }, here), armor);
    assert.equal(resolveArmorRoot({ armorRoot: path.join(root, 'explicit') }, here), path.join(root, 'explicit'));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('bundled app layout reports the app version and uses the bundled Gitleaks config', async () => {
  const root = tempDir('armor-mcp-bundle-app-');
  const binDir = tempDir('armor-mcp-gitleaks-');
  const armor = path.join(root, 'Contents', 'Resources', 'armor');
  fs.mkdirSync(armor, { recursive: true });
  fakeArmorRoot(armor);
  fs.writeFileSync(path.join(armor, 'armor.mjs'), '// fixture\n');
  fs.writeFileSync(path.join(armor, 'BUNDLE.json'), JSON.stringify({ schema: 'scripture-armor.standalone-bundle/1', version: '1.4.4', files: [] }));
  const here = path.join(armor, 'tools', 'armor-bughunt-mcp');
  fs.mkdirSync(here, { recursive: true });
  const bundledServer = path.join(here, 'server.mjs');
  fs.copyFileSync(SERVER, bundledServer);
  const configDir = path.join(armor, 'tools', 'blackhat-gitleaks');
  fs.mkdirSync(configDir, { recursive: true });
  const config = path.join(configDir, 'gitleaks.toml');
  fs.writeFileSync(config, '# bundled trusted config\n');
  const fake = fakeGitleaks(binDir, tempDir('armor-mcp-cfg-'));
  const s = startServer({ ARMOR_ROOT: '', GITLEAKS_BIN: fake.bin, GITLEAKS_CONFIG_FILE: '' }, bundledServer);
  try {
    const status = await s.call('armor_status', {});
    assert.equal(status.isError, false, status.text);
    assert.equal(status.json.armorRoot, armor);
    assert.equal(status.json.appVersion, '1.4.4');
    assert.equal(status.json.gitleaks.config, config);
    assert.equal(status.json.gitleaks.ready, true);
  } finally { await s.stop(); fs.rmSync(root, { recursive: true, force: true }); fs.rmSync(binDir, { recursive: true, force: true }); }
});

test('--print-config prints a ready MCP client config for this server', () => {
  const out = spawnSync(process.execPath, [SERVER, '--print-config'], { encoding: 'utf8' });
  assert.equal(out.status, 0, out.stderr);
  const cfg = JSON.parse(out.stdout);
  assert.equal(cfg.mcpServers['scripture-armor'].command, process.execPath);
  assert.deepEqual(cfg.mcpServers['scripture-armor'].args, [SERVER]);
});

test('initialize, ping and tools/list expose the bug-hunt tools', async () => {
  const s = startServer({ ARMOR_ROOT: REPO_ARMOR });
  try {
    const init = await s.rpc('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '1' } });
    assert.equal(init.result.serverInfo.name, 'scripture-armor-bughunt');
    assert.deepEqual((await s.rpc('ping', {})).result, {});
    const list = await s.rpc('tools/list', {});
    assert.deepEqual(list.result.tools.map((t) => t.name).sort(), ['armor_bughunt_folder', 'armor_cancel_job', 'armor_cleanup_jobs', 'armor_list_jobs', 'armor_review_file', 'armor_scan_folder', 'armor_scan_status', 'armor_status', 'intigriti_fetch_repo', 'intigriti_program_scope', 'intigriti_programs', 'intigriti_scope_repos', 'intigriti_status', 'local_gitleaks_draft_audit', 'local_gitleaks_draft_audit_verify', 'local_gitleaks_draft_export', 'local_gitleaks_draft_export_batch', 'local_gitleaks_draft_proof_gaps', 'local_gitleaks_draft_relock', 'local_gitleaks_draft_relock_batch', 'local_gitleaks_draft_reports', 'local_gitleaks_draft_status', 'local_gitleaks_draft_unlock', 'local_gitleaks_draft_unlock_batch', 'local_gitleaks_draft_unlock_check', 'local_gitleaks_scan', 'local_judge', 'local_review_file']);
    const scan = list.result.tools.find((t) => t.name === 'armor_scan_folder');
    assert.deepEqual(scan.inputSchema.required, ['folder']);
    assert.match(scan.description, /background job/);
    const status = list.result.tools.find((t) => t.name === 'armor_scan_status');
    assert.deepEqual(status.inputSchema.required, ['jobId']);
    const bughunt = list.result.tools.find((t) => t.name === 'armor_bughunt_folder');
    assert.deepEqual(bughunt.inputSchema.required, ['folder']);
    assert.match(bughunt.description, /Find Flaws and local Gitleaks together/);
    assert.match(bughunt.description, /file and line/);
    const gitleaks = list.result.tools.find((t) => t.name === 'local_gitleaks_scan');
    assert.deepEqual(gitleaks.inputSchema.required, ['folder']);
    assert.match(gitleaks.description, /offline/);
    assert.match(gitleaks.description, /redacted/);
    assert.match(gitleaks.description, /gitHistory/);
    const drafts = list.result.tools.find((t) => t.name === 'local_gitleaks_draft_reports');
    assert.deepEqual(drafts.inputSchema.required, ['findings', 'findingsDir', 'confirmed']);
    assert.match(drafts.description, /locked draft/);
    const unlock = list.result.tools.find((t) => t.name === 'local_gitleaks_draft_unlock_check');
    assert.equal(unlock.annotations.readOnlyHint, true);
    assert.match(unlock.description, /never unlocks/);
    const doUnlock = list.result.tools.find((t) => t.name === 'local_gitleaks_draft_unlock');
    assert.deepEqual(doUnlock.inputSchema.required, ['file', 'confirmed']);
    assert.match(doUnlock.description, /never submits/);
    const relock = list.result.tools.find((t) => t.name === 'local_gitleaks_draft_relock');
    assert.deepEqual(relock.inputSchema.required, ['file', 'confirmed']);
    const exportTool = list.result.tools.find((t) => t.name === 'local_gitleaks_draft_export');
    assert.deepEqual(exportTool.inputSchema.required, ['file']);
    assert.deepEqual(exportTool.inputSchema.properties.format.enum, ['hackerone', 'bugcrowd', 'intigriti']);
    const exportBatch = list.result.tools.find((t) => t.name === 'local_gitleaks_draft_export_batch');
    assert.deepEqual(exportBatch.inputSchema.required, ['findingsDir']);
    assert.deepEqual(exportBatch.inputSchema.properties.format.enum, ['hackerone', 'bugcrowd', 'intigriti']);
    const batch = list.result.tools.find((t) => t.name === 'local_gitleaks_draft_unlock_batch');
    assert.deepEqual(batch.inputSchema.required, ['findingsDir', 'confirmed']);
    assert.equal(batch.inputSchema.properties.dryRun.type, 'boolean');
    const relockBatch = list.result.tools.find((t) => t.name === 'local_gitleaks_draft_relock_batch');
    assert.deepEqual(relockBatch.inputSchema.required, ['confirmed']);
    for (const name of ['local_gitleaks_draft_status', 'local_gitleaks_draft_audit', 'local_gitleaks_draft_audit_verify', 'local_gitleaks_draft_proof_gaps', 'armor_list_jobs']) {
      assert.equal(list.result.tools.find((t) => t.name === name).annotations.readOnlyHint, true, name);
    }
    assert.equal(list.result.tools.find((t) => t.name === 'armor_cleanup_jobs').annotations.destructiveHint, true);
    const cancel = list.result.tools.find((t) => t.name === 'armor_cancel_job');
    assert.deepEqual(cancel.inputSchema.required, ['jobId']);
    const unknown = await s.rpc('nope/method', {});
    assert.equal(unknown.error.code, -32601);
  } finally { await s.stop(); }
});

test('armor_status reports the repo armor files and missing augment clearly', async () => {
  const s = startServer({ ARMOR_ROOT: REPO_ARMOR, AUGMENT_BIN: '', PATH: '/nonexistent', GITLEAKS_BIN: '/definitely/missing/gitleaks' });
  try {
    const status = await s.call('armor_status', {});
    assert.equal(status.isError, false);
    assert.equal(status.json.armor.findFlaws, true);
    assert.equal(status.json.armor.sealedReview, true);
    assert.equal(status.json.appVersion, null);
    assert.equal(status.json.augment.path, null);
    assert.equal(status.json.augment.ready, false);
    assert.equal(status.json.gitleaks.path, null);
    assert.equal(status.json.gitleaks.ready, false);
    assert.match(status.json.sandbox, process.platform === 'darwin' ? /Seatbelt/ : /namespaces/);
  } finally { await s.stop(); }
});

async function waitForScan(s, jobId, timeoutMs = 5000) {
  const until = Date.now() + timeoutMs;
  for (;;) {
    const r = await s.call('armor_scan_status', { jobId });
    if (r.isError) throw new Error(r.text);
    if (r.json.status !== 'running') return r;
    if (Date.now() > until) throw new Error(`scan ${jobId} was still running after ${timeoutMs}ms`);
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
}

test('armor_scan_folder starts a background job, reports progress, and polling returns findings and draft reports', async () => {
  const root = tempDir('armor-mcp-root-');
  const target = tempDir('armor-mcp-target-');
  const findingsDir = path.join(root, 'drafts');
  const hold = path.join(target, '.hold');
  fs.writeFileSync(hold, 'hold');
  const s = startServer({ ARMOR_ROOT: root });
  try {
    fakeArmorRoot(root);
    fs.mkdirSync(findingsDir, { recursive: true });
    fs.writeFileSync(path.join(findingsDir, 'index.md'), 'index\n');
    const started = await s.call('armor_scan_folder', { folder: target, minutes: 1, cleanPasses: 1, boxes: 2, findingsDir });
    assert.equal(started.isError, false, started.text);
    assert.equal(started.json.status, 'running');
    assert.match(started.json.jobId, /^[0-9a-f-]{36}$/);
    assert.equal(started.json.folder, target);
    assert.equal(started.json.findingsDir, findingsDir);
    assert.match(started.json.note, /armor_scan_status/);

    let running = null;
    for (let i = 0; i < 40; i += 1) {
      const poll = await s.call('armor_scan_status', { jobId: started.json.jobId });
      assert.equal(poll.isError, false, poll.text);
      assert.equal(poll.json.status, 'running');
      if (poll.json.progress) { running = poll; break; }
      await new Promise((resolve) => setTimeout(resolve, 25));
    }
    assert.ok(running, 'scan never reported a progress line while held');
    assert.match(running.json.progress, /pass 1 .* 0\/1 files/);
    assert.match(running.json.note, /still running/);

    fs.rmSync(hold);
    const done = await waitForScan(s, started.json.jobId);
    assert.equal(done.json.status, 'done');
    const result = done.json.result;
    assert.equal(result.findings.length, 1);
    assert.equal(result.findings[0].cls, 'sql-injection');
    assert.equal(result.summary, '1 finding in 1 file.');
    assert.match(result.note, /never means/);
    assert.deepEqual(result.reportFiles, ['index.md']);
    assert.match(result.note, /never submits/);
    assert.match(result.target, /armor-mcp-target-/);
  } finally { await s.stop(); fs.rmSync(root, { recursive: true, force: true }); fs.rmSync(target, { recursive: true, force: true }); }
});

test('a failed scan job reports failed and never clean', async () => {
  const root = tempDir('armor-mcp-root-');
  const target = tempDir('armor-mcp-target-');
  const s = startServer({ ARMOR_ROOT: root });
  try {
    fakeArmorRoot(root);
    fs.writeFileSync(path.join(target, '.fail'), 'fail');
    const started = await s.call('armor_scan_folder', { folder: target, minutes: 1, cleanPasses: 1 });
    assert.equal(started.isError, false, started.text);
    const failed = await waitForScan(s, started.json.jobId);
    assert.equal(failed.json.status, 'failed');
    assert.match(failed.json.error, /exit 1/);
    assert.match(failed.json.error, /No sealed box/);
    assert.match(failed.json.note, /Nothing is reported as clean/);

    fs.rmSync(path.join(target, '.fail'));
    fs.writeFileSync(path.join(target, '.badjson'), 'badjson');
    const second = await s.call('armor_scan_folder', { folder: target, minutes: 1, cleanPasses: 1 });
    const bad = await waitForScan(s, second.json.jobId);
    assert.equal(bad.json.status, 'failed');
    assert.match(bad.json.error, /was not JSON/);
  } finally { await s.stop(); fs.rmSync(root, { recursive: true, force: true }); fs.rmSync(target, { recursive: true, force: true }); }
});

test('a fifth running scan is refused while four are in flight', async () => {
  const root = tempDir('armor-mcp-root-');
  const target = tempDir('armor-mcp-target-');
  const hold = path.join(target, '.hold');
  fs.writeFileSync(hold, 'hold');
  const s = startServer({ ARMOR_ROOT: root });
  try {
    fakeArmorRoot(root);
    const ids = [];
    for (let i = 0; i < 4; i += 1) {
      const started = await s.call('armor_scan_folder', { folder: target, minutes: 1, cleanPasses: 1 });
      assert.equal(started.isError, false, started.text);
      ids.push(started.json.jobId);
    }
    const fifth = await s.call('armor_scan_folder', { folder: target, minutes: 1, cleanPasses: 1 });
    assert.equal(fifth.isError, true);
    assert.match(fifth.text, /4 scans are already running/);
    fs.rmSync(hold);
    for (const id of ids) {
      const done = await waitForScan(s, id);
      assert.equal(done.json.status, 'done');
    }
  } finally { await s.stop(); fs.rmSync(root, { recursive: true, force: true }); fs.rmSync(target, { recursive: true, force: true }); }
});

test('armor_scan_folder refuses bad paths, bad numbers and missing armor', async () => {
  const s = startServer({ ARMOR_ROOT: REPO_ARMOR });
  try {
    for (const [args, pattern] of [
      [{ folder: 'relative/path' }, /full path/i],
      [{ folder: '/definitely/not/here' }, /not found/i],
      [{ folder: os.tmpdir(), minutes: 0 }, /minutes/],
      [{ folder: os.tmpdir(), minutes: 99 }, /minutes/],
      [{ folder: os.tmpdir(), cleanPasses: 0 }, /cleanPasses/],
      [{ folder: os.tmpdir(), boxes: 9 }, /boxes/],
    ]) {
      const r = await s.call('armor_scan_folder', args);
      assert.equal(r.isError, true, JSON.stringify(args));
      assert.match(r.text, pattern);
    }
    const missing = startServer({ ARMOR_ROOT: tempDir('armor-mcp-empty-') });
    try {
      const r = await missing.call('armor_scan_folder', { folder: os.tmpdir() });
      assert.equal(r.isError, true);
      assert.match(r.text, /not at/);
    } finally { await missing.stop(); }
    const unknown = await s.call('armor_scan_status', { jobId: 'no-such-job' });
    assert.equal(unknown.isError, true);
    assert.match(unknown.text, /No scan job with id no-such-job/);
    const noId = await s.call('armor_scan_status', {});
    assert.equal(noId.isError, true);
    assert.match(noId.text, /jobId is required/);
  } finally { await s.stop(); }
});

test('armor_review_file returns sealed-review findings and refuses missing or empty files', async () => {
  const root = tempDir('armor-mcp-root-');
  const target = tempDir('armor-mcp-target-');
  const file = path.join(target, 'config.txt');
  fs.writeFileSync(file, 'DEBUG=true\n');
  fs.writeFileSync(path.join(target, 'empty.txt'), '');
  const s = startServer({ ARMOR_ROOT: root });
  try {
    fakeArmorRoot(root);
    const r = await s.call('armor_review_file', { file });
    assert.equal(r.isError, false, r.text);
    assert.equal(r.json.kind, 'text');
    assert.equal(r.json.findings[0].rule, 'debug-on');
    assert.equal(r.json.isolation.network, false);
    assert.match(r.json.note, /never means safe/);
    assert.match((await s.call('armor_review_file', { file: path.join(target, 'nope.txt') })).text, /could not be opened/);
    assert.match((await s.call('armor_review_file', { file: path.join(target, 'empty.txt') })).text, /empty/);
    assert.match((await s.call('armor_review_file', { file: 'config.txt' })).text, /full path/i);
  } finally { await s.stop(); fs.rmSync(root, { recursive: true, force: true }); fs.rmSync(target, { recursive: true, force: true }); }
});

test('local_review_file and local_judge call augment with the expected arguments', async () => {
  const bin = tempDir('armor-mcp-bin-');
  const target = tempDir('armor-mcp-target-');
  const file = path.join(target, 'app.mjs');
  fs.writeFileSync(file, 'export const x = 1;\n');
  const log = path.join(bin, 'args.json');
  const fake = path.join(bin, 'augment');
  fs.writeFileSync(fake, `#!/bin/sh
case "$1" in
  review) for a in "$@"; do printf '%s\n' "$a"; done > "${log}"; echo "SMALL BRAIN: check line 1";;
  judge) for a in "$@"; do printf '%s\n' "$a"; done > "${log}"; echo '{"value":"yes","confidence":0.8,"reason":"looks reachable"}';;
  *) echo "unexpected" >&2; exit 2;;
esac
`, { mode: 0o755 });
  const s = startServer({ ARMOR_ROOT: REPO_ARMOR, AUGMENT_BIN: fake });
  try {
    const review = await s.call('local_review_file', { file });
    assert.equal(review.isError, false, review.text);
    assert.match(review.json.review, /SMALL BRAIN: check line 1/);
    assert.match(fs.readFileSync(log, 'utf8'), /review/);
    assert.match(fs.readFileSync(log, 'utf8'), /app\.mjs/);

    const judge = await s.call('local_judge', { question: 'Is this SQL injection?', type: 'bool' });
    assert.equal(judge.isError, false, judge.text);
    assert.equal(judge.json.parsed.value, 'yes');
    assert.equal(judge.json.parsed.confidence, 0.8);

    const choice = await s.call('local_judge', { question: 'Pick one', type: 'choice', options: ['real', 'false-positive'] });
    assert.equal(choice.isError, false, choice.text);
    assert.match(fs.readFileSync(log, 'utf8'), /--options\nreal,false-positive/);

    assert.match((await s.call('local_judge', { question: 'Pick one', type: 'choice' })).text, /at least 2 options/);
    assert.match((await s.call('local_judge', { question: 'Score it', type: 'score', levels: 99 })).text, /levels/);
    assert.match((await s.call('local_review_file', { file: path.join(target, 'missing.mjs') })).text, /could not be opened/);
  } finally { await s.stop(); fs.rmSync(bin, { recursive: true, force: true }); fs.rmSync(target, { recursive: true, force: true }); }
});

function fakeGitleaks(binDir, configDir) {
  const log = path.join(binDir, 'gitleaks-args.json');
  const bin = path.join(binDir, 'gitleaks');
  fs.writeFileSync(bin, `#!${process.execPath}
import fs from 'node:fs';
import path from 'node:path';
const args = process.argv.slice(2);
fs.writeFileSync(${JSON.stringify(log)}, JSON.stringify(args));
const target = args[1];
const report = args[args.indexOf('--report-path') + 1];
while (fs.existsSync(path.join(target, '.hold'))) await new Promise((resolve) => setTimeout(resolve, 25));
if (fs.existsSync(path.join(target, '.slow'))) await new Promise((resolve) => setTimeout(resolve, 5000));
if (fs.existsSync(path.join(target, '.fail'))) { process.stderr.write('fake gitleaks failure'); process.exit(2); }
if (fs.existsSync(path.join(target, '.badjson'))) { fs.writeFileSync(report, 'not json'); process.exit(0); }
const same = fs.existsSync(path.join(target, '.same'));
const file = same ? path.join(target, 'src/app.mjs') : 'app.js';
const line = same ? 5 : 3;
fs.writeFileSync(report, JSON.stringify([{
  RuleID: 'private-key', Description: 'Fake private key', StartLine: line, EndLine: line, StartColumn: 1, EndColumn: 10,
  Match: 'REDACTED', Secret: 'REDACTED', File: file, SymlinkFile: '', Commit: '', Entropy: 3.2,
  Author: '', Email: '', Date: '', Message: '', Tags: [], Fingerprint: file + ':private-key:' + line, Unexpected: 'drop-me'
}]));
`, { mode: 0o755 });
  const config = path.join(configDir, 'gitleaks.toml');
  fs.writeFileSync(config, '# fake config\n');
  return { bin, config, log };
}

test('armor_status reports Gitleaks ready when the binary and trusted config exist', async () => {
  const binDir = tempDir('armor-mcp-gitleaks-');
  const configDir = tempDir('armor-mcp-cfg-');
  const fake = fakeGitleaks(binDir, configDir);
  const s = startServer({ ARMOR_ROOT: REPO_ARMOR, GITLEAKS_BIN: fake.bin, GITLEAKS_CONFIG_FILE: fake.config });
  try {
    const status = await s.call('armor_status', {});
    assert.equal(status.isError, false, status.text);
    assert.equal(status.json.gitleaks.ready, true);
    assert.equal(status.json.gitleaks.path, fake.bin);
    assert.equal(status.json.gitleaks.config, fake.config);
    assert.match(status.json.gitleaks.note, /ready/i);
  } finally { await s.stop(); fs.rmSync(binDir, { recursive: true, force: true }); fs.rmSync(configDir, { recursive: true, force: true }); }
});

test('armor_bughunt_folder runs Find Flaws and Gitleaks in one background job and merges findings by file and line', async () => {
  const root = tempDir('armor-mcp-root-');
  const target = tempDir('armor-mcp-target-');
  const binDir = tempDir('armor-mcp-gitleaks-');
  const configDir = tempDir('armor-mcp-cfg-');
  const baselineDir = tempDir('armor-mcp-baselines-');
  const findingsDir = path.join(root, 'drafts');
  fakeArmorRoot(root);
  const fake = fakeGitleaks(binDir, configDir);
  fs.writeFileSync(path.join(baselineDir, 'known.json'), '[]');
  fs.writeFileSync(path.join(target, '.hold'), 'hold');
  fs.writeFileSync(path.join(target, '.same'), 'same');
  fs.mkdirSync(findingsDir, { recursive: true });
  fs.writeFileSync(path.join(findingsDir, 'index.md'), 'index\n');
  const s = startServer({ ARMOR_ROOT: root, GITLEAKS_BIN: fake.bin, GITLEAKS_CONFIG_FILE: fake.config, GITLEAKS_BASELINE_DIR: baselineDir });
  try {
    const started = await s.call('armor_bughunt_folder', { folder: target, minutes: 1, cleanPasses: 1, timeoutSeconds: 15, findingsDir, baseline: 'known.json' });
    assert.equal(started.isError, false, started.text);
    assert.equal(started.json.tool, 'armor_bughunt_folder');
    assert.equal(started.json.status, 'running');
    assert.match(started.json.jobId, /^[0-9a-f-]{36}$/);
    assert.equal(started.json.folder, fs.realpathSync(target));
    assert.equal(started.json.timeoutSeconds, 15);
    assert.equal(started.json.findingsDir, findingsDir);
    assert.match(started.json.note, /armor_scan_status/);

    let running = null;
    for (let i = 0; i < 40; i += 1) {
      const poll = await s.call('armor_scan_status', { jobId: started.json.jobId });
      assert.equal(poll.isError, false, poll.text);
      assert.equal(poll.json.status, 'running');
      if (poll.json.progress && /pass 1 .* 0\/1 files/.test(poll.json.progress)) { running = poll; break; }
      await new Promise((resolve) => setTimeout(resolve, 25));
    }
    assert.ok(running, 'bug-hunt job never reported Find Flaws progress while held');

    fs.rmSync(path.join(target, '.hold'));
    const done = await waitForScan(s, started.json.jobId);
    assert.equal(done.json.status, 'done', done.text);
    const result = done.json.result;
    assert.equal(result.tool, 'armor_bughunt_folder');
    assert.equal(result.findFlaws.findings.length, 1);
    assert.equal(result.gitleaks.findings.length, 1);
    assert.equal(result.gitleaks.redacted, true);
    assert.equal(result.gitleaks.timeoutSeconds, 15);
    assert.deepEqual(result.gitleaks.baseline, { name: 'known.json', entries: 0 });
    assert.deepEqual(result.gitleaks.limits, { maxTargetMegabytes: 10, maxArchiveDepth: 0, followSymlinks: false, trustedConfig: true });
    assert.equal(result.merged.length, 1);
    assert.equal(result.merged[0].file, 'src/app.mjs');
    assert.equal(result.merged[0].line, 5);
    assert.deepEqual(result.merged[0].findings.map((f) => f.source).sort(), ['find-flaws', 'gitleaks']);
    assert.equal(result.mergedGroups, 1);
    assert.equal(result.mergedFindingsTotal, 2);
    assert.deepEqual(result.reportFiles, ['index.md']);
    assert.match(result.note, /file and line/);
    assert.match(result.note, /nothing was submitted/);

    const args = JSON.parse(fs.readFileSync(fake.log, 'utf8'));
    assert.equal(args[0], 'dir');
    assert.equal(args[1], fs.realpathSync(target));
    assert.ok(args.includes('--redact'));
    assert.ok(args.includes('--config'));
    const flag = args.indexOf('--baseline-path');
    assert.ok(flag >= 0);
    assert.equal(fs.realpathSync(args[flag + 1]), fs.realpathSync(path.join(baselineDir, 'known.json')));
  } finally { await s.stop(); for (const d of [root, target, binDir, configDir, baselineDir]) fs.rmSync(d, { recursive: true, force: true }); }
});

test('armor_bughunt_folder enforces scope, args, missing binary and failure rules', async () => {
  const root = tempDir('armor-mcp-root-');
  const target = tempDir('armor-mcp-target-');
  const binDir = tempDir('armor-mcp-gitleaks-');
  const configDir = tempDir('armor-mcp-cfg-');
  fakeArmorRoot(root);
  const fake = fakeGitleaks(binDir, configDir);
  const s = startServer({ ARMOR_ROOT: root, GITLEAKS_BIN: fake.bin, GITLEAKS_CONFIG_FILE: fake.config });
  try {
    for (const [args, pattern] of [
      [{ folder: 'relative/path' }, /full path/i],
      [{ folder: target, timeoutSeconds: 121 }, /timeoutSeconds/],
      [{ folder: target, minutes: 0 }, /minutes/],
      [{ folder: target, boxes: 9 }, /boxes/],
      [{ folder: target, scopeRoot: binDir }, /inside scopeRoot/],
    ]) {
      const r = await s.call('armor_bughunt_folder', args);
      assert.equal(r.isError, true, JSON.stringify(args));
      assert.match(r.text, pattern);
    }

    fs.writeFileSync(path.join(target, '.fail'), 'fail');
    const started = await s.call('armor_bughunt_folder', { folder: target, minutes: 1, cleanPasses: 1 });
    assert.equal(started.isError, false, started.text);
    const failed = await waitForScan(s, started.json.jobId);
    assert.equal(failed.json.status, 'failed');
    assert.match(failed.json.error, /Nothing was reported as clean/);
    fs.rmSync(path.join(target, '.fail'));

    fs.writeFileSync(path.join(target, '.slow'), 'slow');
    const slowStart = await s.call('armor_bughunt_folder', { folder: target, minutes: 1, cleanPasses: 1, timeoutSeconds: 1 });
    const slow = await waitForScan(s, slowStart.json.jobId);
    assert.equal(slow.json.status, 'failed');
    assert.match(slow.json.error, /Gitleaks did not finish within 1 second/);
    fs.rmSync(path.join(target, '.slow'));
  } finally { await s.stop(); }

  const missingBin = startServer({ ARMOR_ROOT: root, GITLEAKS_BIN: '/definitely/missing/gitleaks', GITLEAKS_CONFIG_FILE: fake.config });
  try {
    const r = await missingBin.call('armor_bughunt_folder', { folder: target });
    assert.equal(r.isError, true);
    assert.match(r.text, /Gitleaks binary was not found/);
  } finally {
    await missingBin.stop();
    const noArmor = startServer({ ARMOR_ROOT: tempDir('armor-mcp-empty-'), GITLEAKS_BIN: fake.bin, GITLEAKS_CONFIG_FILE: fake.config });
    try {
      const r = await noArmor.call('armor_bughunt_folder', { folder: target });
      assert.equal(r.isError, true);
      assert.match(r.text, /not at/);
    } finally { await noArmor.stop(); }
    for (const d of [root, target, binDir, configDir]) fs.rmSync(d, { recursive: true, force: true });
  }
});

test('local_gitleaks_scan runs the local binary offline with fixed limits and returns JSON findings', async () => {
  const binDir = tempDir('armor-mcp-gitleaks-');
  const target = tempDir('armor-mcp-target-');
  const configDir = tempDir('armor-mcp-cfg-');
  const fake = fakeGitleaks(binDir, configDir);
  const s = startServer({ ARMOR_ROOT: REPO_ARMOR, GITLEAKS_BIN: fake.bin, GITLEAKS_CONFIG_FILE: fake.config });
  try {
    const r = await s.call('local_gitleaks_scan', { folder: target, timeoutSeconds: 15 });
    assert.equal(r.isError, false, r.text);
    assert.equal(r.json.tool, 'local_gitleaks_scan');
    assert.equal(r.json.folder, fs.realpathSync(target));
    assert.equal(r.json.mode, 'directory');
    assert.equal(r.json.redacted, true);
    assert.equal(r.json.timeoutSeconds, 15);
    assert.deepEqual(r.json.limits, { maxTargetMegabytes: 10, maxArchiveDepth: 0, followSymlinks: false, trustedConfig: true });
    assert.equal(r.json.findings.length, 1);
    assert.equal(r.json.findings[0].RuleID, 'private-key');
    assert.equal(r.json.findings[0].Secret, 'REDACTED');
    assert.equal(Object.hasOwn(r.json.findings[0], 'Unexpected'), false);
    assert.match(r.json.note, /not confirmed bugs/);
    const args = JSON.parse(fs.readFileSync(fake.log, 'utf8'));
    assert.equal(args[0], 'dir');
    assert.equal(args[1], fs.realpathSync(target));
    const hasPair = (flag, value) => { const i = args.indexOf(flag); return i >= 0 && args[i + 1] === value; };
    assert.ok(args.includes('--redact'));
    assert.ok(args.includes('--no-banner'));
    assert.ok(hasPair('--report-format', 'json'));
    assert.ok(hasPair('--exit-code', '0'));
    assert.ok(hasPair('--timeout', '15'));
    assert.ok(hasPair('--max-target-megabytes', '10'));
    assert.ok(hasPair('--max-archive-depth', '0'));
    assert.ok(hasPair('--config', fake.config));
    assert.equal(args.includes('--diagnostics'), false);
    assert.equal(args.includes('--follow-symlinks'), false);
    const reportPath = args[args.indexOf('--report-path') + 1];
    assert.equal(fs.existsSync(reportPath), false);

    const scoped = await s.call('local_gitleaks_scan', { folder: target, scopeRoot: path.dirname(target) });
    assert.equal(scoped.isError, false, scoped.text);
    assert.equal(scoped.json.scopeRoot, fs.realpathSync(path.dirname(target)));
  } finally { await s.stop(); for (const d of [binDir, target, configDir]) fs.rmSync(d, { recursive: true, force: true }); }
});

test('local_gitleaks_scan supports gitHistory and reviewed baseline files', async () => {
  const binDir = tempDir('armor-mcp-gitleaks-');
  const configDir = tempDir('armor-mcp-cfg-');
  const baselineDir = tempDir('armor-mcp-baselines-');
  const target = tempDir('armor-mcp-target-');
  const outside = tempDir('armor-mcp-outside-');
  const fake = fakeGitleaks(binDir, configDir);
  const baselineFile = path.join(baselineDir, 'known.json');
  fs.writeFileSync(baselineFile, JSON.stringify([{ RuleID: 'private-key', File: 'app.js', StartLine: 3 }]));
  fs.writeFileSync(path.join(outside, 'outside.json'), '[]');
  fs.writeFileSync(path.join(baselineDir, 'not-array.json'), '{"a":1}');
  fs.writeFileSync(path.join(baselineDir, 'bad.json'), 'not json');
  const s = startServer({ ARMOR_ROOT: REPO_ARMOR, GITLEAKS_BIN: fake.bin, GITLEAKS_CONFIG_FILE: fake.config, GITLEAKS_BASELINE_DIR: baselineDir });
  try {
    const noGit = await s.call('local_gitleaks_scan', { folder: target, gitHistory: true });
    assert.equal(noGit.isError, true);
    assert.match(noGit.text, /gitHistory requires a Git repository folder/);
    fs.mkdirSync(path.join(target, '.git'));
    const git = await s.call('local_gitleaks_scan', { folder: target, gitHistory: true });
    assert.equal(git.isError, false, git.text);
    assert.equal(git.json.mode, 'git-history');
    let args = JSON.parse(fs.readFileSync(fake.log, 'utf8'));
    assert.equal(args[0], 'git');
    assert.equal(args[1], fs.realpathSync(target));
    assert.ok(args.includes('--redact'));

    const badType = await s.call('local_gitleaks_scan', { folder: target, gitHistory: 'yes' });
    assert.equal(badType.isError, true);
    assert.match(badType.text, /gitHistory must be true or false/);

    const based = await s.call('local_gitleaks_scan', { folder: target, baseline: 'known.json' });
    assert.equal(based.isError, false, based.text);
    assert.deepEqual(based.json.baseline, { name: 'known.json', entries: 1 });
    args = JSON.parse(fs.readFileSync(fake.log, 'utf8'));
    const flag = args.indexOf('--baseline-path');
    assert.ok(flag >= 0);
    assert.equal(fs.realpathSync(args[flag + 1]), fs.realpathSync(baselineFile));

    for (const [baseline, pattern] of [
      ['../outside.json', /inside the reviewed baseline folder/],
      ['missing.json', /was not found/],
      ['bad.json', /not valid JSON/],
      ['not-array.json', /JSON array/],
    ]) {
      const r = await s.call('local_gitleaks_scan', { folder: target, baseline });
      assert.equal(r.isError, true, baseline);
      assert.match(r.text, pattern);
    }
    const abs = await s.call('local_gitleaks_scan', { folder: target, baseline: path.join(outside, 'outside.json') });
    assert.equal(abs.isError, true);
    assert.match(abs.text, /inside the reviewed baseline folder/);
  } finally { await s.stop(); for (const d of [binDir, configDir, baselineDir, target, outside]) fs.rmSync(d, { recursive: true, force: true }); }
});

test('local_gitleaks_scan enforces scope, failure, timeout and missing binary', async () => {
  const binDir = tempDir('armor-mcp-gitleaks-');
  const configDir = tempDir('armor-mcp-cfg-');
  const fakeHome = tempDir('armor-mcp-home-');
  const allowed = path.join(fakeHome, 'work', 'project');
  fs.mkdirSync(allowed, { recursive: true });
  fs.mkdirSync(path.join(fakeHome, '.ssh'));
  const outside = tempDir('armor-mcp-outside-');
  const fake = fakeGitleaks(binDir, configDir);
  const s = startServer({ ARMOR_ROOT: REPO_ARMOR, HOME: fakeHome, GITLEAKS_BIN: fake.bin, GITLEAKS_CONFIG_FILE: fake.config });
  try {
    const guarded = await s.call('local_gitleaks_scan', { folder: path.join(fakeHome, '.ssh') });
    assert.equal(guarded.isError, true);
    assert.match(guarded.text, /private or browser-profile folder/);
    const root = await s.call('local_gitleaks_scan', { folder: '/' });
    assert.equal(root.isError, true);
    assert.match(root.text, /filesystem root|home folder/);
    const homeScan = await s.call('local_gitleaks_scan', { folder: fakeHome });
    assert.equal(homeScan.isError, true);
    assert.match(homeScan.text, /home folder/);
    const out = await s.call('local_gitleaks_scan', { folder: allowed, scopeRoot: outside });
    assert.equal(out.isError, true);
    assert.match(out.text, /inside scopeRoot/);
    const badTime = await s.call('local_gitleaks_scan', { folder: allowed, timeoutSeconds: 121 });
    assert.equal(badTime.isError, true);
    assert.match(badTime.text, /timeoutSeconds/);
    const rel = await s.call('local_gitleaks_scan', { folder: 'relative' });
    assert.equal(rel.isError, true);
    assert.match(rel.text, /full path/);

    fs.writeFileSync(path.join(allowed, '.fail'), 'x');
    const failed = await s.call('local_gitleaks_scan', { folder: allowed });
    assert.equal(failed.isError, true);
    assert.match(failed.text, /Gitleaks failed/);
    assert.match(failed.text, /fake gitleaks failure/);
    fs.rmSync(path.join(allowed, '.fail'));

    fs.writeFileSync(path.join(allowed, '.badjson'), 'x');
    const bad = await s.call('local_gitleaks_scan', { folder: allowed });
    assert.equal(bad.isError, true);
    assert.match(bad.text, /was not JSON/);
    fs.rmSync(path.join(allowed, '.badjson'));

    fs.writeFileSync(path.join(allowed, '.slow'), 'x');
    const slow = await s.call('local_gitleaks_scan', { folder: allowed, timeoutSeconds: 1 });
    assert.equal(slow.isError, true);
    assert.match(slow.text, /did not finish within 1 second/);
    fs.rmSync(path.join(allowed, '.slow'));
  } finally { await s.stop(); }

  const missing = startServer({ ARMOR_ROOT: REPO_ARMOR, GITLEAKS_BIN: '/definitely/missing/gitleaks', GITLEAKS_CONFIG_FILE: fake.config });
  try {
    const r = await missing.call('local_gitleaks_scan', { folder: outside });
    assert.equal(r.isError, true);
    assert.match(r.text, /Gitleaks binary was not found/);
  } finally {
    await missing.stop();
    for (const d of [binDir, configDir, fakeHome, outside]) fs.rmSync(d, { recursive: true, force: true });
  }
});

test('local_gitleaks_draft_reports writes locked per-bug reports and never copies secret values', async () => {
  const dir = tempDir('armor-mcp-reports-');
  const s = startServer({ ARMOR_ROOT: REPO_ARMOR });
  try {
    const findings = [
      { RuleID: 'private-key', Description: 'Fake private key', StartLine: 3, File: '/Users/someone/project/app.js', Secret: 'REAL_SECRET_VALUE', Match: 'REAL_SECRET_VALUE', Fingerprint: 'app.js:private-key:3' },
      { RuleID: 'generic-api-key', Description: 'Fake API key', StartLine: 5, File: 'config.env', Secret: 'REAL_SECRET_VALUE', Fingerprint: 'config.env:generic-api-key:5' },
    ];
    const noConfirm = await s.call('local_gitleaks_draft_reports', { findings, findingsDir: dir, confirmed: false });
    assert.equal(noConfirm.isError, true);
    assert.match(noConfirm.text, /confirmed must be true/);
    const noFindings = await s.call('local_gitleaks_draft_reports', { findings: [], findingsDir: dir, confirmed: true });
    assert.equal(noFindings.isError, true);
    assert.match(noFindings.text, /non-empty array/);
    const bad = await s.call('local_gitleaks_draft_reports', { findings: [{ File: 'x' }], findingsDir: dir, confirmed: true });
    assert.equal(bad.isError, true);
    assert.match(bad.text, /RuleID/);

    const r = await s.call('local_gitleaks_draft_reports', { findings, findingsDir: dir, confirmed: true, target: 'shop' });
    assert.equal(r.isError, false, r.text);
    assert.equal(r.json.tool, 'local_gitleaks_draft_reports');
    assert.equal(r.json.locked, true);
    assert.equal(r.json.count, 2);
    const index = JSON.parse(fs.readFileSync(path.join(dir, 'index.json'), 'utf8'));
    assert.equal(index.locked, true);
    assert.equal(index.count, 2);
    assert.equal(index.reports.length, 2);
    for (const entry of index.reports) {
      assert.equal(entry.status, 'locked');
      assert.equal(entry.locked, true);
      const json = JSON.parse(fs.readFileSync(path.join(dir, entry.json), 'utf8'));
      const md = fs.readFileSync(path.join(dir, entry.markdown), 'utf8');
      assert.equal(json.schema, 'scripture-armor.finding-report/1');
      assert.equal(json.status, 'locked');
      assert.equal(json.locked, true);
      assert.equal(json.proof, null);
      assert.deepEqual(json.unlock.requires, ['reproduced', 'understood', 'steps', 'observed', 'impact']);
      assert.match(md, /LOCKED DRAFT/);
      assert.match(md, /## Reproduction \(required to unlock\)/);
      assert.doesNotMatch(md, /REAL_SECRET_VALUE/);
      assert.doesNotMatch(JSON.stringify(json), /REAL_SECRET_VALUE/);
    }
    const appEntry = index.reports.find((entry) => entry.title.includes('app.js'));
    assert.ok(appEntry);
    const appJson = JSON.parse(fs.readFileSync(path.join(dir, appEntry.json), 'utf8'));
    assert.equal(appJson.component.file, '/Users/someone/project/app.js');
    assert.equal(appJson.component.line, 3);

    const second = await s.call('local_gitleaks_draft_reports', { findings: [findings[1]], findingsDir: dir, confirmed: true });
    assert.equal(second.isError, false, second.text);
    assert.equal(second.json.count, 1);
    assert.equal(fs.existsSync(path.join(dir, appEntry.json)), false);
    assert.equal(fs.existsSync(path.join(dir, appEntry.markdown)), false);
  } finally { await s.stop(); fs.rmSync(dir, { recursive: true, force: true }); }
});

test('local_gitleaks_draft_reports keeps same-name files apart and accepts a trailing slash in findingsDir', async () => {
  const dir = tempDir('armor-mcp-reports-');
  const s = startServer({ ARMOR_ROOT: REPO_ARMOR });
  try {
    const findings = [
      { RuleID: 'private-key', Description: 'Fake private key', StartLine: 1, File: '/tmp/project/service-a/key.pem', Fingerprint: '/tmp/project/service-a/key.pem:private-key:1' },
      { RuleID: 'private-key', Description: 'Fake private key', StartLine: 1, File: '/tmp/project/service-b/key.pem', Fingerprint: '/tmp/project/service-b/key.pem:private-key:1' },
    ];
    const r = await s.call('local_gitleaks_draft_reports', { findings, findingsDir: `${dir}/`, confirmed: true });
    assert.equal(r.isError, false, r.text);
    assert.equal(r.json.count, 2);
    const files = r.json.reports.map((entry) => JSON.parse(fs.readFileSync(path.join(dir, entry.json), 'utf8')).component.file).sort();
    assert.deepEqual(files, ['/tmp/project/service-a/key.pem', '/tmp/project/service-b/key.pem']);
  } finally { await s.stop(); fs.rmSync(dir, { recursive: true, force: true }); }
});

test('armor_bughunt_folder clears the Gitleaks timer when Gitleaks finishes first', async () => {
  const root = tempDir('armor-mcp-root-');
  const target = tempDir('armor-mcp-target-');
  const binDir = tempDir('armor-mcp-gitleaks-');
  const configDir = tempDir('armor-mcp-cfg-');
  fakeArmorRoot(root);
  const fastBin = path.join(binDir, 'gitleaks');
  const fastConfig = path.join(configDir, 'gitleaks.toml');
  fs.writeFileSync(fastBin, `#!${process.execPath}
import fs from 'node:fs';
const args = process.argv.slice(2);
const report = args[args.indexOf('--report-path') + 1];
fs.writeFileSync(report, JSON.stringify([{ RuleID: 'private-key', Description: 'Fake private key', StartLine: 3, EndLine: 3, File: 'app.js', Secret: 'REDACTED', Match: 'REDACTED', Fingerprint: 'app.js:private-key:3' }]));
`, { mode: 0o755 });
  fs.writeFileSync(fastConfig, '# fake config\\n');
  fs.writeFileSync(path.join(target, '.hold'), 'hold');
  const s = startServer({ ARMOR_ROOT: root, GITLEAKS_BIN: fastBin, GITLEAKS_CONFIG_FILE: fastConfig });
  try {
    const started = await s.call('armor_bughunt_folder', { folder: target, minutes: 1, cleanPasses: 1, timeoutSeconds: 1 });
    assert.equal(started.isError, false, started.text);
    await new Promise((resolve) => setTimeout(resolve, 1600));
    fs.rmSync(path.join(target, '.hold'));
    let last = null;
    for (let i = 0; i < 40; i += 1) {
      last = await s.call('armor_scan_status', { jobId: started.json.jobId });
      if (last.json.status !== 'running') break;
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
    assert.equal(last.json.status, 'done', last.text);
    assert.equal(last.json.result.gitleaks.findings.length, 1);
  } finally { await s.stop(); for (const d of [root, target, binDir, configDir]) fs.rmSync(d, { recursive: true, force: true }); }
});

test('local_gitleaks_draft_unlock_check checks proof and keeps going after a bad draft', async () => {
  const dir = tempDir('armor-mcp-reports-');
  const s = startServer({ ARMOR_ROOT: REPO_ARMOR });
  try {
    const finding = { RuleID: 'private-key', Description: 'Fake private key', StartLine: 3, File: 'app.js', Fingerprint: 'app.js:private-key:3' };
    const secondFinding = { RuleID: 'generic-api-key', Description: 'Fake API key', StartLine: 5, File: 'config.env', Fingerprint: 'config.env:generic-api-key:5' };
    const made = await s.call('local_gitleaks_draft_reports', { findings: [secondFinding, finding], findingsDir: dir, confirmed: true });
    assert.equal(made.isError, false, made.text);
    const entry = made.json.reports.find((report) => report.title.includes('app.js'));
    const secondEntry = made.json.reports.find((report) => report.title.includes('config.env'));
    assert.ok(entry && secondEntry);
    const file = path.join(dir, entry.json);
    const secondFile = path.join(dir, secondEntry.json);
    const locked = await s.call('local_gitleaks_draft_unlock_check', { file });
    assert.equal(locked.isError, false, locked.text);
    assert.equal(locked.json.readyToUnlock, false);
    assert.match(locked.json.missing.join(' '), /proof is empty/);
    assert.equal(locked.json.changed, false);
    assert.match((await s.call('local_gitleaks_draft_unlock_check', {})).text, /Give either file or findingsDir/);
    assert.equal((await s.call('local_gitleaks_draft_unlock_check', { file, findingsDir: dir })).isError, true);

    const report = JSON.parse(fs.readFileSync(file, 'utf8'));
    report.proof = {
      reproduced: true,
      understood: true,
      steps: ['Open the file as read only.', 'Read line 3 from the static listing.'],
      observed: 'The file contains a fake private key at line 3 in the static scan.',
      impact: 'The leaked key could let someone decrypt protected data.',
    };
    fs.writeFileSync(file, JSON.stringify(report, null, 2));
    const ready = await s.call('local_gitleaks_draft_unlock_check', { file });
    assert.equal(ready.isError, false, ready.text);
    assert.equal(ready.json.readyToUnlock, true);
    assert.deepEqual(ready.json.missing, []);
    assert.equal(JSON.parse(fs.readFileSync(file, 'utf8')).status, 'locked');

    const secondReport = JSON.parse(fs.readFileSync(secondFile, 'utf8'));
    secondReport.proof = { ...report.proof };
    fs.writeFileSync(secondFile, JSON.stringify(secondReport, null, 2));
    const allReady = await s.call('local_gitleaks_draft_unlock_check', { findingsDir: dir });
    assert.equal(allReady.isError, false, allReady.text);
    assert.equal(allReady.json.count, 2);
    assert.equal(allReady.json.readyCount, 2);
    assert.equal(allReady.json.errorCount, 0);
    assert.equal(allReady.json.readyToUnlock, true);

    const index = JSON.parse(fs.readFileSync(path.join(dir, 'index.json'), 'utf8'));
    index.reports = [secondEntry, entry];
    fs.writeFileSync(path.join(dir, 'index.json'), JSON.stringify(index, null, 2));
    fs.writeFileSync(secondFile, 'not json');
    const dirCheck = await s.call('local_gitleaks_draft_unlock_check', { findingsDir: dir });
    assert.equal(dirCheck.isError, false, dirCheck.text);
    assert.equal(dirCheck.json.count, 2);
    assert.equal(dirCheck.json.readyCount, 1);
    assert.equal(dirCheck.json.errorCount, 1);
    assert.equal(dirCheck.json.readyToUnlock, false);
    assert.equal(dirCheck.json.reports.find((r) => r.file === file).readyToUnlock, true);
    const badEntry = dirCheck.json.reports.find((r) => r.file === secondFile);
    assert.match(badEntry.error, /config-env.*not valid JSON/i);
    assert.equal(badEntry.readyToUnlock, false);

    report.proof = { ...report.proof, reproduced: false, steps: ['one'] };
    fs.writeFileSync(file, JSON.stringify(report, null, 2));
    const bad = await s.call('local_gitleaks_draft_unlock_check', { file });
    assert.equal(bad.json.readyToUnlock, false);
    assert.match(bad.json.missing.join(' '), /reproduced must be true/);
    assert.match(bad.json.missing.join(' '), /at least two steps/);
    assert.equal((await s.call('local_gitleaks_draft_unlock_check', { file: path.join(dir, 'missing.json') })).isError, true);
  } finally { await s.stop(); fs.rmSync(dir, { recursive: true, force: true }); }
});

test('local_gitleaks_draft_unlock unlocks one complete draft and refuses missing proof', async () => {
  const dir = tempDir('armor-mcp-reports-');
  const s = startServer({ ARMOR_ROOT: REPO_ARMOR });
  try {
    const finding = { RuleID: 'private-key', Description: 'Fake private key', StartLine: 3, File: 'app.js', Fingerprint: 'app.js:private-key:3' };
    const made = await s.call('local_gitleaks_draft_reports', { findings: [finding], findingsDir: dir, confirmed: true });
    assert.equal(made.isError, false, made.text);
    const entry = made.json.reports[0];
    const file = path.join(dir, entry.json);
    const markdownFile = path.join(dir, entry.markdown);
    const original = fs.readFileSync(file, 'utf8');
    const originalMd = fs.readFileSync(markdownFile, 'utf8');

    const noConfirm = await s.call('local_gitleaks_draft_unlock', { file, confirmed: false });
    assert.equal(noConfirm.isError, true);
    assert.match(noConfirm.text, /confirmed must be true/);
    const noProof = await s.call('local_gitleaks_draft_unlock', { file, confirmed: true });
    assert.equal(noProof.isError, true);
    assert.match(noProof.text, /proof is empty/);
    assert.equal(fs.readFileSync(file, 'utf8'), original);
    assert.equal(fs.readFileSync(markdownFile, 'utf8'), originalMd);

    const report = JSON.parse(original);
    report.proof = {
      reproduced: true,
      understood: true,
      steps: ['Open the file as read only.', 'Read line 3 from the static listing.'],
      observed: 'The file contains a fake private key at line 3 in the static scan.',
      impact: 'The leaked key could let someone decrypt protected data.',
    };
    fs.writeFileSync(file, JSON.stringify(report, null, 2));

    const unlocked = await s.call('local_gitleaks_draft_unlock', { file, confirmed: true });
    assert.equal(unlocked.isError, false, unlocked.text);
    assert.equal(unlocked.json.tool, 'local_gitleaks_draft_unlock');
    assert.equal(unlocked.json.status, 'ready');
    assert.equal(unlocked.json.locked, false);
    assert.equal(unlocked.json.changed, true);
    assert.equal(unlocked.json.proof.steps.length, 2);
    assert.match(unlocked.json.unlockedAt, /^\d{4}-\d{2}-\d{2}T/);
    assert.match(unlocked.json.note, /Nothing was submitted/);

    const saved = JSON.parse(fs.readFileSync(file, 'utf8'));
    assert.equal(saved.status, 'ready');
    assert.equal(saved.locked, false);
    assert.equal(saved.proof.reproduced, true);
    assert.equal('unlock' in saved, false);
    const md = fs.readFileSync(markdownFile, 'utf8');
    assert.doesNotMatch(md, /LOCKED DRAFT — do not submit/);
    assert.match(md, /UNLOCKED DRAFT/);
    assert.match(md, /Reproduction proof/);
    assert.match(md, /The file contains a fake private key/);
    const index = JSON.parse(fs.readFileSync(path.join(dir, 'index.json'), 'utf8'));
    assert.equal(index.reports[0].status, 'ready');
    assert.equal(index.reports[0].locked, false);
    const auditFile = path.join(dir, 'unlock-audit.jsonl');
    assert.equal(unlocked.json.auditLog, auditFile);
    const auditLines = fs.readFileSync(auditFile, 'utf8').trim().split('\n').map((line) => JSON.parse(line));
    assert.equal(auditLines.length, 1);
    assert.equal(auditLines[0].action, 'unlock');
    assert.equal(auditLines[0].result, 'unlocked');
    assert.equal(auditLines[0].file, entry.json);
    assert.equal(auditLines[0].id, entry.id);
    assert.equal(auditLines[0].confirmed, true);
    assert.equal(auditLines[0].indexUpdated, true);
    assert.equal(auditLines[0].proof.steps, 2);
    assert.equal(auditLines[0].proof.observedLength > 30, true);
    assert.match(auditLines[0].at, /^\d{4}-\d{2}-\d{2}T/);
    const checked = await s.call('local_gitleaks_draft_unlock_check', { findingsDir: dir });
    assert.equal(checked.isError, false, checked.text);
    assert.equal(checked.json.errorCount, 0);
    assert.equal(checked.json.readyCount, 0);
    assert.equal(checked.json.reports[0].locked, false);
    assert.equal(checked.json.reports[0].alreadyUnlocked, true);
    assert.equal(checked.json.reports[0].readyToUnlock, false);

    const again = await s.call('local_gitleaks_draft_unlock', { file, confirmed: true });
    assert.equal(again.isError, true);
    assert.match(again.text, /not locked/);
    assert.equal(fs.readFileSync(auditFile, 'utf8').trim().split('\n').length, 1);

    const relockNoConfirm = await s.call('local_gitleaks_draft_relock', { file, confirmed: false });
    assert.equal(relockNoConfirm.isError, true);
    assert.match(relockNoConfirm.text, /confirmed must be true/);
    const relocked = await s.call('local_gitleaks_draft_relock', { file, confirmed: true });
    assert.equal(relocked.isError, false, relocked.text);
    assert.equal(relocked.json.tool, 'local_gitleaks_draft_relock');
    assert.equal(relocked.json.status, 'locked');
    assert.equal(relocked.json.locked, true);
    assert.equal(relocked.json.proofPreserved, true);
    assert.match(relocked.json.relockedAt, /^\d{4}-\d{2}-\d{2}T/);
    const savedLocked = JSON.parse(fs.readFileSync(file, 'utf8'));
    assert.equal(savedLocked.status, 'locked');
    assert.equal(savedLocked.locked, true);
    assert.equal(savedLocked.proof.reproduced, true);
    assert.equal('unlockedAt' in savedLocked, false);
    assert.deepEqual(savedLocked.unlock.requires, ['reproduced', 'understood', 'steps', 'observed', 'impact']);
    const lockedMd = fs.readFileSync(markdownFile, 'utf8');
    assert.match(lockedMd, /LOCKED DRAFT — do not submit/);
    assert.doesNotMatch(lockedMd, /UNLOCKED DRAFT/);
    const lockedIndex = JSON.parse(fs.readFileSync(path.join(dir, 'index.json'), 'utf8'));
    assert.equal(lockedIndex.reports[0].status, 'locked');
    assert.equal(lockedIndex.reports[0].locked, true);
    const auditAfterRelock = fs.readFileSync(auditFile, 'utf8').trim().split('\n').map((line) => JSON.parse(line));
    assert.equal(auditAfterRelock.length, 2);
    assert.equal(auditAfterRelock[1].action, 'relock');
    assert.equal(auditAfterRelock[1].result, 'locked');
    assert.equal(auditAfterRelock[1].proof.steps, 2);
    const rechecked = await s.call('local_gitleaks_draft_unlock_check', { file });
    assert.equal(rechecked.json.readyToUnlock, true);
  } finally { await s.stop(); fs.rmSync(dir, { recursive: true, force: true }); }
});

test('local_gitleaks_draft_unlock_check flags proof text that looks like a secret', async () => {
  const dir = tempDir('armor-mcp-reports-');
  const s = startServer({ ARMOR_ROOT: REPO_ARMOR });
  try {
    const finding = { RuleID: 'private-key', Description: 'Fake private key', StartLine: 3, File: 'app.js', Fingerprint: 'app.js:private-key:3' };
    const made = await s.call('local_gitleaks_draft_reports', { findings: [finding], findingsDir: dir, confirmed: true });
    assert.equal(made.isError, false, made.text);
    const file = path.join(dir, made.json.reports[0].json);
    const report = JSON.parse(fs.readFileSync(file, 'utf8'));
    report.proof = {
      reproduced: true,
      understood: true,
      steps: ['Open app.js as read only.', 'Read line 3 from the static listing.'],
      observed: 'The key AKIAIOSFODNN7EXAMPLE sits at line 3 in app.js.',
      impact: 'The leaked key could let someone decrypt protected data.',
    };
    fs.writeFileSync(file, JSON.stringify(report, null, 2));
    const checked = await s.call('local_gitleaks_draft_unlock_check', { file });
    assert.equal(checked.isError, false, checked.text);
    assert.equal(checked.json.readyToUnlock, false);
    assert.match(checked.json.missing.join(' '), /looks like it contains a secret/);
    assert.match(checked.json.missing.join(' '), /AWS access key/);
    const unlock = await s.call('local_gitleaks_draft_unlock', { file, confirmed: true });
    assert.equal(unlock.isError, true);
    assert.match(unlock.text, /contains a secret/);
    assert.equal(JSON.parse(fs.readFileSync(file, 'utf8')).status, 'locked');
    assert.equal(fs.existsSync(path.join(dir, 'unlock-audit.jsonl')), false);
  } finally { await s.stop(); fs.rmSync(dir, { recursive: true, force: true }); }
});

test('local_gitleaks_draft_export writes HackerOne-style Markdown for an unlocked draft only', async () => {
  const dir = tempDir('armor-mcp-reports-');
  const s = startServer({ ARMOR_ROOT: REPO_ARMOR });
  try {
    const finding = { RuleID: 'private-key', Description: 'Fake private key', StartLine: 3, File: 'app.js', Fingerprint: 'app.js:private-key:3' };
    const made = await s.call('local_gitleaks_draft_reports', { findings: [finding], findingsDir: dir, confirmed: true });
    assert.equal(made.isError, false, made.text);
    const entry = made.json.reports[0];
    const file = path.join(dir, entry.json);
    const locked = await s.call('local_gitleaks_draft_export', { file });
    assert.equal(locked.isError, true);
    assert.match(locked.text, /not unlocked/);

    const report = JSON.parse(fs.readFileSync(file, 'utf8'));
    report.proof = {
      reproduced: true,
      understood: true,
      steps: ['Open the file as read only.', 'Read line 3 from the static listing.'],
      observed: 'The file contains a fake private key at line 3 in the static scan.',
      impact: 'The leaked key could let someone decrypt protected data.',
    };
    fs.writeFileSync(file, JSON.stringify(report, null, 2));
    const unlocked = await s.call('local_gitleaks_draft_unlock', { file, confirmed: true });
    assert.equal(unlocked.isError, false, unlocked.text);

    const badFormat = await s.call('local_gitleaks_draft_export', { file, format: 'other' });
    assert.equal(badFormat.isError, true);
    assert.match(badFormat.text, /format must be one of/);
    const exported = await s.call('local_gitleaks_draft_export', { file });
    assert.equal(exported.isError, false, exported.text);
    assert.equal(exported.json.tool, 'local_gitleaks_draft_export');
    assert.equal(exported.json.format, 'hackerone');
    assert.equal(exported.json.output, path.join(dir, `${path.basename(file, '.json')}.hackerone.md`));
    assert.equal(exported.json.id, entry.id);
    assert.equal(exported.json.bytes > 0, true);
    assert.match(exported.json.note, /Nothing was submitted/);
    const text = fs.readFileSync(exported.json.output, 'utf8');
    assert.match(text, /^# /);
    assert.match(text, /## Summary/);
    assert.match(text, /## Steps To Reproduce\n\n1\. Open the file as read only\.\n2\. Read line 3 from the static listing\./);
    assert.match(text, /## Impact\n\nThe leaked key could let someone decrypt protected data\./);
    assert.match(text, /## What I observed\n\nThe file contains a fake private key/);
    assert.match(text, /## Evidence/);
    assert.match(text, /## Recommended fix/);
    assert.match(text, /never submits/);

    const exportIndex = path.join(dir, 'export-index.csv');
    fs.writeFileSync(exportIndex, 'keep me\n');
    for (const output of [file, path.join(dir, `${path.basename(file, '.json')}.md`), path.join(dir, 'index.json'), path.join(dir, 'index.md'), exportIndex, path.join(dir, 'unlock-audit.jsonl')]) {
      const refused = await s.call('local_gitleaks_draft_export', { file, output });
      assert.equal(refused.isError, true, output);
      assert.match(refused.text, /must not overwrite/);
    }
    assert.equal(fs.readFileSync(exportIndex, 'utf8'), 'keep me\n');
    const custom = path.join(dir, 'export', 'custom.md');
    const customExport = await s.call('local_gitleaks_draft_export', { file, output: custom });
    assert.equal(customExport.isError, false, customExport.text);
    assert.equal(customExport.json.output, custom);
    assert.equal(fs.existsSync(custom), true);
  } finally { await s.stop(); fs.rmSync(dir, { recursive: true, force: true }); }
});

test('local_gitleaks_draft_unlock_batch unlocks ready drafts, skips missing proof and continues after a bad report', async () => {
  const dir = tempDir('armor-mcp-reports-');
  const s = startServer({ ARMOR_ROOT: REPO_ARMOR });
  try {
    const findings = [
      { RuleID: 'generic-api-key', Description: 'Fake API key in env', StartLine: 2, File: 'aaa.env', Fingerprint: 'aaa.env:generic-api-key:2' },
      { RuleID: 'private-key', Description: 'Fake private key', StartLine: 3, File: 'app.js', Fingerprint: 'app.js:private-key:3' },
      { RuleID: 'generic-api-key', Description: 'Fake API key in key file', StartLine: 4, File: 'key.txt', Fingerprint: 'key.txt:generic-api-key:4' },
    ];
    const made = await s.call('local_gitleaks_draft_reports', { findings, findingsDir: dir, confirmed: true });
    assert.equal(made.isError, false, made.text);
    assert.equal(made.json.reports.length, 3);
    const files = {};
    for (const entry of made.json.reports) {
      const file = path.join(dir, entry.json);
      const parsed = JSON.parse(fs.readFileSync(file, 'utf8'));
      files[parsed.component.file] = file;
    }
    const badFile = files['aaa.env'];
    const readyFile = files['app.js'];
    const noProofFile = files['key.txt'];
    assert.ok(badFile && readyFile && noProofFile);
    const good = JSON.parse(fs.readFileSync(readyFile, 'utf8'));
    good.proof = {
      reproduced: true,
      understood: true,
      steps: ['Open the file as read only.', 'Read line 3 from the static listing.'],
      observed: 'The file contains a fake private key at line 3 in the static scan.',
      impact: 'The leaked key could let someone decrypt protected data.',
    };
    fs.writeFileSync(readyFile, JSON.stringify(good, null, 2));
    fs.writeFileSync(badFile, 'not json');

    const noConfirm = await s.call('local_gitleaks_draft_unlock_batch', { findingsDir: dir, confirmed: false });
    assert.equal(noConfirm.isError, true);
    assert.match(noConfirm.text, /confirmed must be true/);
    const batch = await s.call('local_gitleaks_draft_unlock_batch', { findingsDir: dir, confirmed: true });
    assert.equal(batch.isError, false, batch.text);
    assert.equal(batch.json.tool, 'local_gitleaks_draft_unlock_batch');
    assert.equal(batch.json.unlockedCount, 1);
    assert.equal(batch.json.skippedCount, 1);
    assert.equal(batch.json.errorCount, 1);
    assert.equal(batch.json.unlocked[0].file, readyFile);
    assert.match(batch.json.skipped[0].reason, /proof is empty/);
    assert.match(batch.json.errors[0].error, /not valid JSON/);
    assert.match(batch.json.note, /Nothing was submitted/);

    const ready = JSON.parse(fs.readFileSync(readyFile, 'utf8'));
    assert.equal(ready.status, 'ready');
    assert.equal(ready.locked, false);
    assert.equal(JSON.parse(fs.readFileSync(noProofFile, 'utf8')).status, 'locked');
    assert.equal(fs.readFileSync(badFile, 'utf8'), 'not json');
    const audit = fs.readFileSync(path.join(dir, 'unlock-audit.jsonl'), 'utf8').trim().split('\n').map((line) => JSON.parse(line));
    assert.equal(audit.length, 1);
    assert.equal(audit[0].action, 'unlock');
    assert.equal(audit[0].file, path.basename(readyFile));

    const again = await s.call('local_gitleaks_draft_unlock_batch', { findingsDir: dir, confirmed: true });
    assert.equal(again.isError, false, again.text);
    assert.equal(again.json.unlockedCount, 0);
    assert.equal(again.json.skippedCount, 2);
    assert.equal(again.json.errorCount, 1);
    assert.match(again.json.skipped.map((item) => item.reason).join(' '), /already unlocked/);
  } finally { await s.stop(); fs.rmSync(dir, { recursive: true, force: true }); }
});

test('local_gitleaks_draft_export supports bugcrowd and intigriti formats and refuses secret-like text', async () => {
  const dir = tempDir('armor-mcp-reports-');
  const s = startServer({ ARMOR_ROOT: REPO_ARMOR });
  try {
    const finding = { RuleID: 'private-key', Description: 'Fake private key', StartLine: 3, File: 'app.js', Fingerprint: 'app.js:private-key:3' };
    const made = await s.call('local_gitleaks_draft_reports', { findings: [finding], findingsDir: dir, confirmed: true });
    assert.equal(made.isError, false, made.text);
    const file = path.join(dir, made.json.reports[0].json);
    const report = JSON.parse(fs.readFileSync(file, 'utf8'));
    report.proof = {
      reproduced: true,
      understood: true,
      steps: ['Open the file as read only.', 'Read line 3 from the static listing.'],
      observed: 'The file contains a fake private key at line 3 in the static scan.',
      impact: 'The leaked key could let someone decrypt protected data.',
    };
    fs.writeFileSync(file, JSON.stringify(report, null, 2));
    const unlocked = await s.call('local_gitleaks_draft_unlock', { file, confirmed: true });
    assert.equal(unlocked.isError, false, unlocked.text);

    const bugcrowd = await s.call('local_gitleaks_draft_export', { file, format: 'bugcrowd' });
    assert.equal(bugcrowd.isError, false, bugcrowd.text);
    assert.equal(bugcrowd.json.output, path.join(dir, `${path.basename(file, '.json')}.bugcrowd.md`));
    const bugText = fs.readFileSync(bugcrowd.json.output, 'utf8');
    assert.match(bugText, /## Steps to Reproduce/);
    assert.match(bugText, /## Affected Component/);
    assert.match(bugText, /## Recommended Fix/);
    const intigriti = await s.call('local_gitleaks_draft_export', { file, format: 'intigriti', asset: 'example.com', endpoint: '/app.js:3', vulnType: 'Hardcoded Secrets', ipAddress: '203.0.113.10' });
    assert.equal(intigriti.isError, false, intigriti.text);
    assert.equal(intigriti.json.output, path.join(dir, `${path.basename(file, '.json')}.intigriti.md`));
    const intiText = fs.readFileSync(intigriti.json.output, 'utf8');
    assert.match(intiText, /\*\*Submission Title:\*\* \[example\.com\] - Hardcoded Secrets - \/app\.js:3/);
    assert.match(intiText, /\*\*Asset:\*\* example\.com/);
    assert.match(intiText, /\*\*Endpoint \/ Vulnerable Component:\*\* \/app\.js:3/);
    assert.match(intiText, /\*\*Vulnerability Type:\*\* Hardcoded Secrets/);
    assert.match(intiText, /\*\*Severity:\*\* High/);
    assert.match(intiText, /\*\*IP Address Used During Testing:\*\* 203\.0\.113\.10/);
    assert.match(intiText, /## Description/);
    assert.match(intiText, /## Steps to Reproduce/);
    assert.match(intiText, /## Impact/);
    assert.match(intiText, /## Recommended Solution/);
    assert.match(intiText, /## Evidence \/ Attachments/);

    const edited = JSON.parse(fs.readFileSync(file, 'utf8'));
    edited.remediation = 'Do not commit AKIAIOSFODNN7EXAMPLE to source.';
    fs.writeFileSync(file, JSON.stringify(edited, null, 2));
    const secretOut = path.join(dir, 'secret-export.md');
    const refused = await s.call('local_gitleaks_draft_export', { file, format: 'hackerone', output: secretOut });
    assert.equal(refused.isError, true);
    assert.match(refused.text, /Export looks like it contains a secret/);
    assert.equal(fs.existsSync(secretOut), false);
  } finally { await s.stop(); fs.rmSync(dir, { recursive: true, force: true }); }
});

test('local_gitleaks_draft_export_batch writes unlocked exports and one CSV summary', async () => {
  const dir = tempDir('armor-mcp-reports-');
  const s = startServer({ ARMOR_ROOT: REPO_ARMOR });
  try {
    const findings = [
      { RuleID: 'generic-api-key', Description: 'Fake API key in env', StartLine: 2, File: 'aaa.env', Fingerprint: 'aaa.env:generic-api-key:2' },
      { RuleID: 'private-key', Description: 'Fake private key', StartLine: 3, File: 'app.js', Fingerprint: 'app.js:private-key:3' },
      { RuleID: 'generic-api-key', Description: 'Fake API key in key file', StartLine: 4, File: 'key.txt', Fingerprint: 'key.txt:generic-api-key:4' },
    ];
    const made = await s.call('local_gitleaks_draft_reports', { findings, findingsDir: dir, confirmed: true });
    assert.equal(made.isError, false, made.text);
    const files = {};
    for (const entry of made.json.reports) {
      const file = path.join(dir, entry.json);
      const parsed = JSON.parse(fs.readFileSync(file, 'utf8'));
      files[parsed.component.file] = file;
    }
    const appFile = files['app.js'];
    const badFile = files['aaa.env'];
    const good = JSON.parse(fs.readFileSync(appFile, 'utf8'));
    good.proof = {
      reproduced: true,
      understood: true,
      steps: ['Open the file as read only.', 'Read line 3 from the static listing.'],
      observed: 'The file contains a fake private key at line 3 in the static scan.',
      impact: 'The leaked key could let someone decrypt protected data.',
    };
    fs.writeFileSync(appFile, JSON.stringify(good, null, 2));
    const unlocked = await s.call('local_gitleaks_draft_unlock', { file: appFile, confirmed: true });
    assert.equal(unlocked.isError, false, unlocked.text);
    fs.writeFileSync(badFile, 'not json');

    const batch = await s.call('local_gitleaks_draft_export_batch', { findingsDir: dir, format: 'bugcrowd' });
    assert.equal(batch.isError, false, batch.text);
    assert.equal(batch.json.tool, 'local_gitleaks_draft_export_batch');
    assert.equal(batch.json.format, 'bugcrowd');
    assert.equal(batch.json.exportedCount, 1);
    assert.equal(batch.json.skippedCount, 1);
    assert.equal(batch.json.errorCount, 1);
    assert.equal(batch.json.exported[0].output, path.join(dir, `${path.basename(appFile, '.json')}.bugcrowd.md`));
    assert.match(fs.readFileSync(batch.json.exported[0].output, 'utf8'), /## Summary/);
    assert.match(batch.json.skipped[0].reason, /not unlocked/);
    assert.match(batch.json.errors[0].error, /not valid JSON/);
    assert.equal(batch.json.summaryFile, path.join(dir, 'export-index.csv'));
    const csvLines = fs.readFileSync(batch.json.summaryFile, 'utf8').trim().split('\n');
    assert.equal(csvLines.length, 4);
    assert.match(csvLines[0], /^draftFile,status,id,title,severity,component,format,exportFile,error/);
    assert.equal(csvLines.slice(1).some((line) => line.includes(',exported,')), true);
    assert.equal(csvLines.slice(1).some((line) => line.includes(',skipped,')), true);
    assert.equal(csvLines.slice(1).some((line) => line.includes(',error,')), true);
  } finally { await s.stop(); fs.rmSync(dir, { recursive: true, force: true }); }
});

test('local_gitleaks_draft_relock_batch relocks by folder or file list and skips locked drafts', async () => {
  const dir = tempDir('armor-mcp-reports-');
  const s = startServer({ ARMOR_ROOT: REPO_ARMOR });
  try {
    const findings = [
      { RuleID: 'private-key', Description: 'Fake private key', StartLine: 3, File: 'app.js', Fingerprint: 'app.js:private-key:3' },
      { RuleID: 'generic-api-key', Description: 'Fake API key in env', StartLine: 2, File: 'config.env', Fingerprint: 'config.env:generic-api-key:2' },
    ];
    const made = await s.call('local_gitleaks_draft_reports', { findings, findingsDir: dir, confirmed: true });
    assert.equal(made.isError, false, made.text);
    const files = {};
    for (const entry of made.json.reports) {
      const file = path.join(dir, entry.json);
      files[JSON.parse(fs.readFileSync(file, 'utf8')).component.file] = file;
    }
    const appFile = files['app.js'];
    const report = JSON.parse(fs.readFileSync(appFile, 'utf8'));
    report.proof = {
      reproduced: true,
      understood: true,
      steps: ['Open the file as read only.', 'Read line 3 from the static listing.'],
      observed: 'The file contains a fake private key at line 3 in the static scan.',
      impact: 'The leaked key could let someone decrypt protected data.',
    };
    fs.writeFileSync(appFile, JSON.stringify(report, null, 2));
    const unlocked = await s.call('local_gitleaks_draft_unlock', { file: appFile, confirmed: true });
    assert.equal(unlocked.isError, false, unlocked.text);

    const noConfirm = await s.call('local_gitleaks_draft_relock_batch', { findingsDir: dir, confirmed: false });
    assert.equal(noConfirm.isError, true);
    assert.match(noConfirm.text, /confirmed must be true/);
    const both = await s.call('local_gitleaks_draft_relock_batch', { findingsDir: dir, files: [appFile], confirmed: true });
    assert.equal(both.isError, true);
    assert.match(both.text, /Give either findingsDir or files/);
    const batch = await s.call('local_gitleaks_draft_relock_batch', { findingsDir: dir, confirmed: true });
    assert.equal(batch.isError, false, batch.text);
    assert.equal(batch.json.tool, 'local_gitleaks_draft_relock_batch');
    assert.equal(batch.json.relockedCount, 1);
    assert.equal(batch.json.skippedCount, 1);
    assert.equal(batch.json.errorCount, 0);
    assert.equal(batch.json.relocked[0].file, appFile);
    assert.match(batch.json.skipped[0].reason, /already locked/);
    assert.equal(JSON.parse(fs.readFileSync(appFile, 'utf8')).status, 'locked');
    const audit = fs.readFileSync(path.join(dir, 'unlock-audit.jsonl'), 'utf8').trim().split('\n').map((line) => JSON.parse(line));
    assert.equal(audit.length, 2);
    assert.equal(audit[1].action, 'relock');

    const badFile = path.join(dir, 'bad-draft.json');
    fs.writeFileSync(badFile, 'not json');
    const byFiles = await s.call('local_gitleaks_draft_relock_batch', { files: [appFile, badFile], confirmed: true });
    assert.equal(byFiles.isError, false, byFiles.text);
    assert.equal(byFiles.json.fileCount, 2);
    assert.equal(byFiles.json.relockedCount, 0);
    assert.equal(byFiles.json.skippedCount, 1);
    assert.equal(byFiles.json.errorCount, 1);
    assert.match(byFiles.json.errors[0].error, /not valid JSON/);
  } finally { await s.stop(); fs.rmSync(dir, { recursive: true, force: true }); }
});

test('draft write tools wait for the folder lock, refuse when busy, and clear stale locks', async () => {
  const dir = tempDir('armor-mcp-reports-');
  const s = startServer({ ARMOR_ROOT: REPO_ARMOR, ARMOR_DRAFT_LOCK_TIMEOUT_MS: '80' });
  try {
    const finding = { RuleID: 'private-key', Description: 'Fake private key', StartLine: 3, File: 'app.js', Fingerprint: 'app.js:private-key:3' };
    const made = await s.call('local_gitleaks_draft_reports', { findings: [finding], findingsDir: dir, confirmed: true });
    assert.equal(made.isError, false, made.text);
    const file = path.join(dir, made.json.reports[0].json);
    const report = JSON.parse(fs.readFileSync(file, 'utf8'));
    report.proof = {
      reproduced: true,
      understood: true,
      steps: ['Open the file as read only.', 'Read line 3 from the static listing.'],
      observed: 'The file contains a fake private key at line 3 in the static scan.',
      impact: 'The leaked key could let someone decrypt protected data.',
    };
    fs.writeFileSync(file, JSON.stringify(report, null, 2));
    const lockFile = path.join(dir, '.armor-draft.lock');
    fs.writeFileSync(lockFile, 'held\n');

    const busy = await s.call('local_gitleaks_draft_unlock', { file, confirmed: true });
    assert.equal(busy.isError, true);
    assert.match(busy.text, /Drafts folder is busy/);
    assert.equal(JSON.parse(fs.readFileSync(file, 'utf8')).status, 'locked');
    assert.equal(fs.existsSync(path.join(dir, 'unlock-audit.jsonl')), false);

    setTimeout(() => fs.unlinkSync(lockFile), 20);
    const waited = await s.call('local_gitleaks_draft_unlock', { file, confirmed: true });
    assert.equal(waited.isError, false, waited.text);
    assert.equal(fs.existsSync(lockFile), false);

    fs.writeFileSync(lockFile, 'held\n');
    const busyBatch = await s.call('local_gitleaks_draft_relock_batch', { findingsDir: dir, confirmed: true });
    assert.equal(busyBatch.isError, true);
    assert.match(busyBatch.text, /Drafts folder is busy/);
    assert.equal(JSON.parse(fs.readFileSync(file, 'utf8')).status, 'ready');

    const old = new Date(Date.now() - 11 * 60_000);
    fs.utimesSync(lockFile, old, old);
    const relocked = await s.call('local_gitleaks_draft_relock_batch', { findingsDir: dir, confirmed: true });
    assert.equal(relocked.isError, false, relocked.text);
    assert.equal(relocked.json.relockedCount, 1);
    assert.equal(fs.existsSync(lockFile), false);
  } finally { await s.stop(); fs.rmSync(dir, { recursive: true, force: true }); }
});

test('local_gitleaks_draft_unlock_batch dryRun previews changes without writing', async () => {
  const dir = tempDir('armor-mcp-reports-');
  const s = startServer({ ARMOR_ROOT: REPO_ARMOR });
  try {
    const findings = [
      { RuleID: 'private-key', Description: 'Fake private key', StartLine: 3, File: 'app.js', Fingerprint: 'app.js:private-key:3' },
      { RuleID: 'generic-api-key', Description: 'Fake API key in key file', StartLine: 4, File: 'key.txt', Fingerprint: 'key.txt:generic-api-key:4' },
    ];
    const made = await s.call('local_gitleaks_draft_reports', { findings, findingsDir: dir, confirmed: true });
    assert.equal(made.isError, false, made.text);
    const files = {};
    for (const entry of made.json.reports) {
      const file = path.join(dir, entry.json);
      files[JSON.parse(fs.readFileSync(file, 'utf8')).component.file] = file;
    }
    const appFile = files['app.js'];
    const report = JSON.parse(fs.readFileSync(appFile, 'utf8'));
    report.proof = {
      reproduced: true,
      understood: true,
      steps: ['Open the file as read only.', 'Read line 3 from the static listing.'],
      observed: 'The file contains a fake private key at line 3 in the static scan.',
      impact: 'The leaked key could let someone decrypt protected data.',
    };
    fs.writeFileSync(appFile, JSON.stringify(report, null, 2));

    const badDry = await s.call('local_gitleaks_draft_unlock_batch', { findingsDir: dir, confirmed: true, dryRun: 'yes' });
    assert.equal(badDry.isError, true);
    assert.match(badDry.text, /dryRun must be true or false/);
    const dry = await s.call('local_gitleaks_draft_unlock_batch', { findingsDir: dir, confirmed: true, dryRun: true });
    assert.equal(dry.isError, false, dry.text);
    assert.equal(dry.json.dryRun, true);
    assert.equal(dry.json.unlockedCount, 0);
    assert.equal(dry.json.wouldUnlockCount, 1);
    assert.equal(dry.json.skippedCount, 1);
    assert.equal(dry.json.errorCount, 0);
    assert.equal(dry.json.wouldUnlock[0].file, appFile);
    assert.equal(dry.json.unlocked.length, 0);
    assert.equal(JSON.parse(fs.readFileSync(appFile, 'utf8')).status, 'locked');
    assert.equal(fs.existsSync(path.join(dir, 'unlock-audit.jsonl')), false);

    const real = await s.call('local_gitleaks_draft_unlock_batch', { findingsDir: dir, confirmed: true, dryRun: false });
    assert.equal(real.isError, false, real.text);
    assert.equal(real.json.unlockedCount, 1);
    assert.equal(real.json.wouldUnlockCount, 0);
    assert.equal(JSON.parse(fs.readFileSync(appFile, 'utf8')).status, 'ready');
    assert.equal(fs.readFileSync(path.join(dir, 'unlock-audit.jsonl'), 'utf8').trim().split('\n').length, 1);
  } finally { await s.stop(); fs.rmSync(dir, { recursive: true, force: true }); }
});

test('local_gitleaks_draft_status reports all draft states without changes', async () => {
  const dir = tempDir('armor-mcp-reports-');
  const s = startServer({ ARMOR_ROOT: REPO_ARMOR });
  try {
    const findings = [
      { RuleID: 'private-key', Description: 'Ready draft', StartLine: 1, File: 'a.js', Fingerprint: 'a.js:private-key:1' },
      { RuleID: 'private-key', Description: 'Locked draft', StartLine: 2, File: 'b.js', Fingerprint: 'b.js:private-key:2' },
      { RuleID: 'private-key', Description: 'Missing proof draft', StartLine: 3, File: 'c.js', Fingerprint: 'c.js:private-key:3' },
      { RuleID: 'private-key', Description: 'Unlocked draft', StartLine: 4, File: 'd.js', Fingerprint: 'd.js:private-key:4' },
      { RuleID: 'private-key', Description: 'Bad draft', StartLine: 5, File: 'e.js', Fingerprint: 'e.js:private-key:5' },
    ];
    const made = await s.call('local_gitleaks_draft_reports', { findings, findingsDir: dir, confirmed: true });
    assert.equal(made.isError, false, made.text);
    const files = {};
    for (const entry of made.json.reports) {
      const file = path.join(dir, entry.json);
      files[JSON.parse(fs.readFileSync(file, 'utf8')).component.file] = file;
    }
    const proof = {
      reproduced: true,
      understood: true,
      steps: ['Open the file as read only.', 'Read line 3 from the static listing.'],
      observed: 'The file contains a fake private key at line 3 in the static scan.',
      impact: 'The leaked key could let someone decrypt protected data.',
    };
    const add = (file, value) => {
      const report = JSON.parse(fs.readFileSync(file, 'utf8'));
      report.proof = value;
      fs.writeFileSync(file, JSON.stringify(report, null, 2));
    };
    add(files['a.js'], proof);
    add(files['c.js'], { reproduced: true });
    add(files['d.js'], proof);
    const unlocked = await s.call('local_gitleaks_draft_unlock', { file: files['d.js'], confirmed: true });
    assert.equal(unlocked.isError, false, unlocked.text);
    fs.writeFileSync(files['e.js'], 'not json');

    const status = await s.call('local_gitleaks_draft_status', { findingsDir: dir });
    assert.equal(status.isError, false, status.text);
    assert.equal(status.json.tool, 'local_gitleaks_draft_status');
    assert.equal(status.json.changed, false);
    assert.deepEqual(status.json.counts, { total: 5, locked: 1, ready: 1, unlocked: 1, missingProof: 1, badFile: 1 });
    const states = {};
    for (const item of status.json.reports) {
      const parsed = fs.existsSync(item.file) && item.state !== 'bad file' ? JSON.parse(fs.readFileSync(item.file, 'utf8')) : null;
      const key = parsed ? parsed.component.file : 'e.js';
      states[key] = item.state;
    }
    assert.deepEqual(states, { 'a.js': 'ready', 'b.js': 'locked', 'c.js': 'missing proof', 'd.js': 'unlocked', 'e.js': 'bad file' });
    assert.equal(JSON.parse(fs.readFileSync(files['a.js'], 'utf8')).status, 'locked');
    assert.equal(fs.readFileSync(files['e.js'], 'utf8'), 'not json');
    assert.equal(fs.readFileSync(path.join(dir, 'unlock-audit.jsonl'), 'utf8').trim().split('\n').length, 1);
  } finally { await s.stop(); fs.rmSync(dir, { recursive: true, force: true }); }
});

test('local_gitleaks_draft_audit shows unlock and relock history with proof lengths only', async () => {
  const dir = tempDir('armor-mcp-reports-');
  const emptyDir = tempDir('armor-mcp-empty-');
  const s = startServer({ ARMOR_ROOT: REPO_ARMOR });
  try {
    const finding = { RuleID: 'private-key', Description: 'Fake private key', StartLine: 3, File: 'app.js', Fingerprint: 'app.js:private-key:3' };
    const made = await s.call('local_gitleaks_draft_reports', { findings: [finding], findingsDir: dir, confirmed: true });
    assert.equal(made.isError, false, made.text);
    const file = path.join(dir, made.json.reports[0].json);
    const report = JSON.parse(fs.readFileSync(file, 'utf8'));
    report.proof = {
      reproduced: true,
      understood: true,
      steps: ['Open the file as read only.', 'Read line 3 from the static listing.'],
      observed: 'The file contains a fake private key at line 3 in the static scan.',
      impact: 'The leaked key could let someone decrypt protected data.',
    };
    fs.writeFileSync(file, JSON.stringify(report, null, 2));
    assert.equal((await s.call('local_gitleaks_draft_unlock', { file, confirmed: true })).isError, false);
    assert.equal((await s.call('local_gitleaks_draft_relock', { file, confirmed: true })).isError, false);

    const audit = await s.call('local_gitleaks_draft_audit', { findingsDir: dir });
    assert.equal(audit.isError, false, audit.text);
    assert.equal(audit.json.tool, 'local_gitleaks_draft_audit');
    assert.equal(audit.json.exists, true);
    assert.equal(audit.json.count, 2);
    assert.deepEqual(audit.json.counts, { unlock: 1, relock: 1, other: 0 });
    assert.equal(audit.json.entries[0].action, 'unlock');
    assert.equal(audit.json.entries[1].action, 'relock');
    assert.equal(audit.json.entries[0].proof.steps, 2);
    assert.equal(audit.json.entries[0].proof.observedLength > 30, true);
    assert.equal(audit.json.entries[0].proof.impactLength > 15, true);
    assert.equal('observed' in audit.json.entries[0].proof, false);
    assert.equal('impact' in audit.json.entries[0].proof, false);

    const auditFile = path.join(dir, 'unlock-audit.jsonl');
    fs.appendFileSync(auditFile, 'not json\n');
    fs.appendFileSync(auditFile, `${JSON.stringify({
      at: '2026-01-01T00:00:00.000Z', action: 'unlock', result: 'unlocked', file: 'x.json',
      proof: { reproduced: true, understood: true, steps: ['first long step', 'second long step'], observed: 'observed text that must not appear in the view', impact: 'impact text that must not appear in the view' },
    })}\n`);
    const withBad = await s.call('local_gitleaks_draft_audit', { findingsDir: dir });
    assert.equal(withBad.isError, false, withBad.text);
    assert.equal(withBad.json.count, 3);
    assert.equal(withBad.json.badLines.length, 1);
    assert.equal(withBad.json.badLines[0].line, 3);
    assert.equal(withBad.json.entries[2].proof.steps, 2);
    assert.equal(JSON.stringify(withBad.json.entries).includes('observed text that must not appear'), false);
    assert.equal(JSON.stringify(withBad.json.entries).includes('impact text that must not appear'), false);

    const none = await s.call('local_gitleaks_draft_audit', { findingsDir: emptyDir });
    assert.equal(none.isError, false, none.text);
    assert.equal(none.json.exists, false);
    assert.equal(none.json.count, 0);
  } finally { await s.stop(); fs.rmSync(dir, { recursive: true, force: true }); fs.rmSync(emptyDir, { recursive: true, force: true }); }
});

test('local_gitleaks_draft_audit_verify checks the audit hash chain and finds edits', async () => {
  const dir = tempDir('armor-mcp-reports-');
  const emptyDir = tempDir('armor-mcp-empty-');
  const s = startServer({ ARMOR_ROOT: REPO_ARMOR });
  try {
    const finding = { RuleID: 'private-key', Description: 'Fake private key', StartLine: 3, File: 'app.js', Fingerprint: 'app.js:private-key:3' };
    const made = await s.call('local_gitleaks_draft_reports', { findings: [finding], findingsDir: dir, confirmed: true });
    assert.equal(made.isError, false, made.text);
    const file = path.join(dir, made.json.reports[0].json);
    const report = JSON.parse(fs.readFileSync(file, 'utf8'));
    report.proof = {
      reproduced: true,
      understood: true,
      steps: ['Open the file as read only.', 'Read line 3 from the static listing.'],
      observed: 'The file contains a fake private key at line 3 in the static scan.',
      impact: 'The leaked key could let someone decrypt protected data.',
    };
    fs.writeFileSync(file, JSON.stringify(report, null, 2));
    const auditFile = path.join(dir, 'unlock-audit.jsonl');
    const legacyLine = JSON.stringify({ at: '2025-01-01T00:00:00.000Z', action: 'unlock', result: 'unlocked', file: 'old.json', confirmed: true });
    fs.writeFileSync(auditFile, `${legacyLine}\n`);
    assert.equal((await s.call('local_gitleaks_draft_unlock', { file, confirmed: true })).isError, false);
    assert.equal((await s.call('local_gitleaks_draft_relock', { file, confirmed: true })).isError, false);

    const good = await s.call('local_gitleaks_draft_audit_verify', { findingsDir: dir });
    assert.equal(good.isError, false, good.text);
    assert.equal(good.json.tool, 'local_gitleaks_draft_audit_verify');
    assert.equal(good.json.exists, true);
    assert.equal(good.json.ok, true, good.text);
    assert.equal(good.json.count, 3);
    assert.equal(good.json.hashedLines, 2);
    assert.equal(good.json.legacyLines, 1);
    assert.equal(good.json.headStored, true);
    assert.equal(good.json.headCount, 3);
    assert.deepEqual(good.json.errors, []);

    const goodLines = fs.readFileSync(auditFile, 'utf8').trim().split('\n');
    const edited = JSON.parse(goodLines[1]);
    edited.title = 'Edited after the fact';
    fs.writeFileSync(auditFile, [goodLines[0], JSON.stringify(edited), goodLines[2], ''].join('\n'));
    const tampered = await s.call('local_gitleaks_draft_audit_verify', { findingsDir: dir });
    assert.equal(tampered.isError, false, tampered.text);
    assert.equal(tampered.json.ok, false);
    assert.equal(tampered.json.errors[0].line, 2);
    assert.match(tampered.json.errors[0].error, /hash does not match/);

    const refused = await s.call('local_gitleaks_draft_unlock', { file, confirmed: true });
    assert.equal(refused.isError, true);
    assert.match(refused.text, /Audit log hash chain is broken at line 2/);
    assert.equal(JSON.parse(fs.readFileSync(file, 'utf8')).status, 'locked');

    fs.writeFileSync(auditFile, [goodLines[0], goodLines[2], ''].join('\n'));
    const cut = await s.call('local_gitleaks_draft_audit_verify', { findingsDir: dir });
    assert.equal(cut.json.ok, false);
    assert.equal(cut.json.errors[0].line, 2);
    assert.match(cut.json.errors[0].error, /prevHash does not match/);

    fs.writeFileSync(auditFile, `${goodLines.slice(0, 2).join('\n')}\n`);
    const truncated = await s.call('local_gitleaks_draft_audit_verify', { findingsDir: dir });
    assert.equal(truncated.isError, false, truncated.text);
    assert.equal(truncated.json.ok, false);
    assert.equal(truncated.json.headStored, true);
    assert.equal(truncated.json.headCount, 3);
    assert.match(truncated.json.errors.at(-1).error, /removed from the end/);
    const headRefused = await s.call('local_gitleaks_draft_unlock', { file, confirmed: true });
    assert.equal(headRefused.isError, true);
    assert.match(headRefused.text, /saved head records 3/);

    const none = await s.call('local_gitleaks_draft_audit_verify', { findingsDir: emptyDir });
    assert.equal(none.isError, false, none.text);
    assert.equal(none.json.exists, false);
    assert.equal(none.json.ok, true);
    assert.equal(none.json.headStored, false);
  } finally { await s.stop(); fs.rmSync(dir, { recursive: true, force: true }); fs.rmSync(emptyDir, { recursive: true, force: true }); }
});

test('local_gitleaks_draft_proof_gaps lists only missing proof items and never writes', async () => {
  const dir = tempDir('armor-mcp-reports-');
  const s = startServer({ ARMOR_ROOT: REPO_ARMOR });
  try {
    const findings = [
      { RuleID: 'private-key', Description: 'Partial proof', StartLine: 1, File: 'app.js', Fingerprint: 'app.js:private-key:1' },
      { RuleID: 'private-key', Description: 'No proof', StartLine: 2, File: 'key.txt', Fingerprint: 'key.txt:private-key:2' },
      { RuleID: 'private-key', Description: 'Ready proof', StartLine: 3, File: 'ready.js', Fingerprint: 'ready.js:private-key:3' },
      { RuleID: 'private-key', Description: 'Bad file', StartLine: 4, File: 'bad.env', Fingerprint: 'bad.env:private-key:4' },
    ];
    const made = await s.call('local_gitleaks_draft_reports', { findings, findingsDir: dir, confirmed: true });
    assert.equal(made.isError, false, made.text);
    const files = {};
    for (const entry of made.json.reports) {
      const file = path.join(dir, entry.json);
      files[JSON.parse(fs.readFileSync(file, 'utf8')).component.file] = file;
    }
    const partial = JSON.parse(fs.readFileSync(files['app.js'], 'utf8'));
    partial.proof = { reproduced: true };
    fs.writeFileSync(files['app.js'], JSON.stringify(partial, null, 2));
    const ready = JSON.parse(fs.readFileSync(files['ready.js'], 'utf8'));
    ready.proof = {
      reproduced: true,
      understood: true,
      steps: ['Open the file as read only.', 'Read line 3 from the static listing.'],
      observed: 'The file contains a fake private key at line 3 in the static scan.',
      impact: 'The leaked key could let someone decrypt protected data.',
    };
    fs.writeFileSync(files['ready.js'], JSON.stringify(ready, null, 2));
    fs.writeFileSync(files['bad.env'], 'not json');
    const snapshot = Object.fromEntries(Object.entries(files).map(([name, file]) => [name, fs.readFileSync(file, 'utf8')]));

    const gaps = await s.call('local_gitleaks_draft_proof_gaps', { findingsDir: dir });
    assert.equal(gaps.isError, false, gaps.text);
    assert.equal(gaps.json.tool, 'local_gitleaks_draft_proof_gaps');
    assert.equal(gaps.json.changed, false);
    assert.equal(gaps.json.count, 4);
    assert.equal(gaps.json.draftsWithGaps, 3);
    assert.match(gaps.json.table, /\| Draft \| State \| Missing proof \|/);
    const rows = Object.fromEntries(gaps.json.rows.map((row) => [path.basename(row.file || ''), row]));
    assert.match(rows[path.basename(files['app.js'])].missing.join(' '), /understood must be true/);
    assert.match(rows[path.basename(files['key.txt'])].missing.join(' '), /proof is empty/);
    assert.deepEqual(rows[path.basename(files['ready.js'])].missing, []);
    assert.match(rows[path.basename(files['bad.env'])].missing.join(' '), /bad file: .*not valid JSON/);
    for (const [name, file] of Object.entries(files)) assert.equal(fs.readFileSync(file, 'utf8'), snapshot[name], name);
    assert.equal(fs.existsSync(path.join(dir, 'unlock-audit.jsonl')), false);
  } finally { await s.stop(); fs.rmSync(dir, { recursive: true, force: true }); }
});

test('armor_list_jobs and armor_cleanup_jobs list jobs and remove only finished ones', async () => {
  const root = tempDir('armor-mcp-root-');
  const target = tempDir('armor-mcp-target-');
  fakeArmorRoot(root);
  const s = startServer({ ARMOR_ROOT: root });
  try {
    const quick = await s.call('armor_scan_folder', { folder: target, minutes: 1, cleanPasses: 1 });
    assert.equal(quick.isError, false, quick.text);
    let poll = null;
    for (let i = 0; i < 100; i += 1) {
      poll = await s.call('armor_scan_status', { jobId: quick.json.jobId });
      if (poll.json.status !== 'running') break;
      await new Promise((resolve) => setTimeout(resolve, 25));
    }
    assert.equal(poll.json.status, 'done', poll.text);
    fs.writeFileSync(path.join(target, '.hold'), 'hold');
    const held = await s.call('armor_scan_folder', { folder: target, minutes: 1, cleanPasses: 1 });
    assert.equal(held.isError, false, held.text);

    const listed = await s.call('armor_list_jobs', {});
    assert.equal(listed.isError, false, listed.text);
    assert.equal(listed.json.tool, 'armor_list_jobs');
    assert.equal(listed.json.count, 2);
    assert.equal(listed.json.runningCount, 1);
    assert.equal(listed.json.finishedCount, 1);
    const quickJob = listed.json.jobs.find((job) => job.jobId === quick.json.jobId);
    assert.equal(quickJob.status, 'done');
    assert.equal(quickJob.tool, 'armor_scan_folder');
    assert.match(quickJob.endedAt, /^\d{4}-\d{2}-\d{2}T/);
    assert.equal(Object.hasOwn(quickJob, 'result'), false);

    const keep = await s.call('armor_cleanup_jobs', { olderThanMinutes: 60 });
    assert.equal(keep.isError, false, keep.text);
    assert.equal(keep.json.removedCount, 0);
    assert.equal(keep.json.remainingCount, 2);
    const badAge = await s.call('armor_cleanup_jobs', { olderThanMinutes: 1441 });
    assert.equal(badAge.isError, true);
    assert.match(badAge.text, /olderThanMinutes/);
    const cleaned = await s.call('armor_cleanup_jobs', {});
    assert.equal(cleaned.isError, false, cleaned.text);
    assert.equal(cleaned.json.removedCount, 1);
    assert.equal(cleaned.json.remainingCount, 1);
    assert.deepEqual(cleaned.json.removed, [quick.json.jobId]);
    const after = await s.call('armor_list_jobs', {});
    assert.equal(after.json.count, 1);
    assert.equal(after.json.runningCount, 1);

    const cancelled = await s.call('armor_cancel_job', { jobId: held.json.jobId });
    assert.equal(cancelled.isError, false, cancelled.text);
    const cleanedHeld = await s.call('armor_cleanup_jobs', {});
    assert.equal(cleanedHeld.isError, false, cleanedHeld.text);
    assert.equal(cleanedHeld.json.removedCount, 1);
    assert.equal(cleanedHeld.json.remainingCount, 0);
    assert.equal((await s.call('armor_list_jobs', {})).json.count, 0);
  } finally { await s.stop(); fs.rmSync(root, { recursive: true, force: true }); fs.rmSync(target, { recursive: true, force: true }); }
});

test('armor_cancel_job stops a running job and reports cancelled', async () => {
  const root = tempDir('armor-mcp-root-');
  const target = tempDir('armor-mcp-target-');
  fakeArmorRoot(root);
  fs.writeFileSync(path.join(target, '.hold'), 'hold');
  const s = startServer({ ARMOR_ROOT: root });
  try {
    const started = await s.call('armor_scan_folder', { folder: target, minutes: 1, cleanPasses: 1 });
    assert.equal(started.isError, false, started.text);
    const cancelled = await s.call('armor_cancel_job', { jobId: started.json.jobId });
    assert.equal(cancelled.isError, false, cancelled.text);
    assert.equal(cancelled.json.tool, 'armor_cancel_job');
    assert.equal(cancelled.json.status, 'failed');
    assert.equal(cancelled.json.cancelled, true);
    assert.match(cancelled.json.note, /Nothing is reported as clean/);
    const polled = await s.call('armor_scan_status', { jobId: started.json.jobId });
    assert.equal(polled.json.status, 'failed');
    assert.equal(polled.json.cancelled, true);
    assert.match(polled.json.error, /cancelled/);
    const again = await s.call('armor_cancel_job', { jobId: started.json.jobId });
    assert.equal(again.isError, true);
    assert.match(again.text, /not running/);
    assert.equal((await s.call('armor_cancel_job', {})).isError, true);
    assert.match((await s.call('armor_cancel_job', { jobId: 'nope' })).text, /No scan job/);
  } finally { await s.stop(); fs.rmSync(root, { recursive: true, force: true }); fs.rmSync(target, { recursive: true, force: true }); }
});

function fakeIntigriti() {
  const seen = [];
  const server = http.createServer((req, res) => {
    seen.push({ url: req.url, auth: req.headers.authorization || '', ua: req.headers['user-agent'] || '' });
    const send = (code, body) => { res.writeHead(code, { 'content-type': 'application/json' }); res.end(JSON.stringify(body)); };
    if (req.headers.authorization !== 'Bearer test-intigriti-key') return send(401, { message: 'unauthorized' });
    const u = new URL(req.url, 'http://127.0.0.1');
    const base = '/external/researcher/v1/programs';
    if (u.pathname === base) return send(200, {
      maxCount: 2,
      records: [
        { id: '11111111-1111-1111-1111-111111111111', handle: 'acme', name: 'Acme Shop', following: true, minBounty: { value: 100, currency: 'EUR' }, maxBounty: { value: 5000, currency: 'EUR' }, confidentialityLevel: { id: 1, value: 'Public' }, status: { id: 1, value: 'Open' }, type: { id: 1, value: 'Bug bounty' }, webLinks: { detail: 'https://example.test/acme' }, industry: 'Software' },
        { id: '22222222-2222-2222-2222-222222222222', handle: 'beta', name: 'Beta Bank', following: false, minBounty: { value: 50, currency: 'EUR' }, maxBounty: { value: 900, currency: 'EUR' }, confidentialityLevel: { id: 2, value: 'Private' }, status: { id: 1, value: 'Open' }, type: { id: 2, value: 'Hybrid' }, webLinks: { detail: 'https://example.test/beta' }, industry: 'Finance' },
      ],
    });
    if (u.pathname === `${base}/11111111-1111-1111-1111-111111111111`) return send(200, {
      id: '11111111-1111-1111-1111-111111111111', handle: 'acme', name: 'Acme Shop', following: true,
      confidentialityLevel: { id: 1, value: 'Public' }, status: { id: 1, value: 'Open' }, type: { id: 1, value: 'Bug bounty' }, industry: 'Software', webLinks: { detail: 'https://example.test/acme' },
      domains: { id: 'v1', createdAt: 1, content: [
        { id: 'd1', type: { id: 1, value: 'Web' }, endpoint: 'https://shop.acme.example', tier: { id: 1, value: 'Tier 1' }, description: 'Storefront', requiredSkills: [] },
        { id: 'd2', type: { id: 2, value: 'Source code' }, endpoint: 'https://github.com/acme/shop', tier: { id: 1, value: 'Tier 1' }, description: 'Web shop source repository', requiredSkills: [] },
        { id: 'd3', type: { id: 3, value: 'Out of scope' }, endpoint: 'https://github.com/acme/old', tier: { id: 1, value: 'Tier 1' }, description: 'Retired repo', requiredSkills: [] },
      ] },
      rulesOfEngagement: { id: 'r1', createdAt: 1, content: { description: 'Stay in scope. No automated scanning of production.', safeHarbour: true, testingRequirements: { intigritiMe: false, automatedTooling: null, userAgent: null, requestHeader: 'X-Intigriti-Username' } }, attachments: [] },
    });
    return send(404, { message: 'not found' });
  });
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve({ server, seen, port: server.address().port })));
}

test('intigriti tools read programs and scope with the researcher key and refuse unsafe clones', async () => {
  const ig = await fakeIntigriti();
  const base = `http://127.0.0.1:${ig.port}/external/researcher`;
  const noKey = startServer({ ARMOR_ROOT: REPO_ARMOR, INTIGRITI_API_KEY: '', INTIGRITI_TOKEN: '', INTIGRITI_API_BASE: base });
  try {
    const r = await noKey.call('intigriti_status', {});
    assert.equal(r.isError, true);
    assert.match(r.text, /INTIGRITI_API_KEY or INTIGRITI_TOKEN is not set/);
  } finally { await noKey.stop(); }
  const s = startServer({ ARMOR_ROOT: REPO_ARMOR, INTIGRITI_API_KEY: 'test-intigriti-key', INTIGRITI_API_BASE: base });
  try {
    const status = await s.call('intigriti_status', {});
    assert.equal(status.isError, false, status.text);
    assert.equal(status.json.ready, true);
    assert.equal(status.json.programCount, 2);
    const programs = await s.call('intigriti_programs', { query: 'acme' });
    assert.equal(programs.isError, false, programs.text);
    assert.equal(programs.json.count, 1);
    assert.equal(programs.json.programs[0].handle, 'acme');
    assert.equal(programs.json.programs[0].maxBounty.value, 5000);
    const scope = await s.call('intigriti_program_scope', { programId: '11111111-1111-1111-1111-111111111111' });
    assert.equal(scope.isError, false, scope.text);
    assert.equal(scope.json.scope.length, 3);
    assert.deepEqual(scope.json.sourceRepos, ['https://github.com/acme/shop']);
    assert.equal(scope.json.rules.safeHarbour, true);
    assert.match(scope.json.rules.description, /Stay in scope/);
    const repos = await s.call('intigriti_scope_repos', { programId: '11111111-1111-1111-1111-111111111111' });
    assert.equal(repos.isError, false, repos.text);
    assert.equal(repos.json.repoCount, 1);
    assert.equal(repos.json.repos[0].url, 'https://github.com/acme/shop');
    assert.equal(repos.json.repos[0].cloneable, true);
    assert.equal(repos.json.otherInScopeAssets, 1);
    const noConfirm = await s.call('intigriti_fetch_repo', { programId: '11111111-1111-1111-1111-111111111111', url: 'https://github.com/acme/shop' });
    assert.equal(noConfirm.isError, true);
    assert.match(noConfirm.text, /confirmed must be true/);
    const outside = await s.call('intigriti_fetch_repo', { programId: '11111111-1111-1111-1111-111111111111', url: 'https://github.com/acme/old', confirmed: true });
    assert.equal(outside.isError, true);
    assert.match(outside.text, /not in the in-scope assets/);
    const notHttps = await s.call('intigriti_fetch_repo', { programId: '11111111-1111-1111-1111-111111111111', url: 'http://github.com/acme/shop', confirmed: true });
    assert.equal(notHttps.isError, true);
    assert.match(notHttps.text, /https/);
    assert.ok(ig.seen.every((row) => row.auth === 'Bearer test-intigriti-key'));
    assert.ok(ig.seen.every((row) => !row.url.includes('test-intigriti-key')));
  } finally { await s.stop(); ig.server.close(); }
});

test('intigriti tools accept INTIGRITI_TOKEN as the key name', async () => {
  const ig = await fakeIntigriti();
  const base = `http://127.0.0.1:${ig.port}/external/researcher`;
  const s = startServer({ ARMOR_ROOT: REPO_ARMOR, INTIGRITI_TOKEN: 'test-intigriti-key', INTIGRITI_API_BASE: base });
  try {
    const status = await s.call('intigriti_status', {});
    assert.equal(status.isError, false, status.text);
    assert.equal(status.json.ready, true);
    assert.equal(status.json.programCount, 2);
    const armor = await s.call('armor_status', {});
    assert.equal(armor.isError, false, armor.text);
    assert.equal(armor.json.intigriti.keySet, true);
    assert.ok(ig.seen.length >= 1);
    assert.ok(ig.seen.every((row) => row.auth === 'Bearer test-intigriti-key'));
  } finally { await s.stop(); ig.server.close(); }
});

test('small-model tools use local Ollama with the 2B JEV pin when augment is absent', async () => {
  const seen = [];
  const server = http.createServer((req, res) => {
    let body = '';
    req.on('data', (chunk) => { body += chunk; });
    req.on('end', () => {
      seen.push({ url: req.url, body: JSON.parse(body) });
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ model: 'zefancai/open-jev-2b:merged-abliterated', response: '{"value": true, "confidence": 0.8, "reason": "test"}' }));
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const dir = tempDir('armor-mcp-ollama-');
  const file = path.join(dir, 'app.mjs');
  fs.writeFileSync(file, 'export function f(x) { return eval(x); }\n');
  const s = startServer({ ARMOR_ROOT: REPO_ARMOR, AUGMENT_BIN: '', PATH: '/nonexistent', ARMOR_OLLAMA_URL: `http://127.0.0.1:${server.address().port}` });
  try {
    const judge = await s.call('local_judge', { question: 'Is eval unsafe here?', type: 'bool' });
    assert.equal(judge.isError, false, judge.text);
    assert.equal(judge.json.parsed.value, true);
    assert.match(judge.json.model, /ollama zefancai\/open-jev-2b:merged-abliterated/);
    const review = await s.call('local_review_file', { file });
    assert.equal(review.isError, false, review.text);
    assert.match(review.json.model, /ollama/);
    assert.match(review.json.review, /confidence/);
    assert.equal(seen.length, 2);
    assert.ok(seen.every((row) => row.url === '/api/generate'));
    assert.ok(seen.every((row) => row.body.model === 'zefancai/open-jev-2b:merged-abliterated'));
    assert.equal(seen.every((row) => row.body.stream === false), true);
  } finally { await s.stop(); server.close(); fs.rmSync(dir, { recursive: true, force: true }); }
});

test('small-model tools explain a missing augment and never claim a clean result', async () => {
  const target = tempDir('armor-mcp-target-');
  const file = path.join(target, 'app.mjs');
  fs.writeFileSync(file, 'export const x = 1;\n');
  const s = startServer({ ARMOR_ROOT: REPO_ARMOR, AUGMENT_BIN: '', PATH: '/nonexistent' });
  try {
    const missing = await s.call('local_review_file', { file });
    assert.equal(missing.isError, true);
    assert.match(missing.text, /augment.*not found/i);
    const judge = await s.call('local_judge', { question: 'Is this real?', type: 'bool' });
    assert.equal(judge.isError, true);
    assert.match(judge.text, /AUGMENT_BIN/);
  } finally { await s.stop(); fs.rmSync(target, { recursive: true, force: true }); }
});
