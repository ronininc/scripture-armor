import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const SERVER = path.join(path.dirname(fileURLToPath(import.meta.url)), 'server.mjs');
const REPO_ARMOR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..', 'scripture-armor');

function tempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function fakeArmorRoot(root) {
  fs.writeFileSync(path.join(root, 'code-scan-loop.mjs'), `
    const args = process.argv.slice(2);
    if (args.includes('--record')) process.stderr.write(JSON.stringify(args));
    const target = args[0];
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

function startServer(env) {
  const child = spawn(process.execPath, [SERVER], { env: { ...process.env, ...env }, stdio: ['pipe', 'pipe', 'pipe'] });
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

test('initialize, ping and tools/list expose the five bug-hunt tools', async () => {
  const s = startServer({ ARMOR_ROOT: REPO_ARMOR });
  try {
    const init = await s.rpc('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '1' } });
    assert.equal(init.result.serverInfo.name, 'scripture-armor-bughunt');
    assert.deepEqual((await s.rpc('ping', {})).result, {});
    const list = await s.rpc('tools/list', {});
    assert.deepEqual(list.result.tools.map((t) => t.name).sort(), ['armor_review_file', 'armor_scan_folder', 'armor_status', 'local_judge', 'local_review_file']);
    const scan = list.result.tools.find((t) => t.name === 'armor_scan_folder');
    assert.deepEqual(scan.inputSchema.required, ['folder']);
    const unknown = await s.rpc('nope/method', {});
    assert.equal(unknown.error.code, -32601);
  } finally { await s.stop(); }
});

test('armor_status reports the repo armor files and missing augment clearly', async () => {
  const s = startServer({ ARMOR_ROOT: REPO_ARMOR, AUGMENT_BIN: '', PATH: '/nonexistent' });
  try {
    const status = await s.call('armor_status', {});
    assert.equal(status.isError, false);
    assert.equal(status.json.armor.findFlaws, true);
    assert.equal(status.json.armor.sealedReview, true);
    assert.equal(status.json.augment.path, null);
    assert.equal(status.json.augment.ready, false);
    assert.match(status.json.sandbox, process.platform === 'darwin' ? /Seatbelt/ : /namespaces/);
  } finally { await s.stop(); }
});

test('armor_scan_folder runs Find Flaws with bounded inputs and lists draft reports', async () => {
  const root = tempDir('armor-mcp-root-');
  const target = tempDir('armor-mcp-target-');
  const findingsDir = path.join(root, 'drafts');
  const s = startServer({ ARMOR_ROOT: root });
  try {
    fakeArmorRoot(root);
    // The fake writes nothing yet, so pre-create one draft to check listing.
    fs.mkdirSync(findingsDir, { recursive: true });
    fs.writeFileSync(path.join(findingsDir, 'index.md'), 'index\n');
    const r = await s.call('armor_scan_folder', { folder: target, minutes: 1, cleanPasses: 1, boxes: 2, findingsDir });
    assert.equal(r.isError, false, r.text);
    assert.equal(r.json.findings.length, 1);
    assert.equal(r.json.findings[0].cls, 'sql-injection');
    assert.equal(r.json.summary, '1 finding in 1 file.');
    assert.match(r.json.note, /never means/);
    assert.deepEqual(r.json.reportFiles, ['index.md']);
    assert.match(r.json.note, /never submits/);
    assert.match(r.json.target, /armor-mcp-target-/);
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
