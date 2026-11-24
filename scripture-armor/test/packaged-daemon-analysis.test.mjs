import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { stageStandaloneSources } from '../build-standalone.mjs';
import { createLoopbackClient } from './loopback-http.mjs';

const root = fileURLToPath(new URL('..', import.meta.url));
const fixture = 'export function greeting() {\n  return "Hello, Scripture Armor."\n}\n';

async function waitFor(read) {
  for (let i = 0; i < 100; i++) {
    const value = read();
    if (value) return value;
    await delay(30);
  }
  throw Error('Timed out waiting for the daemon receipt');
}
function connect(socket, request, onMessage) {
  const connection = net.createConnection(socket);
  let pending = '';
  connection.on('connect', () => connection.write(JSON.stringify(request) + '\n'));
  connection.on('data', chunk => {
    pending += chunk;
    for (let newline; (newline = pending.indexOf('\n')) >= 0;) {
      const line = pending.slice(0, newline);
      pending = pending.slice(newline + 1);
      onMessage(JSON.parse(line));
    }
  });
  return connection;
}
function readJsonLines(file) {
  if (!fs.existsSync(file)) return [];
  return fs.readFileSync(file, 'utf8').split('\n').filter(Boolean).map(line => JSON.parse(line));
}

test('packaged airlock analysis shares the daemon verdict and run ID with the dashboard and exported report', {
  skip: process.platform !== 'darwin' && 'Requires macOS packaged acceptance',
  timeout: 20000,
}, async () => {
  const temp = fs.mkdtempSync('/private/tmp/sa-daemon-proof-');
  const app = process.env.ARMOR_REVIEW_APP;
  const bundle = app ? path.join(app, 'Contents', 'Resources', 'armor') : path.join(temp, 'bundle');
  const identityDir = path.join(temp, 'id');
  const socket = path.join(identityDir, 'vaultd.sock');
  const env = { ...process.env, HOME: temp, TMPDIR: temp };
  let daemon, dock, peer, negativeConnection, dashboard;
  try {
    if (!app) stageStandaloneSources(bundle, { reaDir: path.join(root, '..', 'lib') });
    const { createIdentity, sealPlaintext } = await import(pathToFileURL(path.join(bundle, 'armor.mjs')));
    const { createArmorDashboard } = await import(pathToFileURL(path.join(bundle, 'dashboard.mjs')));
    const { attachReviewControls } = await import(pathToFileURL(path.join(bundle, 'review-controls.mjs')));
    const identity = createIdentity(identityDir, 'Disposable packaged airlock');
    // Configure only the normal disposable owner profile. Issuances and testimony are written by the daemon.
    fs.writeFileSync(path.join(identityDir, 'policy.json'), JSON.stringify({ airlock: { profiles: { fixture: { classes: ['source'] } } } }));
    const vault = path.join(bundle, 'vaultd.mjs');
    daemon = spawn(process.execPath, [vault, 'serve', '--identity-dir', identityDir, '--socket', socket], { env, stdio: 'ignore' });
    await waitFor(() => fs.existsSync(socket));
    const dockMessages = [];
    dock = connect(socket, { cmd: 'dock-open', profile: 'fixture' }, message => dockMessages.push(message));
    const pending = await waitFor(() => dockMessages[0]);
    assert.equal(pending.state, 'pending-approval');
    execFileSync(process.execPath, [vault, 'approve', '--id', pending.id, '--identity-dir', identityDir, '--socket', socket], { env, timeout: 3000 });
    const opened = await waitFor(() => dockMessages[1]);
    assert.equal(opened.state, 'session-open');
    assert.ok(opened.socket.startsWith(temp + path.sep));

    const staged = process.env.ARMOR_REVIEW_FIXTURES;
    const bytes = staged ? fs.readFileSync(path.join(staged, 'greeting.js')) : Buffer.from(fixture);
    assert.equal(bytes.toString(), fixture);
    peer = net.createConnection(opened.socket);
    await new Promise((resolve, reject) => { peer.once('connect', resolve); peer.once('error', reject); });
    const frame = Buffer.alloc(4 + bytes.length);
    frame.writeUInt32BE(bytes.length);
    bytes.copy(frame, 4);
    peer.write(frame);

    const ledger = path.join(identityDir, 'airlock.jsonl');
    const record = await waitFor(() => readJsonLines(ledger).find(row => row.event === 'crossing' && row.dir === 'in'));
    assert.equal(record.session, opened.session);
    assert.equal(record.run, record.canary);
    assert.equal(record.verdict, 'pass');
    assert.equal(record.sha256, createHash('sha256').update(bytes).digest('hex'));

    const unissued = sealPlaintext(bytes, identity, identity);
    const unissuedFile = path.join(temp, 'unissued.scripture');
    fs.writeFileSync(unissuedFile, unissued.text, { mode: 0o600 });
    let rejected;
    negativeConnection = connect(socket, { cmd: 'verify-open', path: unissuedFile }, message => { rejected = message; });
    assert.equal((await waitFor(() => rejected)).error, 'beacon: never-issued');

    dashboard = createArmorDashboard({ identityDir });
    await new Promise(resolve => dashboard.listen(0, '127.0.0.1', resolve));
    const origin = 'http://127.0.0.1:' + dashboard.address().port;
    const local = createLoopbackClient(origin);
    const html = await (await local('/?native=1')).text();
    const token = JSON.parse(/const TOKEN=("[^"]+")/.exec(html)[1]);
    const headers = { origin, 'content-type': 'application/json', 'x-scripture-armor-token': token };
    const call = async (route, options) => {
      const r = await local(route, { ...options, headers });
      const result = await r.json();
      if (!r.ok) throw Error(result.error);
      return result;
    };
    const nodes = new Map();
    const q = selector => {
      if (!nodes.has(selector)) nodes.set(selector, { value: '', textContent: '', hidden: false });
      return nodes.get(selector);
    };
    const exports = [];
    const window = { webkit: { messageHandlers: { armorSaveFindingReport: { postMessage: data => exports.push(data) } } } };
    attachReviewControls({ q, window, location: { search: '?native=1' }, document: { addEventListener() {} }, call, refresh() {}, feedback() {} });
    const lookup = async run => {
      q('#daemonAnalysisRun').value = run;
      await q('#loadDaemonAnalysis').onclick();
      return q('#daemonAnalysisTerminal').textContent;
    };
    const terminal = await lookup(record.run);
    for (const value of [record.run, 'Verdict: ' + record.verdict, record.sha256, record.scan_digest]) assert.ok(terminal.includes(value));
    q('#exportDaemonAnalysis').onclick();
    assert.ok(exports[0].text.includes(terminal));
    assert.equal(await lookup(unissued.frame.canary), 'No daemon analysis receipt for that run ID.');
    assert.equal(q('#exportDaemonAnalysis').hidden, true);
    q('#exportDaemonAnalysis').onclick();
    assert.equal(exports.length, 1);
    assert.equal(readJsonLines(ledger).some(row => row.run === unissued.frame.canary), false);
    if (process.env.ARMOR_DAEMON_RECEIPT) {
      fs.writeFileSync(process.env.ARMOR_DAEMON_RECEIPT, JSON.stringify({ record, terminal, report: exports[0].text,
        negative: { canary: unissued.frame.canary, reply: rejected.error, reportExported: false } }, null, 2) + '\n', { flag: 'wx' });
    }
  } finally {
    peer?.destroy();
    dock?.destroy();
    negativeConnection?.destroy();
    if (dashboard?.listening) await new Promise(resolve => dashboard.close(resolve));
    if (daemon && daemon.exitCode === null) {
      const stopped = new Promise(resolve => daemon.once('exit', resolve));
      daemon.kill();
      await stopped;
    }
    fs.rmSync(temp, { recursive: true, force: true });
  }
});
