#!/usr/bin/env node
// macOS smoke test for the Scripture Armor bug-hunt MCP server.
// Runs the full flow on a synthetic local fixture:
//   find flaws + Gitleaks -> locked drafts -> proof -> dry-run unlock ->
//   batch unlock -> audit view -> batch export -> CSV summary -> optional relock.
// Usage: node tools/armor-bughunt-mcp/macos-smoke.mjs [--keep] [--with-relock]
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const SERVER = path.join(HERE, 'server.mjs');
const KEEP = process.argv.includes('--keep');
const WITH_RELOCK = process.argv.includes('--with-relock');
const TIMEOUT_SECONDS = Number(process.env.ARMOR_SMOKE_TIMEOUT_SECONDS) > 0 ? Number(process.env.ARMOR_SMOKE_TIMEOUT_SECONDS) : 180;

if (process.platform !== 'darwin') {
  console.error('macos-smoke: run this script on macOS. It needs Armor sealed sandboxes and the macOS Gitleaks binary.');
  process.exit(1);
}

function delay(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function startServer() {
  const child = spawn(process.execPath, [SERVER], { env: process.env, stdio: ['pipe', 'pipe', 'pipe'] });
  let buffer = '';
  let nextId = 1;
  const pending = new Map();
  let stderr = '';
  child.stderr.setEncoding('utf8');
  child.stderr.on('data', (chunk) => { stderr += chunk; if (stderr.length > 20000) stderr = stderr.slice(-20000); });
  child.stdout.setEncoding('utf8');
  child.stdout.on('data', (chunk) => {
    buffer += chunk;
    let cut;
    while ((cut = buffer.indexOf('\n')) >= 0) {
      const line = buffer.slice(0, cut).trim();
      buffer = buffer.slice(cut + 1);
      if (!line) continue;
      let msg;
      try { msg = JSON.parse(line); } catch { continue; }
      const waiter = pending.get(msg.id);
      if (waiter) { pending.delete(msg.id); waiter(msg); }
    }
  });
  child.on('error', (error) => {
    for (const waiter of pending.values()) waiter({ error: { message: error.message } });
    pending.clear();
  });
  const rpc = (method, params) => new Promise((resolve, reject) => {
    const id = nextId++;
    pending.set(id, resolve);
    child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id, method, params })}\n`);
    const timer = setTimeout(() => { if (pending.delete(id)) reject(new Error(`No reply to ${method}`)); }, 30000);
    timer.unref?.();
  });
  const call = async (name, args = {}) => {
    const reply = await rpc('tools/call', { name, arguments: args });
    if (reply.error) throw new Error(`${name}: ${reply.error.message}`);
    const text = reply.result?.content?.[0]?.text ?? '';
    if (reply.result?.isError) throw new Error(`${name}: ${text}`);
    try { return JSON.parse(text); } catch { throw new Error(`${name}: reply was not JSON: ${text.slice(0, 300)}`); }
  };
  const stop = () => new Promise((resolve) => {
    if (child.exitCode !== null || child.signalCode !== null) { resolve(); return; }
    child.once('close', resolve);
    child.stdin.end();
    setTimeout(() => {
      if (child.exitCode === null && child.signalCode === null) child.kill('SIGTERM');
    }, 2000).unref?.();
  });
  return { rpc, call, stop, stderr: () => stderr };
}

function randomAlnum(length) {
  const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
  const bytes = crypto.randomBytes(length);
  let out = '';
  for (let i = 0; i < length; i += 1) out += chars[bytes[i] % chars.length];
  return out;
}

function makeFixture(root) {
  const target = path.join(root, 'sample-project');
  const drafts = path.join(root, 'drafts');
  fs.mkdirSync(path.join(target, 'src'), { recursive: true });
  fs.mkdirSync(drafts, { recursive: true });
  const fakeAws = `AKIA${crypto.randomBytes(16).toString('hex').toUpperCase()}`;
  const fakeGithub = `ghp_${randomAlnum(36)}`;
  const fakeStripe = `sk_live_${randomAlnum(24)}`;
  const fakePem = `-----BEGIN RSA PRIVATE KEY-----\n${crypto.randomBytes(48).toString('base64')}\n${crypto.randomBytes(48).toString('base64')}\n-----END RSA PRIVATE KEY-----\n`;
  fs.writeFileSync(path.join(target, 'secrets.env'), `AWS_ACCESS_KEY_ID=${fakeAws}\nGITHUB_TOKEN=${fakeGithub}\nSTRIPE_KEY=${fakeStripe}\n`);
  fs.writeFileSync(path.join(target, 'src', 'key.pem'), fakePem);
  fs.writeFileSync(path.join(target, 'src', 'app.js'), 'export function findUser(db, name) {\n  const sql = "SELECT * FROM users WHERE name = \'" + name + "\'";\n  return db.query(sql);\n}\n');
  return { target, drafts };
}

async function waitForJob(server, jobId) {
  const deadline = Date.now() + TIMEOUT_SECONDS * 1000;
  let lastProgress = '';
  for (;;) {
    const status = await server.call('armor_scan_status', { jobId });
    if (status.status !== 'running') return status;
    if (status.progress && status.progress !== lastProgress) {
      lastProgress = status.progress;
      console.log(`macos-smoke: scan progress: ${lastProgress}`);
    }
    if (Date.now() >= deadline) throw new Error(`Scan job ${jobId} did not finish within ${TIMEOUT_SECONDS} seconds.`);
    await delay(1000);
  }
}

async function main() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-macos-smoke-'));
  console.log(`macos-smoke: temp folder ${root}`);
  const server = startServer();
  let passed = false;
  try {
    await server.rpc('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'macos-smoke', version: '1' } });

    console.log('macos-smoke: checking armor_status');
    const status = await server.call('armor_status', {});
    if (status.platform !== 'darwin') throw new Error(`armor_status reports platform ${status.platform}, not darwin.`);
    if (!status.armor?.findFlaws || !status.armor?.sealedReview) {
      throw new Error('Armor is not ready. Clone scripture-armor or set ARMOR_ROOT to the Armor folder, then run armor_status again.');
    }
    if (!status.gitleaks?.ready) {
      throw new Error('Gitleaks is not ready. Run node tools/blackhat-gitleaks/build-macos.mjs on this Mac, or set GITLEAKS_BIN and GITLEAKS_CONFIG_FILE, then run armor_status again.');
    }
    console.log(`macos-smoke: sandbox ${status.sandbox}; Gitleaks ${status.gitleaks.path}`);

    const { target, drafts } = makeFixture(root);
    console.log('macos-smoke: starting Find Flaws and Gitleaks job');
    const started = await server.call('armor_bughunt_folder', { folder: target, minutes: 1, cleanPasses: 1, timeoutSeconds: 60 });
    const done = await waitForJob(server, started.jobId);
    if (done.status !== 'done') throw new Error(`Bug-hunt job failed: ${done.error || done.status}`);
    const findFlawsFindings = done.result?.findFlaws?.findings || [];
    const gitleaksFindings = done.result?.gitleaks?.findings || [];
    console.log(`macos-smoke: Find Flaws findings ${findFlawsFindings.length}; Gitleaks findings ${gitleaksFindings.length}`);
    if (!gitleaksFindings.length) throw new Error('The synthetic fixture did not trigger Gitleaks. Check the Gitleaks binary and trusted config.');

    const made = await server.call('local_gitleaks_draft_reports', { findings: gitleaksFindings, findingsDir: drafts, confirmed: true });
    if (!Array.isArray(made.reports) || !made.reports.length) throw new Error('draft_reports returned no locked drafts.');
    console.log(`macos-smoke: wrote ${made.reports.length} locked draft report(s)`);

    const reportFile = path.join(drafts, made.reports[0].json);
    const report = JSON.parse(fs.readFileSync(reportFile, 'utf8'));
    report.proof = {
      reproduced: true,
      understood: true,
      steps: ['Open the synthetic sample file as read only.', 'Read the marked line in the local smoke folder.'],
      observed: 'The synthetic fixture file in the local smoke folder contains a fake credential pattern at the reported line.',
      impact: 'This is a synthetic local test fixture, so no real user data or service is at risk.',
    };
    fs.writeFileSync(reportFile, `${JSON.stringify(report, null, 2)}\n`);

    const checked = await server.call('local_gitleaks_draft_unlock_check', { file: reportFile });
    if (!checked.readyToUnlock) throw new Error(`Proof check failed: ${(checked.missing || []).join(' ')}`);
    const dry = await server.call('local_gitleaks_draft_unlock_batch', { findingsDir: drafts, confirmed: true, dryRun: true });
    if (dry.dryRun !== true || dry.unlockedCount !== 0 || dry.wouldUnlockCount < 1) throw new Error('Dry-run batch unlock returned an unexpected result.');
    const beforeAudit = await server.call('local_gitleaks_draft_audit', { findingsDir: drafts });
    if (beforeAudit.exists || beforeAudit.count !== 0) throw new Error('Dry run changed the audit log.');
    console.log(`macos-smoke: dry run would unlock ${dry.wouldUnlockCount} draft(s); no files changed`);

    const unlocked = await server.call('local_gitleaks_draft_unlock_batch', { findingsDir: drafts, confirmed: true });
    if (unlocked.unlockedCount < 1) {
      throw new Error(`Batch unlock did not unlock the ready draft${unlocked.errors?.length ? `: ${unlocked.errors.map((item) => item.error).join(' ')}` : '.'}`);
    }
    const audit = await server.call('local_gitleaks_draft_audit', { findingsDir: drafts });
    if (!audit.exists || audit.count < 1) throw new Error('Audit log has no unlock line after batch unlock.');
    console.log(`macos-smoke: unlocked ${unlocked.unlockedCount} draft(s); audit lines ${audit.count}`);

    const exported = await server.call('local_gitleaks_draft_export_batch', { findingsDir: drafts, format: 'hackerone' });
    if (exported.exportedCount < 1) {
      throw new Error(`Batch export exported nothing${exported.errors?.length ? `: ${exported.errors.map((item) => item.error).join(' ')}` : '.'}`);
    }
    if (!fs.existsSync(exported.summaryFile)) throw new Error('export-index.csv was not written.');
    for (const item of exported.exported) {
      if (!fs.existsSync(item.output)) throw new Error(`Missing export file: ${item.output}`);
    }
    console.log(`macos-smoke: exported ${exported.exportedCount} report(s); summary ${exported.summaryFile}`);
    if (WITH_RELOCK) {
      console.log('macos-smoke: relocking with batch relock');
      const relocked = await server.call('local_gitleaks_draft_relock_batch', { findingsDir: drafts, confirmed: true });
      if (!(relocked.relockedCount >= 1)) {
        throw new Error(`Batch relock did not relock a draft${relocked.errors?.length ? `: ${relocked.errors.map((item) => item.error).join(' ')}` : '.'}`);
      }
      const relockAudit = await server.call('local_gitleaks_draft_audit', { findingsDir: drafts });
      if ((relockAudit.counts?.relock ?? 0) < 1) throw new Error('Audit log has no relock line after batch relock.');
      const relockedReport = JSON.parse(fs.readFileSync(reportFile, 'utf8'));
      if (relockedReport.status !== 'locked' || relockedReport.locked !== true) throw new Error('Draft is not locked after batch relock.');
      console.log(`macos-smoke: relocked ${relocked.relockedCount} draft(s); audit relock lines ${relockAudit.counts.relock}`);
    }
    console.log('MACOS SMOKE TEST PASSED');
    passed = true;
  } finally {
    try { await server.stop(); } catch { /* already stopped */ }
    if (!passed) {
      console.error(`macos-smoke: failed; artifacts kept at ${root}`);
      if (server.stderr()) console.error(`macos-smoke: server stderr:\n${server.stderr()}`);
    } else if (KEEP) {
      console.log(`macos-smoke: artifacts kept at ${root}`);
    } else {
      fs.rmSync(root, { recursive: true, force: true });
    }
  }
}

main().catch((error) => {
  console.error(`macos-smoke: FAILED: ${error?.message || error}`);
  process.exitCode = 1;
});
