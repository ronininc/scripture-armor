#!/usr/bin/env node
// Defensive checks for the re-scan findings (F1, F2, F3, F4, F6).
// Each check is a refusal or a detection: nothing here is an exploit.

import { execFile, spawn } from 'node:child_process';
import { promisify } from 'node:util';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { parseScriptureFile } from '../armor.mjs';

const exec = promisify(execFile);
import { licenseTestStore, licenseTestDaemon, licenseTestSealPermit } from './license-helper.mjs';
const HERE = path.dirname(new URL(import.meta.url).pathname);
const ROOT = path.resolve(HERE, '..');
const ARMOR = path.join(ROOT, 'armor.mjs');
const VAULTD = path.join(ROOT, 'vaultd.mjs');
const NODE = process.execPath;

const results = [];
function check(name, cond, detail = '') {
  results.push({ name, ok: !!cond, detail });
  console.log(`${cond ? 'PASS' : 'FAIL'}  ${name}${detail ? ` — ${detail}` : ''}`);
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function run(file, args) {
  try {
    const { stdout, stderr } = await exec(file, args, { maxBuffer: 32 * 1024 * 1024 });
    return { code: 0, stdout, stderr };
  } catch (e) {
    return { code: e.code ?? 1, stdout: e.stdout || '', stderr: e.stderr || '' };
  }
}
const armor = (args) => run(NODE, [ARMOR, ...args]);
const vaultd = (args) => run(NODE, [VAULTD, ...args]);

async function startDaemon(sockPath, outDir, idDir) {
  licenseTestStore(idDir); // test-only: throwaway TOTP + library membership
  const proc = spawn(NODE, [VAULTD, 'serve', '--identity-dir', idDir, '--socket', sockPath,
    '--out-dir', outDir, '--approval-window-ms', '30000'], { stdio: ['ignore', 'pipe', 'pipe'] });
  let stderr = '';
  proc.stderr.on('data', (d) => { stderr += d; });
  const args = ['--socket', sockPath, '--identity-dir', idDir];
  let up = false;
  for (let i = 0; i < 100 && !up; i++) {
    await sleep(100);
    if (fs.existsSync(sockPath)) {
      const st = await vaultd(['status', ...args]);
      up = st.code === 0 && st.stdout.includes('"ok":true');
    }
  }
  if (up) await licenseTestDaemon(sockPath, idDir);
  return { proc, args, up, stderr: () => stderr };
}
async function stopDaemon(handle) {
  if (!handle?.proc) return;
  const exited = new Promise((r) => handle.proc.on('exit', r));
  handle.proc.kill('SIGTERM');
  await Promise.race([exited, sleep(3000)]);
}
function readJson(p) {
  return JSON.parse(fs.readFileSync(p, 'utf8'));
}

async function main() {
  const watchdog = setTimeout(() => {
    console.error('TIMEOUT: rescan hardening suite exceeded 180 s');
    process.exit(2);
  }, 180_000);
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sa-rescan-'));
  const idA = path.join(tmp, 'id-a');
  const idB = path.join(tmp, 'id-b');
  const sock = path.join(tmp, 'vaultd.sock');
  const outDir = path.join(tmp, 'out');
  let daemon = null;

  try {
    const a = await armor(['identity', '--label', 'sender-a', '--identity-dir', idA]);
    licenseTestSealPermit(idA); // a licensed copy holds a seal permit
    const b = await armor(['identity', '--label', 'vault-b', '--identity-dir', idB]);
    licenseTestSealPermit(idB); // a licensed copy holds a seal permit
    check('identities created', a.code === 0 && b.code === 0);
    await armor(['trust', 'vault-b', b.stdout.trim(), '--identity-dir', idA]);
    await armor(['trust', 'sender-a', a.stdout.trim(), '--identity-dir', idB]);
    daemon = await startDaemon(sock, outDir, idB);
    check('daemon up', daemon.up);
    const sockArgs = daemon.args;

    // --- F1: two concurrent presentations, one return -------------------
    const racePath = path.join(tmp, 'race.txt');
    fs.writeFileSync(racePath, 'one-shot concurrent return\n');
    const wrapped = await armor(['wrap', racePath, '--to', 'vault-b', '--identity-dir', idA, '--register-socket', sock]);
    check('F1 package issued', wrapped.code === 0 && wrapped.stderr.includes('canary:'), wrapped.stderr.split('\n')[0] || '');
    const spawnUnwrap = (name) => {
      const child = spawn(NODE, [VAULTD, 'unwrap', `${racePath}.scripture`, name, ...sockArgs],
        { stdio: ['ignore', 'pipe', 'pipe'] });
      const state = { out: '', exited: false };
      child.stdout.on('data', (d) => { state.out += d; });
      child.on('exit', () => { state.exited = true; });
      return state;
    };
    const u1 = spawnUnwrap('race-a.bin');
    const u2 = spawnUnwrap('race-b.bin');
    const seen = new Set();
    for (let i = 0; i < 80 && !(u1.exited && u2.exited); i++) {
      const p = await vaultd(['pending', ...sockArgs]);
      try {
        const msg = JSON.parse(p.stdout.trim().split('\n').pop());
        for (const entry of msg.pending || []) {
          if (!seen.has(entry.id)) {
            seen.add(entry.id);
            await vaultd(['approve', '--id', entry.id, ...sockArgs]);
          }
        }
      } catch { /* daemon busy */ }
      await sleep(100);
    }
    const outputs = ['race-a.bin', 'race-b.bin'].filter((n) => fs.existsSync(path.join(outDir, n)));
    const unwrapped = [u1, u2].filter((s) => s.out.includes('"unwrapped"'));
    const refused = [u1, u2].filter((s) => /replay-claimed|replay-consumed|claim-not-held|unwrap-failed/.test(s.out));
    check('F1 concurrent presentation: exactly one unwrap succeeds',
      unwrapped.length === 1 && outputs.length === 1 && refused.length === 1,
      `unwrapped=${unwrapped.length} outputs=${outputs.length} refused=${refused.length}`);

    // --- F2: an entry added beside a valid registry is not adopted ------
    const regPath = path.join(idB, 'registry.json');
    const before = readJson(regPath);
    const realCanary = Object.keys(before.entries)[0];
    const forgedCanary = '00000000-0000-4000-8000-000000000099';
    const donor = before.entries[realCanary];
    before.entries[forgedCanary] = { ...donor, canary: forgedCanary, returned_at: null };
    delete before.entries[forgedCanary].claim;
    fs.writeFileSync(regPath, JSON.stringify(before, null, 2));
    const second = path.join(tmp, 'second.txt');
    fs.writeFileSync(second, 'second issuance\n');
    const w2 = await armor(['wrap', second, '--to', 'vault-b', '--identity-dir', idA, '--register-socket', sock]);
    const after = readJson(regPath);
    const secondCanary = (w2.stderr.match(/canary:\s+(\S+)/) || [])[1];
    check('F2 unauthenticated registry entry is not adopted on the next registration',
      w2.code === 0 && !after.entries[forgedCanary] && !!after.entries[realCanary] && !!after.entries[secondCanary]
      && typeof after.integrity === 'string',
      w2.stderr.split('\n').find((l) => l.includes('untrusted') || l.includes('registered')) || '');

    // --- F3: an outbox line without a MAC is not synced ------------------
    await stopDaemon(daemon); daemon = null;
    const planted = '00000000-0000-4000-8000-0000000000aa';
    const frame = parseScriptureFile(fs.readFileSync(`${racePath}.scripture`, 'utf8')).frame;
    const bare = {
      canary: planted, digest: frame.commit || frame.sha256, digest_kind: frame.commit ? 'commit' : 'sha256',
      recipient_seal_fp: frame.recipient_seal_fp, sender_sign_fp: frame.sender_sign_fp,
      expiry: null, issued_at: new Date().toISOString(), origin: 'egress',
    };
    fs.appendFileSync(path.join(idA, 'registry-outbox.jsonl'), JSON.stringify(bare) + '\n');
    const third = path.join(tmp, 'third.txt');
    fs.writeFileSync(third, 'third issuance while a bare outbox line is present\n');
    const w3 = await armor(['wrap', third, '--to', 'vault-b', '--identity-dir', idA, '--register-socket', sock]);
    daemon = await startDaemon(sock, outDir, idB);
    // The wrap above ran with the daemon down, so both the real issuance
    // and anything the queue accepted are flushed on the next contact.
    const flush = await armor(['register', `${third}.scripture`, '--socket', sock, '--identity-dir', idA]);
    const reg3 = readJson(path.join(idB, 'registry.json'));
    const quarantine = path.join(idA, 'registry-outbox.quarantine.jsonl');
    const qText = fs.existsSync(quarantine) ? fs.readFileSync(quarantine, 'utf8') : '';
    check('F3 outbox line without a MAC is quarantined and not registered',
      w3.code === 0 && flush.code === 0 && !reg3.entries[planted] && qText.includes(planted)
      && qText.includes('outbox-mac-invalid'),
      flush.stderr.split('\n')[0] || '');

    // --- F4: truncation of the live testimony is detectable --------------
    const healthy = await vaultd(['log-verify', '--identity-dir', idB]);
    check('F4 intact vaultd.log verifies', healthy.code === 0 && healthy.stdout.includes('log chain OK'),
      healthy.stdout.trim().split('\n').pop() || '');
    const logPath = path.join(idB, 'vaultd.log');
    fs.writeFileSync(logPath, '');
    const poke = await vaultd(['approve', ...daemon.args]);
    const brokenLog = fs.readFileSync(logPath, 'utf8');
    const broken = await vaultd(['log-verify', '--identity-dir', idB]);
    check('F4 truncating vaultd.log is recorded and log-verify fails',
      brokenLog.includes('"chain_break":"truncated"')
      && broken.code !== 0 && broken.stdout.includes('CHAIN BREAK'),
      broken.stdout.trim().split('\n').pop() || poke.stdout.trim().split('\n').pop() || '');

    // beacon.log: a prefix cut of an otherwise well-formed chain fails.
    const badPkg = path.join(tmp, 'bad-beacon.scripture');
    const srcLines = fs.readFileSync(`${third}.scripture`, 'utf8').split('\n');
    const firstGlyph = [...srcLines[2]][0];
    const replacement = firstGlyph === '\u{12000}' ? '\u{E000}' : '\u{12000}';
    srcLines[2] = replacement + [...srcLines[2]].slice(1).join('');
    fs.writeFileSync(badPkg, srcLines.join('\n'));
    await armor(['inspect', badPkg, '--identity-dir', idA]);
    await armor(['inspect', badPkg, '--identity-dir', idA]);
    const beaconPath = path.join(idA, 'beacon.log');
    const beaconLines = fs.readFileSync(beaconPath, 'utf8').split('\n').filter(Boolean);
    check('F4 beacon.log lines are sealed', beaconLines.length >= 2 && beaconLines.every((l) => l.includes('"mac"')));
    fs.writeFileSync(beaconPath, beaconLines.slice(1).join('\n') + '\n');
    const beaconVerify = await vaultd(['log-verify', '--identity-dir', idA]);
    check('F4 beacon.log prefix cut fails log-verify',
      beaconVerify.code !== 0 && beaconVerify.stdout.includes('beacon.log'),
      beaconVerify.stdout.trim().split('\n').pop() || '');

    // --- F6: unparseable registry is reported, not replaced silently -----
    await stopDaemon(daemon); daemon = null;
    const survivor = Object.keys(readJson(regPath).entries)[0];
    fs.writeFileSync(regPath, '{');
    daemon = await startDaemon(sock, outDir, idB);
    const fourth = path.join(tmp, 'fourth.txt');
    fs.writeFileSync(fourth, 'issuance after a corrupt registry\n');
    const w4 = await armor(['wrap', fourth, '--to', 'vault-b', '--identity-dir', idA, '--register-socket', sock]);
    const logText = fs.existsSync(logPath) ? fs.readFileSync(logPath, 'utf8') : '';
    const errText = daemon.stderr();
    const replaced = readJson(regPath);
    const aside = fs.readdirSync(idB).some((f) => f.startsWith('registry.json.corrupt-'));
    check('F6 corrupt registry.json is warned about and not loaded as history',
      daemon.up && w4.code === 0
      && (logText.includes('corrupt registry.json') || errText.includes('corrupt registry.json'))
      && (logText.includes('being replaced') || errText.includes('being replaced'))
      && !replaced.entries[survivor] && aside,
      errText.trim().split('\n').find((l) => l.includes('corrupt registry.json')) || '');
  } finally {
    await stopDaemon(daemon);
    clearTimeout(watchdog);
  }

  const failed = results.filter((r) => !r.ok);
  console.log(`\n${results.length - failed.length}/${results.length} checks passed`);
  if (failed.length) {
    console.log(`FAILED: ${failed.map((f) => f.name).join('; ')}`);
    process.exit(1);
  }
  console.log('ALL RESCAN HARDENING TESTS PASSED');
}

main().catch((e) => { console.error(e); process.exit(1); });
