#!/usr/bin/env node
// run-tests-license.mjs — commercial license gate (license.mjs + vaultd hook).
// Cases: free individual (no friction), commercial blocked (ban + refuse),
// commercial with valid seat key (allowed). Zero-dependency.

import { spawn, execFile } from 'node:child_process';
import { promisify } from 'node:util';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import net from 'node:net';
import {
  detectCommercialUse, verifySeatKey, evaluateLicense, licenseGate,
  LICENSE_AUTHORITY_PUB_X, SEAT_PRICE_USD, clearBan, readBan,
} from '../license.mjs';

const exec = promisify(execFile);
const HERE = path.dirname(new URL(import.meta.url).pathname);
const ROOT = path.resolve(HERE, '..');
const VAULTD = path.join(ROOT, 'vaultd.mjs');
const ARMOR = path.join(ROOT, 'armor.mjs');
const NODE = process.execPath;

const results = [];
function check(name, cond, detail = '') {
  results.push({ name, ok: !!cond, detail });
  console.log(`${cond ? 'PASS' : 'FAIL'}  ${name}${detail ? ` — ${detail}` : ''}`);
}

function mintSeat({ privD, pubX, org = 'Acme Corp', seats = 1, expires_at = null } = {}) {
  const priv = crypto.createPrivateKey({
    key: { kty: 'OKP', crv: 'Ed25519', x: pubX, d: privD },
    format: 'jwk',
  });
  const seat = {
    v: 1,
    seat_id: crypto.randomBytes(16).toString('hex'),
    seats,
    org,
    issued_at: new Date().toISOString(),
    expires_at,
    price_usd_per_seat: SEAT_PRICE_USD,
    issuer: 'Ronin Inc',
  };
  const body = Buffer.from(JSON.stringify(seat), 'utf8');
  const sig = crypto.sign(null, body, priv).toString('base64url');
  return Buffer.from(JSON.stringify({ seat, sig }), 'utf8').toString('base64url');
}

async function rpc(socketPath, obj) {
  return new Promise((resolve, reject) => {
    const conn = net.createConnection(socketPath);
    let buf = '';
    conn.on('connect', () => conn.write(JSON.stringify(obj) + '\n'));
    conn.on('data', (chunk) => {
      buf += chunk.toString('utf8');
      if (buf.includes('\n')) {
        conn.end();
        try { resolve(JSON.parse(buf.split('\n')[0])); }
        catch (e) { reject(e); }
      }
    });
    conn.on('error', reject);
    setTimeout(() => reject(new Error('rpc timeout')), 10000);
  });
}

async function startDaemon(idDir) {
  const sock = path.join(idDir, 'vaultd.sock');
  const proc = spawn(NODE, [VAULTD, 'serve', '--identity-dir', idDir, '--socket', sock], {
    stdio: ['ignore', 'pipe', 'pipe'],
    env: { ...process.env, SCRIPTURE_COMMERCIAL: '', CI: '', GITHUB_ACTIONS: '' },
  });
  let err = '';
  proc.stderr.on('data', (d) => { err += d.toString('utf8'); });
  // wait for socket
  for (let i = 0; i < 50; i++) {
    if (fs.existsSync(sock)) {
      await new Promise((r) => setTimeout(r, 80));
      return { proc, sock, err: () => err };
    }
    await new Promise((r) => setTimeout(r, 50));
  }
  proc.kill('SIGTERM');
  throw new Error('daemon did not start: ' + err);
}

async function makeIdentity(dir, label = 'personal-copy') {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  await exec(NODE, [ARMOR, 'identity', '--identity-dir', dir, '--label', label]);
}

async function main() {
  // --- Unit: free individual
  {
    const d = detectCommercialUse({
      storeDir: null,
      identityLabel: 'home-laptop',
      env: { CI: '', GITHUB_ACTIONS: '', SCRIPTURE_COMMERCIAL: '' },
    });
    check('free-individual: not commercial', d.commercial === false, JSON.stringify(d.signals));
    check('free-individual: licenseGate allows unwrap', licenseGate('unwrap', { banned: false }) === null);
  }

  // --- Unit: hard signals
  {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sa-lic-pol-'));
    fs.writeFileSync(path.join(tmp, 'policy.json'), JSON.stringify({
      license: { commercial: true, org: 'Evil Corp', email: 'sec@evilcorp.example' },
    }));
    const d = detectCommercialUse({ storeDir: tmp, identityLabel: 'x', env: {} });
    check('commercial-signals: detected', d.commercial === true);
    check('commercial-signals: has explicit', d.signals.some((s) => s.includes('explicit')));
    check('commercial-signals: has org', d.signals.some((s) => s.startsWith('org-name:')));
    check('commercial-signals: has non-free-mail', d.signals.some((s) => s.startsWith('non-free-mail:')));
    fs.rmSync(tmp, { recursive: true, force: true });
  }

  // Soft CI alone must NOT ban individuals
  {
    const d = detectCommercialUse({
      storeDir: null,
      identityLabel: 'me',
      env: { CI: 'true', GITHUB_ACTIONS: 'true' },
    });
    check('soft-ci-alone: not commercial', d.commercial === false, JSON.stringify(d.signals));
    check('soft-ci-alone: soft reported', (d.soft || []).length > 0);
  }

  // --- Unit: seat verify with authority key + ephemeral wrong key
  {
    // Use the published authority keypair's public half; mint with the
    // matching private held only for this test via env (not in repo).
    // For hermetic tests we generate an ephemeral pair and override pubX.
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    const pub = publicKey.export({ format: 'jwk' });
    const priv = privateKey.export({ format: 'jwk' });
    const key = mintSeat({ privD: priv.d, pubX: pub.x, org: 'Test Co' });
    const good = verifySeatKey(key, { pubX: pub.x });
    check('seat-verify: valid key ok', good.ok === true, good.error || good.seat?.seat_id);
    const bad = verifySeatKey(key, { pubX: LICENSE_AUTHORITY_PUB_X });
    check('seat-verify: wrong authority rejects', bad.ok === false);
    const gate = licenseGate('unwrap', { banned: true, signals: ['explicit-commercial-declaration'] });
    check('licenseGate blocks unwrap when banned', typeof gate === 'string' && gate.includes('license-banned'));
    check('licenseGate allows status when banned', licenseGate('status', { banned: true }) === null);
  }

  // --- evaluateLicense: free / banned / seated
  {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    const pub = publicKey.export({ format: 'jwk' });
    const priv = privateKey.export({ format: 'jwk' });

    const freeDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sa-lic-free-'));
    fs.chmodSync(freeDir, 0o700);
    const free = evaluateLicense({ storeDir: freeDir, identityLabel: 'solo', env: {}, pubX: pub.x });
    check('evaluate free: not banned', free.banned === false && free.commercial_detected === false);
    check('evaluate free: no ban file', !readBan(freeDir));

    const banDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sa-lic-ban-'));
    fs.chmodSync(banDir, 0o700);
    fs.writeFileSync(path.join(banDir, 'policy.json'), JSON.stringify({
      license: { org: 'Ban Me Inc', commercial: true },
    }));
    const banned = evaluateLicense({ storeDir: banDir, identityLabel: 'Ban Me Inc', env: {}, pubX: pub.x });
    check('evaluate commercial-no-seat: banned', banned.banned === true);
    check('evaluate commercial-no-seat: ban file written', !!(readBan(banDir) || {}).banned);
    check('evaluate commercial-no-seat: points to contact', (banned.note || '').includes('ronininc.org/contact'));

    const okDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sa-lic-ok-'));
    fs.chmodSync(okDir, 0o700);
    const seatKey = mintSeat({ privD: priv.d, pubX: pub.x, org: 'Paid Co' });
    fs.writeFileSync(path.join(okDir, 'policy.json'), JSON.stringify({
      license: { org: 'Paid Co', commercial: true, seat_key: seatKey },
    }));
    const seated = evaluateLicense({ storeDir: okDir, identityLabel: 'Paid Co', env: {}, pubX: pub.x });
    check('evaluate commercial-with-seat: not banned', seated.banned === false && seated.seat_valid === true);
    check('evaluate commercial-with-seat: seat org', seated.seat?.org === 'Paid Co');

    // Paying clears a prior ban
    fs.writeFileSync(path.join(banDir, 'policy.json'), JSON.stringify({
      license: { org: 'Ban Me Inc', commercial: true, seat_key: seatKey },
    }));
    const cleared = evaluateLicense({ storeDir: banDir, identityLabel: 'Ban Me Inc', env: {}, pubX: pub.x });
    check('evaluate seat clears ban', cleared.banned === false && !readBan(banDir));

    fs.rmSync(freeDir, { recursive: true, force: true });
    fs.rmSync(banDir, { recursive: true, force: true });
    fs.rmSync(okDir, { recursive: true, force: true });
  }

  // --- Daemon integration with the REAL authority public key
  // Mint with the real authority private (from env or skip integration if absent).
  // Hermetic path: temporarily we cannot mint real seats without the private
  // key. Daemon tests cover free path + ban path (org label / policy) without
  // needing a valid real seat. Seat-valid path is covered above with pubX override.
  {
    const freeDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sa-lic-dfree-'));
    await makeIdentity(freeDir, 'home-box');
    const freeD = await startDaemon(freeDir);
    try {
      const st = await rpc(freeD.sock, { cmd: 'status' });
      check('daemon free: status ok', st.ok === true && st.license_banned !== true, JSON.stringify({ banned: st.license_banned }));
      const ls = await rpc(freeD.sock, { cmd: 'license-status' });
      check('daemon free: license-status noncommercial', ls.ok && ls.commercial_detected === false && ls.banned === false);
    } finally {
      freeD.proc.kill('SIGTERM');
      fs.rmSync(freeDir, { recursive: true, force: true });
    }
  }

  {
    const banDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sa-lic-dban-'));
    await makeIdentity(banDir, 'Acme Corp'); // org-looking label = hard signal
    fs.writeFileSync(path.join(banDir, 'policy.json'), JSON.stringify({
      license: { commercial: true, org: 'Acme Corp', email: 'ops@acme.example' },
    }));
    const banD = await startDaemon(banDir);
    try {
      // stderr should mention LICENSE BAN
      await new Promise((r) => setTimeout(r, 100));
      const st = await rpc(banD.sock, { cmd: 'status' });
      check('daemon banned: status still answers', st.ok === true);
      check('daemon banned: license_banned flag', st.license_banned === true);
      const un = await rpc(banD.sock, { cmd: 'unwrap', path: '/tmp/nope.scripture' });
      check('daemon banned: unwrap refused', un.ok === false && String(un.error || '').includes('license-banned'), un.error);
      check('daemon banned: contact in refusal', String(un.contact || '').includes('ronininc.org'));
      check('daemon banned: ban file on disk', !!(readBan(banDir) || {}).banned);
      const ls = await rpc(banD.sock, { cmd: 'license-status' });
      check('daemon banned: license-status shows signals', ls.banned === true && (ls.signals || []).length > 0);
    } finally {
      banD.proc.kill('SIGTERM');
      fs.rmSync(banDir, { recursive: true, force: true });
    }
  }

  // Commercial + valid REAL authority seat when RONIN_LICENSE_PRIV_D is set.
  // Hermetic unit tests above already cover the seated path with an ephemeral
  // authority key; this block exercises the published LICENSE_AUTHORITY_PUB_X.
  {
    const privD = process.env.RONIN_LICENSE_PRIV_D || '';
    if (!privD) {
      check('daemon seated (real authority): SKIPPED (set RONIN_LICENSE_PRIV_D to enable)', true, 'ephemeral seat path already covered');
    } else {
      await runSeatedDaemon(privD);
    }
  }

  async function runSeatedDaemon(privD) {
    const okDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sa-lic-dok-'));
    await makeIdentity(okDir, 'Paid Corp');
    const seatKey = mintSeat({
      privD,
      pubX: LICENSE_AUTHORITY_PUB_X,
      org: 'Paid Corp',
    });
    fs.writeFileSync(path.join(okDir, 'policy.json'), JSON.stringify({
      license: { commercial: true, org: 'Paid Corp', seat_key: seatKey },
    }));
    const okD = await startDaemon(okDir);
    try {
      const st = await rpc(okD.sock, { cmd: 'status' });
      check('daemon seated: not banned', st.ok === true && st.license_banned !== true);
      const ls = await rpc(okD.sock, { cmd: 'license-status' });
      check('daemon seated: seat_valid', ls.seat_valid === true && ls.banned === false, JSON.stringify(ls.seat));
      // unwrap still fails on missing file, but NOT with license-banned
      const un = await rpc(okD.sock, { cmd: 'unwrap', path: '/tmp/nope.scripture' });
      check('daemon seated: unwrap not license-banned', !String(un.error || '').includes('license-banned'), un.error);
    } finally {
      okD.proc.kill('SIGTERM');
      fs.rmSync(okDir, { recursive: true, force: true });
    }
  }

  const failed = results.filter((r) => !r.ok);
  console.log(`\n${results.length - failed.length}/${results.length} passed`);
  if (failed.length) {
    for (const f of failed) console.log(`FAIL detail: ${f.name} — ${f.detail}`);
    process.exit(1);
  }
}

main().catch((e) => { console.error(e); process.exit(1); });
