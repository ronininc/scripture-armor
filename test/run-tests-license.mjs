#!/usr/bin/env node
// run-tests-license.mjs — 2FA + seat-hash allowlist + pending-payment + circumvention bans.

import { spawn, execFile } from 'node:child_process';
import { promisify } from 'node:util';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import net from 'node:net';
import http from 'node:http';
import {
  detectCommercialUse, verifySeatKey, evaluateLicense, licenseGate,
  LICENSE_AUTHORITY_PUB_X, SEAT_PRICE_USD, clearBan, readBan,
  enrollTotp, verifyTotp, totpCode,
  registerSeatHash, hashSeatKey, seatHashPrefix, checkLicenseIntegrity,
  loadSeatRegistry, noteUnpaidProtectedAttempt, TOTP_FAIL_BAN_THRESHOLD,
  UNPAID_OP_BAN_THRESHOLD, postDiscordLicenseEvent, clearTotpSession,
  BUY_SEAT_HINT, authPath,
  registerLibraryMember, revokeLibraryMember, libraryMemberRegistered, hashLibraryToken,
  checkLibraryIntegrity, LIBRARY_CLAIM_BAN_THRESHOLD, JOIN_LIBRARY_HINT, libraryRegistryPath,
} from '../license.mjs';

// decryptSecret is not exported — use verify path instead. Remove bad import.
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

function mintSeat({ privD, pubX, org = 'Acme Corp', seats = 1 } = {}) {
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
    expires_at: null,
    price_usd_per_seat: SEAT_PRICE_USD,
    issuer: 'Ronin Inc',
  };
  const body = Buffer.from(JSON.stringify(seat), 'utf8');
  const sig = crypto.sign(null, body, priv).toString('base64url');
  return Buffer.from(JSON.stringify({ seat, sig }), 'utf8').toString('base64url');
}

function tmpDir(prefix) {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  fs.chmodSync(d, 0o700);
  return d;
}

function readAuthFile(dir) {
  try { return JSON.parse(fs.readFileSync(authPath(dir), 'utf8')); } catch { return null; }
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

function ownerToken(idDir) {
  // vaultd writes owner token beside owner socket under identity dir
  const candidates = [
    path.join(idDir, 'owner', 'owner.token'),
    path.join(idDir, 'owner.token'),
  ];
  // discover
  const walk = (d, depth = 0) => {
    if (depth > 3) return null;
    let ents;
    try { ents = fs.readdirSync(d); } catch { return null; }
    for (const e of ents) {
      const p = path.join(d, e);
      if (e.includes('token') && fs.statSync(p).isFile()) return fs.readFileSync(p, 'utf8').trim();
      if (fs.statSync(p).isDirectory()) {
        const f = walk(p, depth + 1);
        if (f) return f;
      }
    }
    return null;
  };
  for (const c of candidates) {
    if (fs.existsSync(c)) return fs.readFileSync(c, 'utf8').trim();
  }
  return walk(idDir);
}


function ownerChannel(idDir, requesterSock) {
  const ownerSock = path.join(path.dirname(requesterSock), 'owner', `${path.basename(requesterSock)}.owner`);
  const tokenFile = path.join(path.dirname(requesterSock), 'owner', `${path.basename(requesterSock)}.owner.token`);
  let token = null;
  try { token = fs.readFileSync(tokenFile, 'utf8').trim(); } catch {}
  return { ownerSock, token };
}

async function startDaemon(idDir) {
  const sock = path.join(idDir, 'vaultd.sock');
  const proc = spawn(NODE, [VAULTD, 'serve', '--identity-dir', idDir, '--socket', sock], {
    stdio: ['ignore', 'pipe', 'pipe'],
    env: { ...process.env, SCRIPTURE_COMMERCIAL: '', CI: '', GITHUB_ACTIONS: '', SCRIPTURE_DISCORD_WEBHOOK: '' },
  });
  let err = '';
  proc.stderr.on('data', (d) => { err += d.toString('utf8'); });
  for (let i = 0; i < 80; i++) {
    if (fs.existsSync(sock)) {
      await new Promise((r) => setTimeout(r, 100));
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
  // --- Unit: detection ---
  {
    const d = detectCommercialUse({
      storeDir: null, identityLabel: 'home-laptop',
      env: { CI: '', GITHUB_ACTIONS: '', SCRIPTURE_COMMERCIAL: '' },
    });
    check('detect free individual', d.commercial === false);
  }
  {
    const tmp = tmpDir('sa-lic-pol-');
    fs.writeFileSync(path.join(tmp, 'policy.json'), JSON.stringify({
      license: { commercial: true, org: 'Evil Corp', email: 'sec@evilcorp.example' },
    }));
    const d = detectCommercialUse({ storeDir: tmp, identityLabel: 'x', env: {} });
    check('detect commercial hard signals', d.commercial && d.hard.length >= 2);
    fs.rmSync(tmp, { recursive: true, force: true });
  }
  {
    const d = detectCommercialUse({
      storeDir: null, identityLabel: 'me', env: { CI: 'true', GITHUB_ACTIONS: 'true' },
    });
    check('soft CI alone not commercial', d.commercial === false && d.soft.length > 0);
  }

  // --- TOTP ---
  {
    const dir = tmpDir('sa-lic-totp-');
    const { secret, otpauth } = enrollTotp(dir, { label: 'test' });
    check('totp enroll returns secret once', !!secret && otpauth.includes('otpauth://totp/'));
    check('totp auth file has ciphertext not plaintext', (() => {
      const a = readAuthFile(dir);
      return a?.totp?.secret_enc && !JSON.stringify(a).includes(secret);
    })());
    const code = totpCode(secret);
    const ok = verifyTotp(dir, code);
    check('totp verify success', ok.ok === true);
    check('totp session authed after verify', evaluateLicense({
      storeDir: dir, identityLabel: 'solo', env: {}, streamDiscord: false,
    }).totp_authed === true);

    clearTotpSession(dir);
    // failures toward ban
    let banned = false;
    for (let i = 0; i < TOTP_FAIL_BAN_THRESHOLD; i++) {
      const r = verifyTotp(dir, '000000');
      if (r.banned) banned = true;
    }
    check('totp fail threshold bans', banned === true && !!(readBan(dir) || {}).banned);
    fs.rmSync(dir, { recursive: true, force: true });
  }

  // --- Seat verify + hash registry ---
  {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    const pub = publicKey.export({ format: 'jwk' });
    const priv = privateKey.export({ format: 'jwk' });
    const key = mintSeat({ privD: priv.d, pubX: pub.x, org: 'Test Co' });
    check('seat signature ok', verifySeatKey(key, { pubX: pub.x }).ok);
    check('seat wrong authority rejects', !verifySeatKey(key, { pubX: LICENSE_AUTHORITY_PUB_X }).ok);

    const dir = tmpDir('sa-lic-reg-');
    enrollTotp(dir);
    // auth so integrity wrap key exists
    const reg = registerSeatHash(dir, key);
    check('register seat hash (not key)', !!reg.hash && reg.hash === hashSeatKey(key));
    const raw = fs.readFileSync(path.join(dir, 'seat-registry.json'), 'utf8');
    check('registry file has no raw seat key', !raw.includes(key));
    check('integrity seals registry', checkLicenseIntegrity(dir).ok === true);
    fs.rmSync(dir, { recursive: true, force: true });
  }

  // --- evaluateLicense states ---
  {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    const pub = publicKey.export({ format: 'jwk' });
    const priv = privateKey.export({ format: 'jwk' });

    // Individual: needs 2FA then free
    const freeDir = tmpDir('sa-lic-free-');
    let st = evaluateLicense({ storeDir: freeDir, identityLabel: 'solo', env: {}, streamDiscord: false });
    check('evaluate needs enroll before free', st.state === 'needs-2fa-enroll');
    const { secret: freeSecret } = enrollTotp(freeDir);
    st = evaluateLicense({ storeDir: freeDir, identityLabel: 'solo', env: {}, streamDiscord: false });
    check('evaluate needs verify after enroll', st.state === 'needs-2fa');
    check('gate blocks unwrap before 2FA', typeof licenseGate('unwrap', st) === 'string');
    check('gate allows status before 2FA', licenseGate('status', st) === null);
    verifyTotp(freeDir, totpCode(freeSecret));
    // No library membership → pending-library, NOT free, NOT banned
    st = evaluateLicense({ storeDir: freeDir, identityLabel: 'solo', env: {}, streamDiscord: false });
    check('individual without library membership is pending-library', st.state === 'pending-library' && st.pending_library && !st.banned);
    check('pending-library note points to Discord library', (st.note || '').includes('Discord library') && JOIN_LIBRARY_HINT.includes('ronininc.org/contact'));
    check('pending-library gate blocks unwrap', typeof licenseGate('unwrap', st) === 'string' && licenseGate('unwrap', st).includes('pending-library'));
    check('pending-library gate allows status', licenseGate('status', st) === null);
    // Admit to library → free
    const libTok = 'lib-' + crypto.randomBytes(16).toString('hex');
    const lreg = registerLibraryMember(freeDir, libTok, { member_id: 'discord:123' });
    check('library registry stores hash not token', lreg.hash === hashLibraryToken(libTok)
      && !fs.readFileSync(libraryRegistryPath(freeDir), 'utf8').includes(libTok));
    check('library registry sealed', checkLibraryIntegrity(freeDir).ok === true && libraryMemberRegistered(freeDir, libTok));
    fs.writeFileSync(path.join(freeDir, 'library.token'), libTok, { mode: 0o600 });
    st = evaluateLicense({ storeDir: freeDir, identityLabel: 'solo', env: {}, streamDiscord: false });
    check('evaluate individual free after 2FA + library membership', st.state === 'noncommercial-free' && st.library_member && !st.banned);
    check('gate allows unwrap when free', licenseGate('unwrap', st) === null);
    st = evaluateLicense({ storeDir: freeDir, identityLabel: 'solo', env: { SCRIPTURE_LIBRARY_TOKEN: libTok }, streamDiscord: false });
    check('library token via env accepted', st.state === 'noncommercial-free');
    // Revoke → back to pending
    revokeLibraryMember(freeDir, libTok);
    fs.rmSync(path.join(freeDir, 'library.token'));
    st = evaluateLicense({ storeDir: freeDir, identityLabel: 'solo', env: {}, streamDiscord: false });
    check('revoked member falls back to pending-library', st.state === 'pending-library' && !st.banned);
    fs.rmSync(freeDir, { recursive: true, force: true });

    // Library tamper → ban
    {
      const tdir = tmpDir('sa-lic-libtamper-');
      const { secret: ts } = enrollTotp(tdir);
      verifyTotp(tdir, totpCode(ts));
      registerLibraryMember(tdir, 'real-member-token');
      const doc = JSON.parse(fs.readFileSync(libraryRegistryPath(tdir), 'utf8'));
      doc.members[hashLibraryToken('self-added-token')] = { added_at: null, member_id: null };
      fs.writeFileSync(libraryRegistryPath(tdir), JSON.stringify(doc));
      const t = evaluateLicense({ storeDir: tdir, identityLabel: 'solo', env: { SCRIPTURE_LIBRARY_TOKEN: 'self-added-token' }, streamDiscord: false });
      check('self-edited library registry bans (integrity)', t.banned && (t.ban?.reason || '').includes('library-registry'));
      fs.rmSync(tdir, { recursive: true, force: true });
    }

    // Repeated bogus library tokens → circumvention ban
    {
      const bdir = tmpDir('sa-lic-libbogus-');
      const { secret: bs } = enrollTotp(bdir);
      verifyTotp(bdir, totpCode(bs));
      registerLibraryMember(bdir, 'someone-else');
      let t;
      for (let i = 1; i < LIBRARY_CLAIM_BAN_THRESHOLD; i++) {
        t = evaluateLicense({ storeDir: bdir, identityLabel: 'solo', env: { SCRIPTURE_LIBRARY_TOKEN: 'bogus-' + i }, streamDiscord: false });
      }
      check('bogus library token below threshold is pending, not ban', t.state === 'pending-library' && !t.banned && !readBan(bdir));
      t = evaluateLicense({ storeDir: bdir, identityLabel: 'solo', env: { SCRIPTURE_LIBRARY_TOKEN: 'bogus-final' }, streamDiscord: false });
      check('repeated bogus library tokens ban', t.banned && t.ban?.kind === 'library-claim');
      fs.rmSync(bdir, { recursive: true, force: true });
    }

    // Repeated protected ops without membership → circumvention ban
    {
      const pdir = tmpDir('sa-lic-libops-');
      const { secret: ps } = enrollTotp(pdir);
      verifyTotp(pdir, totpCode(ps));
      const t = evaluateLicense({ storeDir: pdir, identityLabel: 'solo', env: {}, streamDiscord: false });
      const first = licenseGate('unwrap', t, { storeDir: pdir });
      check('first free-claim op blocked without ban', typeof first === 'string' && first.includes('attempt 1/') && !readBan(pdir));
      for (let i = 1; i < LIBRARY_CLAIM_BAN_THRESHOLD; i++) licenseGate('unwrap', t, { storeDir: pdir });
      check('repeated free-claim ops without membership ban', t.banned && !!(readBan(pdir) || {}).banned && readBan(pdir).kind === 'library-claim');
      fs.rmSync(pdir, { recursive: true, force: true });
    }

    // Commercial with a library token still needs a seat
    {
      const cdir = tmpDir('sa-lic-libcorp-');
      fs.writeFileSync(path.join(cdir, 'policy.json'), JSON.stringify({ license: { commercial: true, org: 'Lib Corp', library_token: 'corp-lib' } }));
      const { secret: cs } = enrollTotp(cdir);
      verifyTotp(cdir, totpCode(cs));
      registerLibraryMember(cdir, 'corp-lib');
      const t = evaluateLicense({ storeDir: cdir, identityLabel: 'Lib Corp', env: {}, pubX: pub.x, streamDiscord: false });
      check('library membership does not exempt companies ($1,500 seat)', t.state === 'pending-payment' && SEAT_PRICE_USD === 1500);
      fs.rmSync(cdir, { recursive: true, force: true });
    }

    // Commercial unpaid → pending-payment (NOT ban)
    const payDir = tmpDir('sa-lic-pay-');
    fs.writeFileSync(path.join(payDir, 'policy.json'), JSON.stringify({
      license: { commercial: true, org: 'Pay Me Inc' },
    }));
    const { secret: paySecret } = enrollTotp(payDir);
    verifyTotp(payDir, totpCode(paySecret));
    st = evaluateLicense({
      storeDir: payDir, identityLabel: 'Pay Me Inc', env: {}, pubX: pub.x, streamDiscord: false,
    });
    check('evaluate commercial unpaid is pending-payment', st.state === 'pending-payment' && st.pending_payment && !st.banned);
    check('pending note mentions Discord/K-Pay', (st.note || '').includes('Discord') && (st.note || '').includes('K-Pay'));
    const blocked = licenseGate('unwrap', st, { storeDir: payDir });
    check('pending blocks unwrap without ban yet', typeof blocked === 'string' && blocked.includes('pending-payment') && !readBan(payDir));
    // Burn unpaid attempts to ban
    for (let i = 0; i < UNPAID_OP_BAN_THRESHOLD; i++) {
      licenseGate('unwrap', st, { storeDir: payDir });
      if (!st.banned) {
        // refresh state object fields mutated by gate
      }
    }
    check('unpaid protected ops threshold bans', !!(readBan(payDir) || {}).banned);
    fs.rmSync(payDir, { recursive: true, force: true });

    // Commercial + valid signature but unregistered hash → ban
    const forgeDir = tmpDir('sa-lic-unreg-');
    const seatKey = mintSeat({ privD: priv.d, pubX: pub.x, org: 'Unreg Co' });
    fs.writeFileSync(path.join(forgeDir, 'policy.json'), JSON.stringify({
      license: { commercial: true, org: 'Unreg Co', seat_key: seatKey },
    }));
    const { secret: uSecret } = enrollTotp(forgeDir);
    verifyTotp(forgeDir, totpCode(uSecret));
    // seal empty registry so integrity passes, but hash not listed
    registerSeatHash(forgeDir, mintSeat({ privD: priv.d, pubX: pub.x, org: 'Other' }));
    st = evaluateLicense({
      storeDir: forgeDir, identityLabel: 'Unreg Co', env: {}, pubX: pub.x, streamDiscord: false,
    });
    check('unregistered seat hash bans', st.banned && (st.ban?.reason || '').includes('unregistered'));
    fs.rmSync(forgeDir, { recursive: true, force: true });

    // Forged (bad sig) → ban
    const badDir = tmpDir('sa-lic-forge-');
    fs.writeFileSync(path.join(badDir, 'policy.json'), JSON.stringify({
      license: { commercial: true, org: 'Forge Co', seat_key: 'not-a-real-key' },
    }));
    const { secret: bSecret } = enrollTotp(badDir);
    verifyTotp(badDir, totpCode(bSecret));
    registerSeatHash(badDir, mintSeat({ privD: priv.d, pubX: pub.x, org: 'Placeholder' }));
    st = evaluateLicense({
      storeDir: badDir, identityLabel: 'Forge Co', env: {}, pubX: pub.x, streamDiscord: false,
    });
    check('forged seat key bans', st.banned && (st.ban?.kind === 'forged-seat' || (st.ban?.reason || '').includes('forged')));
    check('banned gate allows only status', licenseGate('status', st) === null && typeof licenseGate('license-status', st) === 'string');
    fs.rmSync(badDir, { recursive: true, force: true });

    // Commercial + registered seat → allowed
    const okDir = tmpDir('sa-lic-ok-');
    const goodKey = mintSeat({ privD: priv.d, pubX: pub.x, org: 'Paid Co' });
    fs.writeFileSync(path.join(okDir, 'policy.json'), JSON.stringify({
      license: { commercial: true, org: 'Paid Co', seat_key: goodKey },
    }));
    const { secret: oSecret } = enrollTotp(okDir);
    verifyTotp(okDir, totpCode(oSecret));
    registerSeatHash(okDir, goodKey);
    st = evaluateLicense({
      storeDir: okDir, identityLabel: 'Paid Co', env: {}, pubX: pub.x, streamDiscord: false,
    });
    check('registered valid seat allowed', st.state === 'commercial-seated' && !st.banned && st.seat_registered);
    check('BUY_SEAT_HINT mentions Discord and K-Pay', BUY_SEAT_HINT.includes('Discord') && BUY_SEAT_HINT.includes('K-Pay'));
    fs.rmSync(okDir, { recursive: true, force: true });
  }

  // --- Discord webhook optional ---
  {
    let got = null;
    const server = http.createServer((req, res) => {
      let b = '';
      req.on('data', (c) => { b += c; });
      req.on('end', () => {
        got = JSON.parse(b);
        res.writeHead(204); res.end();
      });
    });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    const { port } = server.address();
    const url = `http://127.0.0.1:${port}/hook`;
    const sent = await postDiscordLicenseEvent({
      result: 'pending-payment',
      state: 'pending-payment',
      commercial: true,
      seat_hash_prefix: 'abc123def456',
      timestamp: new Date().toISOString(),
    }, { env: { SCRIPTURE_DISCORD_WEBHOOK: url } });
    await new Promise((r) => setTimeout(r, 50));
    check('discord webhook posts when set', sent.sent === true && got?.embeds?.[0]);
    const blob = JSON.stringify(got);
    check('discord payload has no seat key field', !blob.includes('seat_key') && blob.includes('abc123def456'));
    const off = await postDiscordLicenseEvent({ result: 'allowed' }, { env: {} });
    check('discord webhook off when unset', off.sent === false && off.reason === 'webhook-unset');
    server.close();
  }

  // --- Daemon integration ---
  {
    const freeDir = tmpDir('sa-lic-dfree-');
    await makeIdentity(freeDir, 'home-box');
    const { secret } = enrollTotp(freeDir);
    const dTok = 'lib-' + crypto.randomBytes(16).toString('hex');
    registerLibraryMember(freeDir, dTok);
    fs.writeFileSync(path.join(freeDir, 'library.token'), dTok, { mode: 0o600 });
    // Capture the existing sealed registry before the candidate daemon starts.
    const before = fs.readFileSync(libraryRegistryPath(freeDir));
    const freeD = await startDaemon(freeDir);
    try {
      let st = await rpc(freeD.sock, { cmd: 'status' });
      check('daemon pre-2FA status ok', st.ok === true);
      const { ownerSock, token } = ownerChannel(freeDir, freeD.sock);
      check('daemon owner socket present and NO owner token file written', !token && fs.existsSync(ownerSock), token ? 'token file still written' : ownerSock);
      const ver = await rpc(ownerSock, { cmd: 'license-verify-2fa', code: totpCode(secret), owner_token: token });
      check('daemon 2FA verify ok', ver.ok === true, JSON.stringify(ver));
      const ls = await rpc(freeD.sock, { cmd: 'license-status' });
      check('daemon library member free after 2FA', ls.state === 'noncommercial-free' && ls.banned !== true, JSON.stringify({ state: ls.state, banned: ls.banned }));
      check('existing member registry remains byte-identical and valid after activation checks', fs.readFileSync(libraryRegistryPath(freeDir)).equals(before) && checkLibraryIntegrity(freeDir).ok);
      check('already activated status has no sign-up prompt or retired seat price', !ls.sign_up && !Object.hasOwn(ls, 'seat_price_usd'));
    } finally {
      freeD.proc.kill('SIGTERM');
      fs.rmSync(freeDir, { recursive: true, force: true });
    }
  }

  {
    const payDir = tmpDir('sa-lic-dpay-');
    await makeIdentity(payDir, 'Acme Corp');
    fs.writeFileSync(path.join(payDir, 'policy.json'), JSON.stringify({
      license: { commercial: true, org: 'Acme Corp', email: 'ops@acme.example' },
    }));
    const { secret } = enrollTotp(payDir);
    verifyTotp(payDir, totpCode(secret));
    const payD = await startDaemon(payDir);
    try {
      // Session is in-process of THIS test process, not the daemon — daemon has its own memory.
      // So daemon will still be needs-2fa unless we verify over owner RPC.
      const { ownerSock, token } = ownerChannel(payDir, payD.sock);
      if (ownerSock) {
        await rpc(ownerSock, { cmd: 'license-verify-2fa', code: totpCode(secret), owner_token: token });
      }
      const ls = await rpc(payD.sock, { cmd: 'license-status' });
      check('daemon commercial unpaid pending-payment', ls.state === 'pending-payment' && ls.pending_payment === true && ls.banned !== true, JSON.stringify({ state: ls.state, pending: ls.pending_payment, banned: ls.banned }));
      const un = await rpc(payD.sock, { cmd: 'unwrap', path: '/tmp/nope.scripture' });
      check('daemon pending refuses unwrap without ban file yet', un.ok === false && String(un.error || '').includes('pending-payment'), un.error);
      const label = 'Sign up (make an account to activate)';
      check('unactivated daemon status and refusal share the first-party sign-up affordance', ls.sign_up?.label === 'Sign up'
        && ls.sign_up?.url === 'https://ronininc.org/scripture-armor/' && un.sign_up?.url === ls.sign_up.url
        && String(un.error).includes(label) && String(un.buy_seat_hint).includes(label) && ls.note.includes('approval and a valid entitlement'));
      check('unactivated daemon status/refusal no longer sends retired price or checkout copy', ![ls, un].some(o => Object.hasOwn(o, 'seat_price_usd')
        || /\$[0-9]|K-Pay|REPLACE_WITH_RONIN_INC_INVITE/.test(JSON.stringify(o))));
    } finally {
      payD.proc.kill('SIGTERM');
      fs.rmSync(payDir, { recursive: true, force: true });
    }
  }

  // Real authority seated path when priv available
  {
    const privD = process.env.RONIN_LICENSE_PRIV_D || '';
    if (!privD) {
      check('daemon seated real authority: SKIPPED', true, 'set RONIN_LICENSE_PRIV_D to enable');
    } else {
      const okDir = tmpDir('sa-lic-dok-');
      await makeIdentity(okDir, 'Paid Corp');
      const seatKey = mintSeat({ privD, pubX: LICENSE_AUTHORITY_PUB_X, org: 'Paid Corp' });
      fs.writeFileSync(path.join(okDir, 'policy.json'), JSON.stringify({
        license: { commercial: true, org: 'Paid Corp', seat_key: seatKey },
      }));
      const { secret } = enrollTotp(okDir);
      registerSeatHash(okDir, seatKey);
      const okD = await startDaemon(okDir);
      try {
        const { ownerSock, token } = ownerChannel(okDir, okD.sock);
        if (ownerSock) await rpc(ownerSock, { cmd: 'license-verify-2fa', code: totpCode(secret), owner_token: token });
        const ls = await rpc(okD.sock, { cmd: 'license-status' });
        check('daemon seated allowed', ls.state === 'commercial-seated' && ls.seat_registered === true, JSON.stringify(ls.seat));
      } finally {
        okD.proc.kill('SIGTERM');
        fs.rmSync(okDir, { recursive: true, force: true });
      }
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
