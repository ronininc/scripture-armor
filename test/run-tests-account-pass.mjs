// Scripture Armor — account passes (owner, free start, monthly membership).
// Proves: a pass signed by a trusted authority is accepted offline; owner
// needs no payment and no expiry; a trial or member pass needs an expiry and
// stops working when it passes (pending payment, not a ban); an unsigned,
// edited or wrong-key pass bans; 2FA still comes first; and the daemon's
// gate lets a valid pass through and blocks an expired one.
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import {
  mintAccountPass, evaluateLicense, licenseGate, verifyAccountPass, enrollTotp, verifyTotp, totpCode, readBan,
  ACCOUNT_PASS_AUTHORITY_PUB_XS, LICENSE_AUTHORITY_PUB_X, TRIAL_DAYS, MEMBERSHIP_PRICE_USD_MONTH,
} from '../license.mjs';

let pass = 0, fail = 0;
function check(name, cond, extra = '') {
  if (cond) { pass++; console.log(`PASS  ${name}${extra ? ' — ' + extra : ''}`); }
  else { fail++; console.log(`FAIL  ${name}${extra ? ' — ' + extra : ''}`); }
}
const DAY = 86400000;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sa-pass-'));
const authority = () => { const k = crypto.generateKeyPairSync('ed25519'); return { priv: k.privateKey, x: k.publicKey.export({ format: 'jwk' }).x }; };
const A = authority(); const B = authority();
function mint(fields, key = A.priv) {
  const p = { v: 1, account: 'acct_1', issued_at: new Date().toISOString(), ...fields };
  const sig = crypto.sign(null, Buffer.from(JSON.stringify(p), 'utf8'), key).toString('base64url');
  return Buffer.from(JSON.stringify({ pass: p, sig }), 'utf8').toString('base64url');
}
const inDays = (n) => new Date(Date.now() + n * DAY).toISOString();
function store(name, { authed = true } = {}) {
  const d = path.join(tmp, name); fs.mkdirSync(d, { recursive: true, mode: 0o700 });
  const { secret } = enrollTotp(d, { label: name });
  if (authed) verifyTotp(d, totpCode(secret));
  return d;
}
const evalWith = (dir, passStr, extra = {}) => evaluateLicense({ storeDir: dir, env: { SCRIPTURE_ACCOUNT_PASS: passStr }, passPubXs: [A.x], streamDiscord: false, ...extra });

check('[P0] the shipped trust list holds the license authority', ACCOUNT_PASS_AUTHORITY_PUB_XS.includes(LICENSE_AUTHORITY_PUB_X) && TRIAL_DAYS === 30 && MEMBERSHIP_PRICE_USD_MONTH === 99);

const owner = mint({ kind: 'owner', expires_at: null });
check('[P1] an owner pass verifies with no expiry', verifyAccountPass(owner, { pubXs: [A.x] }).ok);
let st = evalWith(store('owner'), owner);
check('[P1] owner: allowed, no payment pending', st.state === 'account-owner' && !st.pending_payment && licenseGate('unwrap', st, {}) === null, st.note);

const trial = mint({ kind: 'trial', expires_at: inDays(TRIAL_DAYS) });
st = evalWith(store('trial'), trial);
check('[P2] trial: allowed with 30 days left', st.state === 'account-trial' && st.account_pass.days_left === 30 && licenseGate('unwrap', st, {}) === null, st.note);
const dT = store('trial-over');
st = evalWith(dT, trial, { now: Date.now() + 31 * DAY });
check('[P2] trial after day 30: pending payment, not a ban', st.state === 'pending-payment' && st.pending_payment && !st.banned && readBan(dT) === null, st.note);
check('[P2] and the gate blocks protected work', /license-pending-payment/.test(licenseGate('unwrap', st, {}) || ''));
check('[P2] the message names the price', /\$99\/month/.test(st.note));

const member = mint({ kind: 'member', expires_at: inDays(35) });
st = evalWith(store('member'), member);
check('[P3] member: allowed', st.state === 'account-member' && licenseGate('unwrap', st, {}) === null);
st = evalWith(store('member-over'), member, { now: Date.now() + 36 * DAY });
check('[P3] lapsed member: pending payment', st.state === 'pending-payment' && /LAPSED/.test(st.note));

check('[P4] a trial pass without an expiry is rejected', verifyAccountPass(mint({ kind: 'trial' }), { pubXs: [A.x] }).error === 'account-pass-needs-expiry');
check('[P4] an unknown kind is rejected', verifyAccountPass(mint({ kind: 'admin', expires_at: null }), { pubXs: [A.x] }).error === 'account-pass-invalid-fields');
const wrongKey = mint({ kind: 'owner', expires_at: null }, B.priv);
check('[P5] a pass signed by an untrusted key is rejected', verifyAccountPass(wrongKey, { pubXs: [A.x] }).error === 'account-pass-signature-invalid');
check('[P5] a second trusted key is accepted', verifyAccountPass(wrongKey, { pubXs: [A.x, B.x] }).ok);
const w = JSON.parse(Buffer.from(trial, 'base64url').toString('utf8')); w.pass.kind = 'owner'; w.pass.expires_at = null;
const edited = Buffer.from(JSON.stringify(w), 'utf8').toString('base64url');
check('[P5] a trial pass edited into an owner pass is rejected', verifyAccountPass(edited, { pubXs: [A.x] }).error === 'account-pass-signature-invalid');
const expiredForgery = mint({ kind: 'trial', expires_at: inDays(-5) }, B.priv);
check('[P5] an expired pass from an untrusted key is a forgery, not a lapse', verifyAccountPass(expiredForgery, { pubXs: [A.x] }).error === 'account-pass-signature-invalid');
const dF = store('forged');
st = evalWith(dF, edited);
check('[P6] a forged pass bans the store', st.banned && st.state === 'banned' && /forged-account-pass/.test(readBan(dF)?.reason || ''), st.note);

st = evalWith(store('no-2fa', { authed: false }), owner);
check('[P7] 2FA still comes first, even for the owner', st.state === 'needs-2fa');
const dFile = store('file'); fs.writeFileSync(path.join(dFile, 'account.pass'), member + '\n', { mode: 0o600 });
st = evaluateLicense({ storeDir: dFile, env: {}, passPubXs: [A.x], streamDiscord: false });
check('[P8] the pass is read from account.pass in the store', st.state === 'account-member');
st = evaluateLicense({ storeDir: store('none'), env: {}, passPubXs: [A.x], streamDiscord: false });
check('[P9] with no pass, the existing seat / library flow is unchanged', st.state === 'pending-library' || st.state === 'pending-payment', st.state);

const life = mint({ kind: 'lifetime', expires_at: null });
st = evalWith(store('lifetime'), life);
check('[P10] lifetime: allowed with no expiry and no payment', st.state === 'account-lifetime' && !st.pending_payment && st.account_pass.days_left === null && licenseGate('unwrap', st, {}) === null, st.note);
st = evalWith(store('lifetime-later'), life, { now: Date.now() + 3650 * DAY });
check('[P10] lifetime: still allowed ten years on', st.state === 'account-lifetime');
const m = mintAccountPass({ kind: 'lifetime', account: 'friend@example.com', note: 'gift' }, A.priv);
check('[P11] mintAccountPass makes a lifetime pass that verifies', verifyAccountPass(m.string, { pubXs: [A.x] }).ok && m.pass.expires_at === null && m.pass.note === 'gift');
check('[P11] a minted trial defaults to 30 days', Math.round((Date.parse(mintAccountPass({ kind: 'trial', account: 'a' }, A.priv).pass.expires_at) - Date.now()) / DAY) === 30);
let threw = null; try { mintAccountPass({ kind: 'member', account: 'a' }, A.priv); } catch (e) { threw = e.message; }
check('[P11] a member pass without days is refused at minting', /needs --days/.test(threw || ''));
const jwk = A.priv.export({ format: 'jwk' });
const ROOT = path.dirname(path.dirname(new URL(import.meta.url).pathname));
const run = (env, ...a) => spawnSync(process.execPath, [path.join(ROOT, 'scripts', 'issue-pass.mjs'), ...a], { encoding: 'utf8', env: { PATH: process.env.PATH, ...env } });
let r = run({ RONIN_LICENSE_PRIV_D: jwk.d, RONIN_LICENSE_PUB_X: A.x }, '--kind', 'lifetime', '--account', 'friend@example.com');
check('[P12] scripts/issue-pass.mjs prints a lifetime pass that verifies', r.status === 0 && verifyAccountPass(r.stdout.trim(), { pubXs: [A.x] }).ok, r.stderr.trim().slice(0, 90));
check('[P12] and never prints the private key', !r.stdout.includes(jwk.d) && !r.stderr.includes(jwk.d));
r = run({}, '--kind', 'lifetime', '--account', 'x');
check('[P12] without the authority key it refuses', r.status !== 0 && /RONIN_LICENSE_PRIV_D/.test(r.stderr));
r = run({ RONIN_LICENSE_PRIV_D: jwk.d }, '--kind', 'lifetime', '--account', 'x');
check('[P12] a private key that does not match the public key is refused', r.status !== 0);

fs.rmSync(tmp, { recursive: true, force: true });
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
