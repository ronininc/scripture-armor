#!/usr/bin/env node
// Issue a Scripture Armor account pass. Run by Ronin Inc on the private
// machine that holds the license authority key — never on a customer's.
//
//   RONIN_LICENSE_PRIV_D=<authority private d, base64url> \
//     node scripts/issue-pass.mjs --kind lifetime --account someone@example.com [--note "why"]
//
//   --kind     owner | lifetime | trial | member
//   --account  who it is for (an email or account id; printed in the app's status)
//   --days     expiry in days (trial defaults to 30; member needs it; owner and lifetime have none unless given)
//
// The pass is printed on stdout. The recipient saves it as `account.pass`
// in their store, or sets SCRIPTURE_ACCOUNT_PASS.
import crypto from 'node:crypto';
import { mintAccountPass, verifyAccountPass, LICENSE_AUTHORITY_PUB_X, ACCOUNT_PASS_AUTHORITY_PUB_XS } from '../license.mjs';

const args = process.argv.slice(2);
const opt = (n) => { const i = args.indexOf(`--${n}`); return i >= 0 ? args[i + 1] : null; };
try {
  const d = (process.env.RONIN_LICENSE_PRIV_D || '').trim();
  if (!d) throw new Error('issue-pass: set RONIN_LICENSE_PRIV_D to the authority private key (it is never stored in this repo)');
  const x = (process.env.RONIN_LICENSE_PUB_X || LICENSE_AUTHORITY_PUB_X).trim();
  const priv = crypto.createPrivateKey({ key: { kty: 'OKP', crv: 'Ed25519', x, d }, format: 'jwk' });
  const days = opt('days');
  const { pass, string } = mintAccountPass({ kind: opt('kind'), account: opt('account'), days: days === null ? null : Number(days), note: opt('note') }, priv);
  const check = verifyAccountPass(string, { pubXs: [x] });
  if (!check.ok) throw new Error(`issue-pass: the pass did not verify against ${x} (${check.error}) — the private key does not match that public key`);
  if (!ACCOUNT_PASS_AUTHORITY_PUB_XS.includes(x)) console.error(`warning: ${x} is not in the app's trusted list, so shipped installs will reject this pass`);
  console.error(`issued ${pass.kind} pass ${pass.pass_id} for ${pass.account} — ${pass.expires_at ? `expires ${pass.expires_at}` : 'no expiry'}`);
  console.log(string);
} catch (e) {
  console.error(String(e.message || e));
  process.exit(1);
}
