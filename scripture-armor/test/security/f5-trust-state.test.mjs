// F-5 regression tests (security review 2026-11-17): the offline entitlement trust state (revocation list +
// clock high-water mark) must not be reset by deleting or corrupting a file. Mock issuer, temp dirs only.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { verifyReceipt, acceptRevocationList, storeReceipt, loadReceipt, trustStateHealth, currentRevocation } from '../../firewall/trust.mjs';
import { entitlementFromReceipt, entitlementPermissions } from '../../firewall/entitlement.mjs';
import { createMockIssuer } from '../../firewall/test/mock-issuer.mjs';

const FP = `sha256:${'5'.repeat(64)}`;
function setup(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sec-f5-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const issuer = createMockIssuer({ now: () => Math.floor(Date.now() / 1000) - 7200 }); // issued 2 h ago (lets a lapsed receipt be well-formed)
  const v = (env, o = {}) => verifyReceipt(env, { keyset: issuer.keyset(), mode: 'test', deviceFingerprint: FP, wallNowMs: Date.now(), profileDir: dir, ...o });
  return { dir, issuer, v };
}
const rm = (dir, f) => fs.rmSync(path.join(dir, f), { force: true });

test('F-5: deleting EITHER copy alone keeps revocation and the clock high-water mark', (t) => {
  for (const victim of ['trust-state.json', 'trust-anchor.json']) {
    const { dir, issuer, v } = setup(t);
    const r = issuer.receipt({ deviceFingerprint: FP, receiptId: 'TEST-rcpt-x', notBefore: Math.floor(Date.now() / 1000) - 30 * 86400 });
    storeReceipt(dir, r);
    assert.equal(v(loadReceipt(dir)).state, 'valid');
    issuer.state.revokedReceipts.add('TEST-rcpt-x');
    assert.equal(acceptRevocationList(dir, issuer.revocationList(), { keyset: issuer.keyset(), mode: 'test' }).accepted, true);
    rm(dir, victim);
    assert.equal(trustStateHealth(dir).state, 'degraded');
    assert.equal(v(loadReceipt(dir)).state, 'revoked', `${victim} deleted`);
    assert.equal(v(loadReceipt(dir), { wallNowMs: Date.now() - 2 * 86400_000 }).state, 'clock-back', `${victim} deleted`);
    assert.equal(trustStateHealth(dir).state, 'ok', 'the next write healed the missing copy');
  }
});

test('F-5: both copies deleted (or unreadable) while a receipt is stored -> fail closed offline (invalid), never "fresh"', (t) => {
  for (const how of ['delete', 'corrupt', 'symlink']) {
    const { dir, issuer, v } = setup(t);
    storeReceipt(dir, issuer.receipt({ deviceFingerprint: FP }));
    assert.equal(v(loadReceipt(dir)).state, 'valid');
    for (const f of ['trust-state.json', 'trust-anchor.json']) {
      rm(dir, f);
      if (how === 'corrupt') fs.writeFileSync(path.join(dir, f), '{"highWaterWallMs": "zero"', { mode: 0o600 });
      if (how === 'symlink') fs.symlinkSync('/dev/null', path.join(dir, f));
    }
    const r = v(loadReceipt(dir));
    assert.equal(r.state, 'invalid', how); assert.match(r.reason, how === 'delete' ? /trust-state-missing/ : /trust-state-corrupt/);
    // offline protection doctrine: an 'invalid' entitlement pauses paid access, never running protection
    const perms = entitlementPermissions(entitlementFromReceipt(r));
    assert.deepEqual([perms.mayActivate, perms.mayReceiveUpdates, perms.keepLastKnownGood, perms.mayBlockAllForBilling], [false, false, true, false]);
    assert.equal(v(loadReceipt(dir)).state, 'invalid', 'stays closed (offline checks write nothing that would reopen it)');
  }
});

test('F-5: an old signed revocation list replayed while the state is lost does not reopen offline access', (t) => {
  const { dir, issuer, v } = setup(t);
  const oldList = issuer.revocationList(); // epoch 1, nothing revoked
  storeReceipt(dir, issuer.receipt({ deviceFingerprint: FP, receiptId: 'TEST-rcpt-y' }));
  issuer.state.revokedReceipts.add('TEST-rcpt-y');
  assert.equal(acceptRevocationList(dir, issuer.revocationList(), { keyset: issuer.keyset(), mode: 'test' }).accepted, true); // epoch 2 revokes it
  rm(dir, 'trust-state.json'); rm(dir, 'trust-anchor.json');
  assert.equal(acceptRevocationList(dir, oldList, { keyset: issuer.keyset(), mode: 'test' }).accepted, true);
  assert.equal(trustStateHealth(dir).reanchorRequired, true);
  assert.equal(v(loadReceipt(dir)).reason, 'trust-state-missing');
});

test('F-5: an ONLINE check re-establishes the state (fresh server answer); later offline checks work again', (t) => {
  const { dir, issuer, v } = setup(t);
  storeReceipt(dir, issuer.receipt({ deviceFingerprint: FP }));
  rm(dir, 'trust-state.json'); rm(dir, 'trust-anchor.json');
  assert.equal(v(loadReceipt(dir)).state, 'invalid');
  const fresh = issuer.receipt({ deviceFingerprint: FP });
  assert.equal(acceptRevocationList(dir, issuer.revocationList(), { keyset: issuer.keyset(), mode: 'test' }).accepted, true);
  assert.equal(v(fresh, { online: true }).state, 'valid');
  storeReceipt(dir, fresh);
  assert.equal(v(loadReceipt(dir)).state, 'valid');
  assert.equal(trustStateHealth(dir).state, 'ok');
});

test('F-5: first use and lapse-vs-revoke semantics are unchanged', (t) => {
  const { dir, issuer, v } = setup(t);
  assert.equal(trustStateHealth(dir).state, 'fresh');
  assert.equal(v(issuer.receipt({ deviceFingerprint: FP })).state, 'valid', 'no stored receipt, no state: first verification is fresh');
  const now = Math.floor(Date.now() / 1000);
  assert.equal(v(issuer.receipt({ deviceFingerprint: FP, notBefore: now - 7300, expiresAt: now - 3600 })).state, 'lapsed');
  issuer.state.revokedReceipts.add('TEST-rcpt-z');
  acceptRevocationList(dir, issuer.revocationList(), { keyset: issuer.keyset(), mode: 'test' });
  assert.equal(v(issuer.receipt({ deviceFingerprint: FP, receiptId: 'TEST-rcpt-z', notBefore: now - 7300, expiresAt: now - 3600 })).state, 'revoked', 'revocation outranks lapse');
  // equal-epoch divergent copies merge as a UNION (a hand-edited copy can add revocations, never remove them)
  const a = JSON.parse(fs.readFileSync(path.join(dir, 'trust-state.json'), 'utf8'));
  a.revocation.revokedReceipts = []; fs.writeFileSync(path.join(dir, 'trust-state.json'), JSON.stringify(a));
  assert.ok(currentRevocation(dir).revokedReceipts.includes('TEST-rcpt-z'));
});
