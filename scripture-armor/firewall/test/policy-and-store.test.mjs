// Policy v2 schema, baseline policy, signed bundles, version-monotonic store with rollback,
// and the Linux iptables compiler. Pure / fake-adapter tests (the real-kernel run is the
// container bench in netns/; see evidence/linux-netns/).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { tempProfile } from './fakes.mjs';
import { createMockIssuer } from './mock-issuer.mjs';
import { validatePolicy, effectivePolicy, decide, parseCidr, validateFeed } from '../policy-v2.mjs';
import { createPolicyStore, verifyBundle } from '../policy-store.mjs';
import { ensureDeviceKey } from '../enrollment.mjs';
import { acceptRevocationList } from '../trust.mjs';
import { compileLinux, inspectSave } from '../adapters/linux-netfilter.mjs';
import { entitlementPermissions } from '../entitlement.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const BASELINE = JSON.parse(fs.readFileSync(path.join(here, '..', 'policy', 'baseline-policy.v2.json'), 'utf8'));
const FEED = JSON.parse(fs.readFileSync(path.join(here, '..', 'policy', 'test-blocklist-feed.json'), 'utf8'));
const eff = () => effectivePolicy(BASELINE, FEED);
const pkt = (o) => ({ ctState: 'new', ...o });

test('baseline: inbound default-deny, replies allowed, loopback allowed, NDP/DHCP essentials allowed', () => {
  const e = eff();
  assert.equal(decide(e, pkt({ direction: 'inbound', family: 4, protocol: 6, remote: '198.51.100.10', localPort: 22 })).action, 'block');
  assert.equal(decide(e, pkt({ direction: 'inbound', family: 6, protocol: 17, remote: 'fd00::1', localPort: 53 })).action, 'block');
  assert.equal(decide(e, pkt({ direction: 'inbound', family: 4, protocol: 1, remote: '198.51.100.10', icmpType: 8 })).action, 'block');
  assert.equal(decide(e, pkt({ direction: 'inbound', family: 4, protocol: 47, remote: '198.51.100.10' })).action, 'block', 'other IP protocols too');
  assert.equal(decide(e, pkt({ direction: 'inbound', family: 4, protocol: 6, remote: '198.51.100.10', ctState: 'established' })).action, 'allow');
  assert.equal(decide(e, pkt({ direction: 'inbound', family: 4, protocol: 6, remote: '127.0.0.1', loopback: true })).action, 'allow');
  for (const icmpType of [133, 134, 135, 136]) assert.equal(decide(e, pkt({ direction: 'inbound', family: 6, protocol: 58, remote: 'fe80::1', icmpType, hopLimit: 255 })).action, 'allow');
  assert.equal(decide(e, pkt({ direction: 'inbound', family: 6, protocol: 58, remote: 'fe80::1', icmpType: 135, hopLimit: 64 })).action, 'block', 'off-link NDP refused');
  assert.equal(decide(e, pkt({ direction: 'inbound', family: 4, protocol: 17, remote: '10.0.0.1', remotePort: 67, localPort: 68 })).action, 'allow');
  assert.equal(decide(e, pkt({ direction: 'inbound', family: 6, protocol: 17, remote: 'fe80::1', remotePort: 547, localPort: 546 })).action, 'allow');
});

test('baseline: outbound default-allow; TEST blocklist blocks every protocol, both families, even established', () => {
  const e = eff();
  assert.equal(decide(e, pkt({ direction: 'outbound', family: 4, protocol: 6, remote: '198.51.100.10', remotePort: 443 })).action, 'allow');
  assert.equal(decide(e, pkt({ direction: 'outbound', family: 6, protocol: 17, remote: 'fd00:beef::53', remotePort: 53 })).action, 'allow');
  for (const protocol of [6, 17, 1, 47, 132, 253]) assert.equal(decide(e, pkt({ direction: 'outbound', family: 4, protocol, remote: '203.0.113.66' })).action, 'block');
  for (const protocol of [6, 17, 58, 47]) assert.equal(decide(e, pkt({ direction: 'outbound', family: 6, protocol, remote: '2001:db8::66' })).action, 'block');
  assert.equal(decide(e, pkt({ direction: 'outbound', family: 4, protocol: 6, remote: '203.0.113.66', ctState: 'established' })).action, 'block');
  assert.equal(decide(e, pkt({ direction: 'inbound', family: 4, protocol: 6, remote: '203.0.113.66', ctState: 'established' })).action, 'block');
  assert.equal(decide(e, pkt({ direction: 'forward', family: 4, protocol: 6, src: '10.2.0.2', dst: '203.0.113.66' })).action, 'unmanaged', 'baseline: forward not managed (documented gap)');
  const fwd = effectivePolicy({ ...BASELINE, defaults: { ...BASELINE.defaults, forward: 'blocklist' } }, FEED);
  assert.equal(decide(fwd, pkt({ direction: 'forward', family: 4, protocol: 6, src: '10.2.0.2', dst: '203.0.113.66' })).action, 'block');
  assert.equal(decide(fwd, pkt({ direction: 'forward', family: 6, protocol: 17, src: '2001:db8::5', dst: 'fd02::2' })).action, 'block');
  assert.equal(decide(fwd, pkt({ direction: 'forward', family: 4, protocol: 6, src: '10.2.0.2', dst: '198.51.100.10' })).action, 'allow');
});

test('schema: strict validation rejects unknown fields, inspection, partial scope, non-canonical CIDR, bad predicates', () => {
  const bad = [
    { ...BASELINE, extra: 1 },
    { ...BASELINE, inspection: 'tls-intercept' },
    { ...BASELINE, scope: { families: [4], interfaces: 'all', protocols: 'all' } },
    { ...BASELINE, schema: 'scripture-armor.firewall-policy/1' },
    { ...BASELINE, revision: 0 },
    { ...BASELINE, rules: [{ id: 'x', direction: 'outbound', action: 'block', remote: '203.0.113.1/24' }] },
    { ...BASELINE, rules: [{ id: 'x', direction: 'outbound', action: 'block', remote: '2001:0db8::/32' }] },
    { ...BASELINE, rules: [{ id: 'x', direction: 'sideways', action: 'block' }] },
    { ...BASELINE, rules: [{ id: 'x', direction: 'outbound', action: 'block', protocol: 'icmp', family: 6 }] },
    { ...BASELINE, rules: [{ id: 'x', direction: 'outbound', action: 'block', protocol: 47, remotePort: 80 }] },
    { ...BASELINE, rules: [{ id: 'x', direction: 'outbound', action: 'block', protocol: 6 }] },
    { ...BASELINE, rules: [{ id: 'x"; -F', direction: 'outbound', action: 'block' }] },
    { ...BASELINE, rules: [{ id: 'x', direction: 'outbound', action: 'block', comment: 'a" -j ACCEPT' }] },
    { ...BASELINE, rules: [{ id: 'x', direction: 'outbound', action: 'allow', exec: 'curl' }] },
  ];
  for (const p of bad) assert.throws(() => validatePolicy(p), /invalid policy/, JSON.stringify(p).slice(0, 120));
  assert.equal(parseCidr('2001:0db8:0000::/32').cidr, '2001:db8::/32');
});

test('feed: self-lockout guards (loopback, whole address space) and canonical entries', () => {
  const f = (entries) => ({ ...FEED, entries });
  assert.throws(() => validateFeed(f([{ cidr: '127.0.0.0/8', reason: 'x' }])), /loopback/);
  assert.throws(() => validateFeed(f([{ cidr: '::1/128', reason: 'x' }])), /loopback/);
  assert.throws(() => validateFeed(f([{ cidr: '0.0.0.0/0', reason: 'x' }])), /too broad/);
  assert.throws(() => validateFeed(f([{ cidr: '203.0.113.0/24', reason: 'x' }, { cidr: '203.0.113.0/24', reason: 'y' }])), /duplicated/);
  assert.match(FEED.label, /TEST FEED ONLY/);
});

test('linux compiler: dedicated chains, never flushes foreign chains, never ACCEPTs, all-protocol defaults, idempotent hooks', () => {
  const c = compileLinux(eff());
  for (const fam of [4, 6]) {
    const t = c.families[fam].text;
    assert.ok(!/ -j ACCEPT/.test(t), 'Armor never ACCEPTs');
    assert.ok(!/^-F (INPUT|OUTPUT|FORWARD)|^:(INPUT|OUTPUT|FORWARD) /m.test(t), 'never touches built-in chain contents/policies');
    assert.ok(/-A ARMOR-IN -m comment --comment "armor:default-inbound" -j DROP/.test(t), 'inbound default drop has no protocol/interface predicate');
    assert.ok(/-I INPUT 1 -j ARMOR-IN/.test(t) && /-I OUTPUT 1 -j ARMOR-OUT/.test(t));
    assert.ok(t.indexOf('armor:blocklist') < t.indexOf('armor:established'), 'blocklist precedes established');
  }
  assert.match(c.families[6].text, /--icmpv6-type 135 -m hl --hl-eq 255/);
  assert.ok(!/2001:db8/.test(c.families[4].text) && !/203\.0\.113/.test(c.families[6].text), 'families separated');
  const again = compileLinux(eff(), { hooksPresent: { 4: { INPUT: true, OUTPUT: true, FORWARD: true }, 6: { INPUT: true, OUTPUT: true, FORWARD: true } } });
  assert.ok(!/-I INPUT/.test(again.families[4].text), 'no duplicate hook when already present');
});

test('linux inspector: detects hook position (VPN/other firewall inserted above Armor) and revision markers', () => {
  const save = ['*filter', ':INPUT ACCEPT [0:0]', ':OUTPUT ACCEPT [0:0]', ':ARMOR-IN - [0:0]', ':ARMOR-OUT - [0:0]', ':ARMOR-FWD - [0:0]',
    '-A INPUT -j ARMOR-IN', '-A OUTPUT -o tun0 -j ACCEPT', '-A OUTPUT -j ARMOR-OUT', '-A FORWARD -j ARMOR-FWD',
    '-A ARMOR-IN -m comment --comment "armor:meta:p1.f1:abc"', 'COMMIT'].join('\n');
  const i = inspectSave(save);
  assert.equal(i.hooks.INPUT, 'first'); assert.equal(i.hooks.OUTPUT, 'present-not-first');
  assert.equal(i.markers['ARMOR-IN'], 'armor:meta:p1.f1:abc');
  assert.deepEqual(i.foreign.OUTPUT, ['-o tun0 -j ACCEPT']);
});

// ---------- signed bundles + store, with a fake adapter that records what the "kernel" runs ----------
function fakeAdapter({ failOn = null } = {}) {
  const a = { applied: [], current: null, removed: 0 };
  a.apply = (e) => { if (failOn && failOn(e)) { const err = Error('restore refused'); err.code = 'apply-failed'; throw err; } a.applied.push(e.revisionTag); a.current = e.revisionTag; return { healthy: true }; };
  a.verify = (e) => ({ healthy: a.current === e.revisionTag, revisionTag: a.current });
  a.remove = () => { a.removed += 1; a.current = null; };
  a.pendingJournal = () => null;
  return a;
}
const current = entitlementPermissions('active');

function storeSetup(t) {
  const dir = tempProfile(t);
  const issuer = createMockIssuer({ now: () => 1_800_000_000 });
  const dev = ensureDeviceKey(dir);
  const store = createPolicyStore({ profileDir: dir, keyset: issuer.keyset(), mode: 'test', deviceFingerprint: dev.fingerprint });
  const feed = issuer.feed(FEED);
  const bundle = (rev, policy = BASELINE) => ({ bundle: issuer.policyBundle({ deviceFingerprint: dev.fingerprint, policy, revision: rev }), feed });
  return { dir, issuer, dev, store, bundle, feed };
}

test('store: signed bundle verified then applied; revision is monotonic; LKG persisted 0600 and re-verified on restore', async (t) => {
  const { dir, store, bundle } = storeSetup(t); const a = fakeAdapter();
  assert.deepEqual((await store.update(bundle(1), { adapter: a, permissions: current })).applied, true);
  assert.equal((await store.update(bundle(1), { adapter: a, permissions: current })).reason, 'stale-revision');
  assert.equal((await store.update(bundle(2), { adapter: a, permissions: current })).applied, true);
  assert.equal(fs.statSync(path.join(dir, 'policy', 'current.json')).mode & 0o777, 0o600);
  const b = fakeAdapter(); // "reboot": empty kernel
  const r = store.restore({ adapter: b });
  assert.deepEqual([r.restored, r.revision, b.current], [true, 2, 'p2.f1']);
});

test('store: tampered, wrong-device, unsigned, rogue-key and production-mode bundles are refused before apply', async (t) => {
  const { store, bundle, issuer, feed } = storeSetup(t); const a = fakeAdapter();
  const good = bundle(3);
  const body = JSON.parse(Buffer.from(good.bundle.payload, 'base64'));
  body.body.policy.defaults.inbound = 'allow';
  const tampered = { ...good, bundle: { ...good.bundle, payload: Buffer.from(JSON.stringify(body)).toString('base64') } };
  assert.equal((await store.update(tampered, { adapter: a, permissions: current })).reason, 'policy-tampered');
  const other = { bundle: issuer.policyBundle({ deviceFingerprint: 'sha256:' + '1'.repeat(64), policy: BASELINE, revision: 4 }), feed };
  assert.equal((await store.update(other, { adapter: a, permissions: current })).reason, 'policy-wrong-device');
  assert.equal((await store.update({ bundle: issuer.rogueSign('policy-bundle', body.body), feed }, { adapter: a, permissions: current })).reason, 'policy-tampered');
  assert.equal((await store.update({ bundle: { policy: BASELINE }, feed }, { adapter: a, permissions: current })).applied, false);
  assert.equal(verifyBundle(good, { keyset: issuer.keyset(), mode: 'production', deviceFingerprint: 'x' }).reason, 'policy-test-keyset-refused-in-production');
  assert.deepEqual(a.applied, [], 'nothing reached the adapter');
});

test('store: apply failure keeps the old ruleset; health-check failure rolls back to LKG', async (t) => {
  const { store, bundle } = storeSetup(t);
  const a = fakeAdapter({ failOn: (e) => e.policy.revision === 6 });
  await store.update(bundle(5), { adapter: a, permissions: current });
  const f = await store.update(bundle(6), { adapter: a, permissions: current });
  assert.deepEqual([f.applied, f.reason, f.keptRevision, a.current], [false, 'apply-failed', 5, 'p5.f1']);
  const h = await store.update(bundle(7), { adapter: a, permissions: current, healthCheck: async () => false });
  assert.deepEqual([h.applied, h.reason, a.current], [false, 'health-check-failed-rolled-back', 'p5.f1']);
  assert.equal(store.lastKnownGood().revision, 5);
});

test('store: revoked policy refused; revoked current falls back to previous verified policy on restore', async (t) => {
  const { dir, store, bundle, issuer } = storeSetup(t); const a = fakeAdapter();
  await store.update(bundle(8), { adapter: a, permissions: current });
  await store.update(bundle(9), { adapter: a, permissions: current });
  issuer.state.revokedPolicies.add('TEST-pol-10');
  issuer.state.revokedPolicies.add('TEST-pol-9');
  acceptRevocationList(dir, issuer.revocationList(), { keyset: issuer.keyset(), mode: 'test' });
  assert.equal((await store.update(bundle(10), { adapter: a, permissions: current })).reason, 'policy-revoked');
  const b = fakeAdapter();
  const r = store.restore({ adapter: b });
  assert.deepEqual([r.restored, r.revision, r.slot, r.currentProblem], [true, 8, 'previous', 'policy-revoked']);
});

test('store: lapse / revocation / unverifiable entitlement refuse updates but never remove enforcement', async (t) => {
  const { store, bundle } = storeSetup(t); const a = fakeAdapter();
  await store.update(bundle(11), { adapter: a, permissions: current });
  for (const s of ['lapsed', 'revoked', 'clock-invalid', 'invalid', 'receipt-issuer-not-provisioned', 'offline-lease-expired']) {
    const r = await store.update(bundle(12), { adapter: a, permissions: entitlementPermissions(s) });
    assert.equal(r.applied, false); assert.match(r.reason, new RegExp(`updates-not-permitted:${s}`));
    assert.equal(a.current, 'p11.f1'); assert.equal(a.removed, 0);
  }
  assert.equal(entitlementPermissions('revoked').mayEnroll, false);
  assert.equal(entitlementPermissions('revoked').alert, 'security-revocation');
  assert.equal(entitlementPermissions('lapsed').alert, null);
  assert.equal(store.restore({ adapter: fakeAdapter() }).revision, 11, 'restart under any entitlement restores LKG');
});

test('store: on-disk tampering of the stored LKG is detected on boot', async (t) => {
  const { dir, store, bundle } = storeSetup(t); const a = fakeAdapter();
  await store.update(bundle(13), { adapter: a, permissions: current });
  await store.update(bundle(14), { adapter: a, permissions: current });
  const f = path.join(dir, 'policy', 'current.json');
  const cur = JSON.parse(fs.readFileSync(f, 'utf8'));
  const body = JSON.parse(Buffer.from(cur.bundle.payload, 'base64')); body.body.policy.defaults.inbound = 'allow';
  cur.bundle.payload = Buffer.from(JSON.stringify(body)).toString('base64');
  fs.writeFileSync(f, JSON.stringify(cur));
  const r = store.restore({ adapter: fakeAdapter() });
  assert.deepEqual([r.revision, r.slot, r.currentProblem], [13, 'previous', 'policy-tampered']);
});

// ---------- OWNER RULING: local-first (no maintenance server needed for protection) ----------
import { bundledBaseline } from '../baseline.mjs';
import { PRODUCTION_ISSUER_KEYSET } from '../signing.mjs';

test('local-first: bundled baseline applies with NO server, receipt, enrollment or issuer key; survives reboot', async (t) => {
  const dir = tempProfile(t); const dev = ensureDeviceKey(dir);
  const store = createPolicyStore({ profileDir: dir, keyset: PRODUCTION_ISSUER_KEYSET, deviceFingerprint: dev.fingerprint });
  const a = fakeAdapter();
  const r = await store.applyLocal(bundledBaseline(), { adapter: a });
  assert.deepEqual([r.applied, r.source, a.current], [true, 'bundled-baseline', `p${BASELINE.revision}.f1`]);
  const b = fakeAdapter();
  const boot = store.restore({ adapter: b });
  assert.deepEqual([boot.restored, boot.source, b.current], [true, 'bundled-baseline', `p${BASELINE.revision}.f1`]);
});

test('local-first: owner edit works offline and while lapsed/revoked, needs local owner authorization, is monotonic and tamper-evident', async (t) => {
  const { dir, store, bundle } = storeSetup(t); const a = fakeAdapter();
  await store.applyLocal(bundledBaseline(), { adapter: a });
  const edit = { ...bundledBaseline(), source: 'owner-edit', policy: { ...BASELINE, revision: BASELINE.revision + 1, rules: [...BASELINE.rules, { id: 'owner-allow-ssh', direction: 'inbound', action: 'allow', protocol: 'tcp', localPort: 22, comment: 'owner opened SSH' }] } };
  assert.equal((await store.applyLocal(edit, { adapter: a })).reason, 'owner-authorization-required');
  const ok = await store.applyLocal(edit, { adapter: a, ownerAuthorization: { authorizedBy: 'device-owner', method: 'os-admin-prompt' } });
  assert.deepEqual([ok.applied, a.current], [true, `p${BASELINE.revision + 1}.f1`]);
  assert.equal(decide(store.lastKnownGood().eff, { direction: 'inbound', family: 4, protocol: 6, remote: '198.51.100.1', localPort: 22, ctState: 'new' }).action, 'allow');
  assert.equal((await store.applyLocal(edit, { adapter: a, ownerAuthorization: { authorizedBy: 'device-owner', method: 'x' } })).reason, 'stale-revision');
  // vendor bundles stay monotonic above local edits
  assert.equal((await store.update(bundle(BASELINE.revision + 1), { adapter: a, permissions: current })).reason, 'stale-revision');
  assert.equal((await store.update(bundle(BASELINE.revision + 2), { adapter: a, permissions: current })).applied, true);
  // tamper the stored local entry -> boot falls back to the previous verified entry
  const f = path.join(dir, 'policy', 'previous.json');
  const prev = JSON.parse(fs.readFileSync(f, 'utf8'));
  const body = JSON.parse(Buffer.from(prev.local.payload, 'base64')); body.body.policy.defaults.inbound = 'allow';
  prev.local.payload = Buffer.from(JSON.stringify(body)).toString('base64'); fs.writeFileSync(f, JSON.stringify(prev));
  fs.rmSync(path.join(dir, 'policy', 'current.json'));
  const r = store.restore({ adapter: fakeAdapter() });
  assert.deepEqual([r.restored, r.reason], [false, 'no-policy'], 'tampered local entry is never applied');
});

test('local-first: a modified bundled baseline file is refused (pinned sha256)', (t) => {
  const tmp = path.dirname(tempProfile(t)); const src = path.join(here, '..', 'policy');
  for (const f of fs.readdirSync(src)) fs.copyFileSync(path.join(src, f), path.join(tmp, f));
  assert.equal(bundledBaseline({ policyDir: tmp }).source, 'bundled-baseline');
  fs.writeFileSync(path.join(tmp, 'baseline-policy.v2.json'), fs.readFileSync(path.join(src, 'baseline-policy.v2.json'), 'utf8').replace('"inbound": "block"', '"inbound": "allow"'));
  assert.throws(() => bundledBaseline({ policyDir: tmp }), /pinned sha256/);
});
