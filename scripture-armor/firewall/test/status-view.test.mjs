// First-install UI: every state renders with reasons, recovery actions, per-platform permission
// guidance and per-class coverage; status is persisted per profile and resumed after restart.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createWorld, simCoordinator, tempProfile } from './fakes.mjs';
import { readStatusView, renderStatusHtml, renderStatusText, PERMISSION_GUIDANCE, VIEW_SCHEMA } from '../status-view.mjs';
import { REQUIRED_CONSENTS } from '../ports.mjs';
import { renderArmorDashboard } from '../../dashboard-view.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const run = async (t, overrides = {}, mutate = null) => {
  const dir = tempProfile(t); const world = createWorld(overrides);
  const c = simCoordinator(dir, world);
  let out = await c.run();
  if (mutate) { mutate(world.w); out = await c.run(); }
  return { dir, out, world };
};
const NEVER = /all packets (are )?protected/i;

test('every state renders: inactive, incomplete, blocked, degraded, protected, lapsed-protected, revoked', async (t) => {
  const seen = {};
  seen.inactive = readStatusView(tempProfile(t), 'darwin');
  seen.incomplete = (await run(t, { authenticated: false })).out.view;
  seen.blocked = (await run(t, { attachFails: true })).out.view;
  seen.degraded = (await run(t, { probeFail: { inbound: [], outbound: ['icmp'] } })).out.view;
  seen.protected = (await run(t)).out.view;
  seen['lapsed-protected'] = (await run(t, {}, (w) => { w.membership = 'lapsed'; })).out.view;
  seen.revoked = (await run(t, {}, (w) => { w.membership = 'revoked'; })).out.view;
  for (const [label, v] of Object.entries(seen)) {
    assert.equal(v.label, label, label);
    const text = renderStatusText(v);
    assert.ok(text.length > 50); assert.doesNotMatch(text, NEVER);
    assert.match(text, /Verified means probed on this device/);
  }
  assert.match(seen.incomplete.lines.join('\n'), /Action: Sign in/);
  assert.match(seen.blocked.lines.join('\n'), /Action: Retry setup/);
  assert.match(seen.degraded.lines.join('\n'), /Outbound verified on this device: .*\n  unverified: .*failed: icmp/);
  assert.match(seen['lapsed-protected'].lines.join('\n'), /improvements\/updates paused/);
  assert.match(seen.revoked.lines.join('\n'), /SECURITY ALERT/);
  assert.match(seen.revoked.lines.join('\n'), /Action: Sign in again, then re-enroll/);
  assert.equal(seen.protected.simulated, true);
  assert.match(seen.protected.lines[0], /^SIMULATION ONLY/);
});

test('permissions: each required permission on every platform has guidance; a denied one shows it', async (t) => {
  for (const names of Object.values(REQUIRED_CONSENTS)) for (const n of names) assert.ok(PERMISSION_GUIDANCE[n]?.length > 20, n);
  const { out } = await run(t, {}, null);
  const world = createWorld(); world.w.consentDecisions['system-extension-approval'] = 'denied';
  const dir = tempProfile(t); const r = await simCoordinator(dir, world).run();
  assert.match(r.view.lines.join('\n'), /Permission system-extension-approval: denied - macOS: System Settings/);
  assert.ok(out.view.permissions.every((p) => p.status === 'granted'));
});

test('coverage per class and direction, including excluded classes, is shown', async (t) => {
  const { out } = await run(t);
  const v = out.view;
  assert.ok(v.coverage.inbound.verified.length > 0);
  assert.deepEqual(v.coverage.outbound.excluded.map((x) => x.class).sort(), ['containers-vms', 'forwarded']);
  assert.match(v.lines.join('\n'), /excluded: forwarded, containers-vms/);
  assert.equal(v.attachment.policySource, 'bundled-baseline');
});

test('status is persisted per profile (0600) and resumed by a fresh process', async (t) => {
  const { dir, out } = await run(t, {}, (w) => { w.membership = 'lapsed'; });
  const file = path.join(dir, 'firewall-status.json');
  assert.equal(fs.statSync(file).mode & 0o777, 0o600);
  const resumed = readStatusView(dir, 'darwin');
  assert.equal(resumed.schema, VIEW_SCHEMA); assert.equal(resumed.label, 'lapsed-protected');
  assert.deepEqual(resumed.lines, out.view.lines);
  fs.writeFileSync(file, '{not json'); fs.chmodSync(file, 0o600);
  assert.equal(readStatusView(dir, 'darwin').label, 'inactive', 'corrupt file never shows a protected claim');
});

test('HTML rendering escapes every value', () => {
  const v = { state: 'blocked', label: 'blocked', title: 'Blocked', lines: ['<img src=x onerror=alert(1)>', '"quoted" & \'single\''] };
  const html = renderStatusHtml(v);
  assert.doesNotMatch(html, /<img/); assert.match(html, /&lt;img/); assert.match(html, /&quot;quoted&quot; &amp; &#39;single&#39;/);
});

test('dashboard: firewall panel present, rendered as text only, server accepts exactly the view schema/labels', () => {
  const html = renderArmorDashboard({ logo: '', termsText: 't', checkout: {} });
  assert.match(html, /id="firewallPanel"/); assert.match(html, /id="firewallDetails"/);
  assert.match(html, /li\.textContent=String\(t\)/); assert.doesNotMatch(html, /\.innerHTML\s*=/);
  const server = fs.readFileSync(path.join(here, '..', '..', 'dashboard.mjs'), 'utf8');
  assert.ok(server.includes(`'${VIEW_SCHEMA}'`));
  for (const label of ['inactive', 'incomplete', 'blocked', 'degraded', 'protected', 'lapsed-protected', 'revoked']) assert.ok(server.includes(`'${label}'`), label);
  assert.match(server, /firewall: firewallStatus\(\)/);
});
