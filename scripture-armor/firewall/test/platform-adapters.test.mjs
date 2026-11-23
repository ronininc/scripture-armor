// macOS pf anchor, Windows WFP plan, Android/iOS declarations: generated from the ONE shared policy.
// Generation only; nothing is loaded. (pf parse-only evidence: evidence/macos-pf/pfctl-nvf.txt)
import test from 'node:test';
import assert from 'node:assert/strict';
import { effectivePolicy } from '../policy-v2.mjs';
import { bundledBaseline } from '../baseline.mjs';
import { compilePfAnchor, pfLoadPlan, ANCHOR } from '../adapters/macos-pf.mjs';
import { compileWfpPlan, androidVpnPlan, IOS_DECLARATION } from '../adapters/other-platforms.mjs';

const eff = () => { const b = bundledBaseline(); return effectivePolicy(b.policy, b.feed); };

test('pf anchor: dedicated anchor, quick rules, both directions, all protocols, blocklist first, default-deny inbound last', () => {
  const { text, anchor, active } = compilePfAnchor(eff());
  assert.equal(anchor, 'com.ronininc.scripture-armor'); assert.equal(active, false);
  const lines = text.split('\n').filter((l) => l && !l.startsWith('#'));
  assert.ok(lines.every((l) => l.startsWith('table') || / quick /.test(` ${l} `)), 'every rule is quick');
  assert.ok(lines.findIndex((l) => l.includes('armor_block4') && l.startsWith('block return out')) < lines.findIndex((l) => l.includes('armor:default-outbound')));
  assert.equal(lines.at(-1), 'block drop in quick all # armor:default-inbound');
  assert.ok(!/ on (en|utun)\d/.test(text), 'no interface restriction except lo0');
  assert.ok(!/rdr|nat|divert|route-to/.test(text), 'no redirection / interception');
  assert.ok(pfLoadPlan('/tmp/x').some((l) => l.includes(`-a ${ANCHOR}`)));
});

test('WFP plan: ALE connect (outbound), ALE recv-accept (inbound), IP-packet layers for the all-protocol blocklist, v4+v6', () => {
  const p = compileWfpPlan(eff());
  const layers = new Set(p.filters.map((f) => f.layer));
  for (const l of ['ALE_AUTH_CONNECT', 'ALE_AUTH_RECV_ACCEPT', 'OUTBOUND_IPPACKET', 'INBOUND_IPPACKET']) for (const f of [4, 6]) assert.ok(layers.has(`FWPM_LAYER_${l}_V${f}`), `${l} v${f}`);
  assert.equal(p.filters.find((f) => f.id === 'default-inbound').action, 'FWP_ACTION_BLOCK');
  assert.match(p.status, /not implemented/); assert.equal(p.coverageVerified, false);
});

test('Android / iOS: declarations state their bypasses and limits honestly', () => {
  const a = androidVpnPlan(eff());
  assert.match(a.inbound, /not an inbound host firewall/);
  assert.ok(a.bypass.some((b) => /protect\(\)/.test(b)) && a.bypass.some((b) => /only one VPN/.test(b)));
  assert.ok(IOS_DECLARATION.facts.some((f) => /supervised/.test(f)));
  assert.match(IOS_DECLARATION.status, /not implemented/);
});
