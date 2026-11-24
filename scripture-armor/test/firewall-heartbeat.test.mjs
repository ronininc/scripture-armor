import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { normalizeFirewallState, receiptProvesLoaded } from '../firewall-bridge.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));

test('only a fresh positive root heartbeat proves the pf anchor loaded', () => {
  const now = Date.parse('2026-11-24T03:00:00Z');
  const base = { schema: 'scripture-armor.pf-reload/1', loaded: true, observedAt: '2026-11-24T02:59:30Z' };
  assert.equal(receiptProvesLoaded(base, now), true);
  assert.equal(receiptProvesLoaded({ ...base, loaded: false }, now), false);
  assert.equal(receiptProvesLoaded({ ...base, observedAt: '2026-11-24T02:57:00Z' }, now), false);
  assert.equal(receiptProvesLoaded({ ...base, observedAt: '2026-11-24T03:00:01Z' }, now), false);
});

test('root reload script publishes positive and negative cadence observations', () => {
  const source = fs.readFileSync(path.join(HERE, '..', 'mac', 'card-host', 'firewall-pf-reload.sh'), 'utf8');
  assert.match(source, /"loaded": \$loaded/);
  assert.match(source, /"observedAt":/);
  assert.match(source, /-a "\$ANCHOR" -sr/);
  assert.match(source, /Status: Enabled/);
});

test('firewall evidence normalization never treats unreadable as unloaded or active',()=>{
  const unreadable=normalizeFirewallState({installationFilesPresent:true},'fixture','2026-11-24T18:00:00Z');
  assert.equal(unreadable.state,'installed-unverified');
  assert.equal(unreadable.anchorLoaded,false);
  assert.equal(unreadable.enforcementActive,false);
  const inactive=normalizeFirewallState({installationFilesPresent:true,pfEnabled:true,mainRulesetReferencesAnchor:false,liveAnchorRulesPresent:false},'fixture');
  assert.equal(inactive.state,'verified-inactive');
  const active=normalizeFirewallState({installationFilesPresent:true,pfEnabled:true,mainRulesetReferencesAnchor:true,liveAnchorRulesPresent:true},'fixture');
  assert.equal(active.state,'verified-active');
  assert.equal(active.enforcementActive,true);
});
