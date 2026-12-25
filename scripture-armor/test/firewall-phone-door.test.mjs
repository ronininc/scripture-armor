import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { bundledBaseline } from '../firewall/baseline.mjs';
import { effectivePolicy, decide } from '../firewall/policy-v2.mjs';
import { compileAnchorFromFeed, renewPfAnchorIfOlder } from '../pf-anchor-reload.mjs';
import { PHONE_PORT } from '../phone-node.mjs';

test('the firewall lets a phone on the home network or the private mesh reach the phone page, and nobody else', () => {
  const b = bundledBaseline(), eff = effectivePolicy(b.policy, b.feed);
  const verdict = (remote, localPort) => decide(eff, { direction: 'inbound', family: remote.includes(':') ? 6 : 4, protocol: 6, remote, remotePort: 50000, localPort, ctState: 'new' }).action;
  for (const near of ['10.0.0.7', '172.16.3.4', '192.168.1.20', '169.254.9.9', '100.64.1.9', 'fe80::1', 'fd7a:115c:a1e0::5']) for (const p of [PHONE_PORT, PHONE_PORT - 1]) assert.equal(verdict(near, p), 'allow', near + ' ' + p);
  for (const far of ['8.8.4.4', '100.128.0.1', '2600::1']) assert.equal(verdict(far, PHONE_PORT), 'block', far);
  assert.equal(verdict('192.168.1.20', 22), 'block');
});

test('an updated app asks the helper to load its newer rules once, and not again', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fw-')), incoming = path.join(dir, 'incoming'), env = { SCRIPTURE_ARMOR_PF_HOST_DIR: dir };
  const receipt = (sha256) => fs.writeFileSync(path.join(dir, 'last-reload.json'), JSON.stringify({ schema: 'scripture-armor.pf-reload/1', sha256, loaded: true }));
  try {
    assert.equal(renewPfAnchorIfOlder({ identityDir: dir, env }).reason, 'privileged-path-not-installed');
    fs.mkdirSync(incoming); receipt('0'.repeat(64));
    assert.equal(renewPfAnchorIfOlder({ identityDir: dir, env }).requested, true);
    assert.match(fs.readFileSync(path.join(incoming, 'armor-anchor.conf'), 'utf8'), /port 3090:3091 keep state/);
    receipt(compileAnchorFromFeed({ identityDir: dir }).sha256);
    assert.deepEqual(renewPfAnchorIfOlder({ identityDir: dir, env }), { requested: false, reason: 'current' });
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});
