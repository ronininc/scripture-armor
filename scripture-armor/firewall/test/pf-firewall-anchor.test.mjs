// Unit tests for the macOS pf firewall BLOCKING anchor that the privileged install/verify helpers
// load (mac/card-host/firewall-pf-*.sh). Pure generation + reference-evaluator oracle: nothing here
// loads pf or changes any firewall state. The real enforcement proof is the owner's root run of
// firewall-pf-verify.sh (it needs /dev/pf). These tests prove the file that run will load is a
// policy that MUST block the synthetic destination, and that it blocks nothing the owner needs.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { effectivePolicy, decide } from '../policy-v2.mjs';
import { bundledBaseline } from '../baseline.mjs';
import { compilePfAnchor, ANCHOR } from '../adapters/macos-pf.mjs';
import { compileBundledAnchor, SYNTHETIC_BLOCK } from '../adapters/pf-anchor-cli.mjs';

const eff = () => { const b = bundledBaseline(); return effectivePolicy(b.policy, b.feed); };

test('bundled baseline compiles to the Scripture Armor anchor, not active until loaded', () => {
  const { compiled } = compileBundledAnchor();
  assert.equal(compiled.anchor, ANCHOR);
  assert.equal(compiled.active, false);
  assert.equal(compiled.coverageVerified, false);
});

test('anchor text carries the synthetic block: TEST-NET-3 table + a block return out rule for it', () => {
  const { text } = compilePfAnchor(eff());
  assert.match(text, /table <armor_block4> const \{ 203\.0\.113\.0\/24 \}/);
  assert.match(text, /block return out quick inet from any to <armor_block4> # armor:blocklist/);
  // loopback still passes; default-inbound deny is the last word; no NAT / redirect / interception.
  assert.match(text, /pass quick on lo0 all no state/);
  assert.equal(text.trim().split('\n').at(-1), 'block drop in quick all # armor:default-inbound');
  assert.ok(!/rdr|nat|divert|route-to/.test(text), 'no redirection / interception');
});

test('oracle: the effective policy BLOCKS the synthetic destination outbound (what the pf rule enforces)', () => {
  const e = eff();
  const v = decide(e, { direction: 'outbound', family: 4, protocol: 6, remote: SYNTHETIC_BLOCK.ip, remotePort: SYNTHETIC_BLOCK.port, localPort: 50000, ctState: 'new' });
  assert.equal(v.action, 'block');
  assert.equal(v.reason, 'blocklist');
  assert.equal(v.match, SYNTHETIC_BLOCK.cidr);
});

test('oracle: allowed traffic the verify script relies on still passes (loopback + ordinary egress)', () => {
  const e = eff();
  const lo = decide(e, { direction: 'outbound', family: 4, protocol: 6, remote: '127.0.0.1', remotePort: 52741, localPort: 50001, loopback: true, ctState: 'new' });
  assert.equal(lo.action, 'allow');
  // an ordinary outbound destination NOT in the blocklist is allowed by default (no self-lockout)
  const ok = decide(e, { direction: 'outbound', family: 4, protocol: 6, remote: '198.51.100.7', remotePort: 443, localPort: 50002, ctState: 'new' });
  assert.equal(ok.action, 'allow');
  assert.equal(ok.reason, 'default');
});

test('pf-anchor-cli --out writes exactly compilePfAnchor(...).text', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-pf-test-'));
  const out = path.join(dir, 'a.conf');
  const cli = new URL('../adapters/pf-anchor-cli.mjs', import.meta.url).pathname;
  execFileSync(process.execPath, [cli, '--out', out]);
  const onDisk = fs.readFileSync(out, 'utf8');
  const { text } = compilePfAnchor(eff());
  assert.equal(onDisk, text);
  fs.rmSync(dir, { recursive: true, force: true });
});

// Regression (host install shape): the CLI entry guard must fire when invoked through the `current` symlink
// AND a path containing a space ("Application Support"). The old guard (import.meta.url === `file://${argv[1]}`)
// silently no-op'd there — argv[1] carried the symlink/unencoded-space path while import.meta.url carried the
// resolved, %20-encoded path — so main() never ran, the anchor was never written, and the installer failed
// "anchor file not found". This test reproduces the real host shape and asserts the anchor lands + sha matches.
test('CLI compiles the anchor when invoked via a symlinked, space-containing path (host install shape)', () => {
  const CLI = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'adapters', 'pf-anchor-cli.mjs');
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'Application Support Test '));
  try {
    const versions = path.join(root, 'versions', 'abc123', 'armor');
    fs.mkdirSync(versions, { recursive: true });
    fs.symlinkSync(path.resolve(path.dirname(CLI), '..', '..'), path.join(root, 'current')); // current -> scripture-armor
    const viaSymlink = path.join(root, 'current', 'firewall', 'adapters', 'pf-anchor-cli.mjs');
    const out = path.join(root, 'anchor.conf');
    execFileSync(process.execPath, [viaSymlink, '--out', out], { stdio: 'pipe' });
    assert.ok(fs.existsSync(out) && fs.statSync(out).size > 0, 'anchor file must be written through the symlink+space path');
    const body = fs.readFileSync(out, 'utf8');
    assert.match(body, /table <armor_block4>/, 'must be a real Scripture Armor pf anchor');
    const fileSha = execFileSync('shasum', ['-a', '256', out]).toString().split(' ')[0];
    const metaSha = JSON.parse(execFileSync(process.execPath, [viaSymlink, '--meta'], { stdio: 'pipe' }).toString()).sha256;
    assert.equal(fileSha, metaSha, 'written anchor sha must match --meta');
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});
