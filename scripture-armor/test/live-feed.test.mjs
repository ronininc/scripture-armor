// The LIVE page shows only what Armor really recorded.
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { appendIssuedLog, createIdentity, sealPlaintext } from '../armor.mjs';
import { createLiveFeed, vaultLine } from '../live-feed.mjs';

const UUID = '11111111-2222-4333-8444-555555555555', T = '2026-12-24T03:00:00.000Z';
function setup(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-live-')); t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const dir = path.join(root, 'v'), id = createIdentity(dir, 'live'); let fw = null, feed = [];
  return { dir, id, live: createLiveFeed({ identityDir: dir, protectionFeed: () => feed, firewallState: () => fw }), fw: (v) => { fw = v; }, feed: (v) => { feed = v; } };
}

test('a quiet computer shows nothing', (t) => {
  const s = setup(t).live.state(); assert.deepEqual(s.firewall, { packets: null, listed: null, rules: null, events: [] }); assert.deepEqual(s.encryption, { sample: null, events: [] });
});

test('vault records become plain lines, without paths or file names', (t) => {
  const s = setup(t), log = [{ ts: T, event: 'beacon', reason_class: 'hash-mismatch', canary: UUID, presented_path: '/Users/me/secret.scripture' }, { ts: T, event: 'unwrap', result: 'unwrapped', canary: UUID, out: '/Users/me/secret.txt' }, { ts: T, event: 'mesh', result: 'listening' }];
  fs.writeFileSync(path.join(s.dir, 'vaultd.log'), log.map((l) => JSON.stringify(l)).join('\n') + '\nnot json\n');
  const { events } = s.live.state().encryption;
  assert.deepEqual(events.map((e) => [e.text, e.tone]), [['Stopped a sealed file: it was changed', 'stopped'], ['Opened a sealed file with your approval', 'ok']]);
  assert.equal([...events[0].face].length, 16); assert.doesNotMatch(JSON.stringify(events), /Users|secret/);
  assert.equal(vaultLine({ event: 'something-new', ts: T }), null);
});

test('files sealed here appear; files sealed by others do not', (t) => {
  const s = setup(t), { frame } = sealPlaintext(Buffer.from('x'), s.id, s.id);
  appendIssuedLog(s.dir, [{ canary: frame.canary, sender_sign_fp: s.id.signFp, issued_at: T }, { canary: UUID, sender_sign_fp: 'other', issued_at: T }]);
  assert.deepEqual(s.live.state().encryption.events.map((e) => e.text), ['Sealed a file']);
});

test('a rise in blocked packets is an event; the first reading, a repeat and a restart are not', (t) => {
  const s = setup(t), read = (blocked, observedAt) => { s.fw({ packets: { blocked, allowed: 5, observedAt } }); return s.live.state().firewall.events.map((e) => e.text); };
  assert.deepEqual(read(100, '2026-12-24T03:00:00Z'), []); assert.deepEqual(read(100, '2026-12-24T03:00:30Z'), []);
  assert.deepEqual(read(107, '2026-12-24T03:01:00Z'), ['Blocked 7 unwanted packets']); assert.equal(read(107, '2026-12-24T03:01:00Z').length, 1);
  assert.equal(read(2, '2026-12-24T03:01:30Z').length, 1);
});

test('TRY IT really seals: never the same twice, never the note, nothing saved', (t) => {
  const s = setup(t), before = fs.readdirSync(s.dir).sort(), a = s.live.tryIt('meet me at noon'), b = s.live.tryIt('meet me at noon');
  assert.notEqual(a.sealed, b.sealed); assert.equal([...a.sealed].length, 'meet me at noon'.length + 16); assert.doesNotMatch(a.sealed, /[ -~]/);
  assert.deepEqual(fs.readdirSync(s.dir).sort(), before); assert.throws(() => s.live.tryIt('  '), /Type a note/); assert.throws(() => s.live.tryIt('x'.repeat(501)), /500/);
});

const zsh = spawnSync('zsh', ['-c', 'exit 0']).status === 0;
test('the root helper publishes real packet totals and only reads to get them', { skip: zsh ? false : 'zsh is not installed' }, (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-pf-')); t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const calls = path.join(dir, 'calls'), pfctl = path.join(dir, 'pfctl');
  fs.writeFileSync(pfctl, `#!/bin/sh
echo "$*" >> "${calls}"
case "$*" in
 "-sr") echo 'anchor "com.ronininc.scripture-armor" all';;
 "-s info") echo 'Status: Enabled for 1 days';;
 *-vsr) cat <<'X'
block return out quick inet from any to <armor_block4>
  [ Evaluations: 900       Packets: 7         Bytes: 448         States: 0     ]
  [ Inserted: uid 0 pid 77 State Creations: 0     ]
block drop in quick all
  [ Evaluations: 50        Packets: 35        Bytes: 2100        States: 0     ]
pass out quick all flags S/SA keep state
  [ Evaluations: 800       Packets: 123456    Bytes: 9999999     States: 12    ]
X
;;
 *-sr) echo 'block return out quick inet from any to <armor_block4>';;
esac
`, { mode: 0o755 });
  execFileSync('zsh', [fileURLToPath(new URL('../mac/card-host/firewall-pf-reload.sh', import.meta.url))], { env: { ...process.env, ARMOR_PF_HOSTDIR: dir, ARMOR_PF_PFCTL: pfctl, ARMOR_PF_TEST: '1' } });
  const r = JSON.parse(fs.readFileSync(path.join(dir, 'last-reload.json'), 'utf8'));
  assert.equal(r.loaded, true); assert.equal(r.packetsBlocked, 42); assert.equal(r.packetsAllowed, 123456);
  assert.doesNotMatch(fs.readFileSync(calls, 'utf8'), /-f|-E|-F|-d/);
});
