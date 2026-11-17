// Owner hold (2026-11-17): no Keychain-backed pin store may spawn the helper. This test performs NO Keychain
// operation: the "helper" is a sentinel shell script that only records that it was executed.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { selectPinStore, KEYCHAIN_OPERATIONS_SUSPENDED } from '../../vault/pin-store.mjs';

function sentinel() {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'pin-hold-'));
  const marker = path.join(d, 'helper-was-executed');
  const helper = path.join(d, 'fake-helper.sh');
  fs.writeFileSync(helper, `#!/bin/sh\ntouch '${marker}'\necho '{"ok":true}'\n`, { mode: 0o755 });
  return { d, marker, helper };
}

test('the hold is on', () => assert.equal(KEYCHAIN_OPERATIONS_SUSPENDED, true));

test('production default (data-protection) is unavailable and never spawns the helper', async () => {
  const s = selectPinStore({ env: {} });
  assert.equal(s.kind, 'unavailable');
  assert.match(s.reason, /keychain-operations-suspended/);
});

test('keychain-file test backend is unavailable even with every test switch set; sentinel never runs', async () => {
  const { d, marker, helper } = sentinel();
  try {
    const env = { SCRIPTURE_ARMOR_PIN_STORE: 'keychain-file:' + path.join(d, 'x.keychain-db'), SCRIPTURE_ARMOR_TEST_PIN_STORE: '1',
      SCRIPTURE_ARMOR_PIN_HELPER: helper, SCRIPTURE_ARMOR_PIN_KEYCHAIN_PASSWORD: 'unused', SA_KEYCHAIN_TEST_HEADLESS_APPROVED: '1' };
    const s = selectPinStore({ env });
    assert.equal(s.kind, 'unavailable');
    assert.match(s.reason, /keychain-operations-suspended/);
    await new Promise((r) => setTimeout(r, 200));
    assert.equal(fs.existsSync(marker), false, 'helper must not have been executed');
    assert.equal(fs.existsSync(path.join(d, 'x.keychain-db')), false, 'no keychain file may be created');
  } finally { fs.rmSync(d, { recursive: true, force: true }); }
});

test('the Node-only test-file backend still works (no Keychain involved)', async () => {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'pin-hold-tf-'));
  try {
    const s = selectPinStore({ env: { SCRIPTURE_ARMOR_PIN_STORE: 'test-file:' + d, SCRIPTURE_ARMOR_TEST_PIN_STORE: '1' } });
    assert.equal(s.kind, 'test-file');
    const g = await s.get('TESTFP');
    assert.equal(g.state, 'absent');
  } finally { fs.rmSync(d, { recursive: true, force: true }); }
});
