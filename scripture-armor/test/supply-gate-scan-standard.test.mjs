import test from 'node:test';
import assert from 'node:assert/strict';
import { decide, SCAN_STANDARD, SCAN_INCOMPLETE } from '../lb-supply-gate.mjs';

const cleanProv = (scans) => ({ tool: 'node', origin: { sha256: 'a'.repeat(64) }, checksum: { status: 'verified' }, signatures: [{ kind: 'none', status: 'none-published', publisherSigns: false }], scans });
const incomplete = cleanProv([{ path: 'bin/node', sha256: 'b'.repeat(64), scan: { verdict: 'unscanned-engine-error', error: 'ENGINE_NOT_ATTEMPTED: 147366176 bytes exceeds cap' } }]);
const warnOnly = cleanProv([{ path: 'npm/x.js', sha256: 'c'.repeat(64), scan: { verdict: 'warn', findings: [{ rule: 'r', severity: 'warn', location: 'l' }] } }]);
const clean = cleanProv([{ path: 'bin/node', sha256: 'd'.repeat(64), scan: { verdict: 'pass' } }]);

test('SCAN_STANDARD recorded: full-ghidra-required, owner, 2026-11-19', () => {
  assert.equal(SCAN_STANDARD.id, 'full-ghidra-required');
  assert.equal(SCAN_STANDARD.setBy, 'owner'); assert.equal(SCAN_STANDARD.at, '2026-11-19');
  assert.match(SCAN_STANDARD.rule, /COMPLETE Armor\/Ghidra analysis/);
});
test('SCAN_INCOMPLETE flags only unscanned-engine-error', () => {
  assert.equal(SCAN_INCOMPLETE({ verdict: 'unscanned-engine-error' }), true);
  assert.equal(SCAN_INCOMPLETE({ verdict: 'warn' }), false);
  assert.equal(SCAN_INCOMPLETE({ verdict: 'pass' }), false);
});
test('incomplete scan is HARD — NOT owner-releasable even WITH an ack', () => {
  const d = decide(incomplete, { ack: { acknowledged_by: 'owner', acknowledged_at: 'now' }, ownerKeyPem: 'whatever' });
  assert.equal(d.status, 'quarantined');
  assert.equal(d.releasable, false);                 // the whole point: cannot be released
  assert.equal(d.scanStandard, 'full-ghidra-required');
  assert.ok(d.reasons.some((r) => /INCOMPLETE SCAN/.test(r)));
});
test('completed warn findings stay owner-ackable (releasable path, not hard)', () => {
  const d = decide(warnOnly, {});                    // no ack supplied
  assert.equal(d.status, 'quarantined');
  assert.equal(d.releasable, true);                  // CAN be released by an owner ack
  assert.ok(d.findingsToAcknowledge > 0);
  assert.equal(d.scanStandard, undefined);           // not an incomplete-scan case
});
test('fully-passing scan admits', () => {
  const d = decide(clean, {});
  assert.equal(d.status, 'admitted');
});
