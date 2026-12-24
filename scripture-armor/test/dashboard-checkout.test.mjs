import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';

const read = (name) => fs.readFileSync(new URL('../' + name, import.meta.url), 'utf8');
const source = read('dashboard.mjs') + read('dashboard-view.mjs');

test('the panel sells nothing: no checkout or payment links', () => {
  assert.doesNotMatch(source, /armor\/checkout|dot\.cards|cash\.app|whop\.com|stripe\.com/i);
});

test('every protected route uses the account check, never the paid one', () => {
  assert.doesNotMatch(source, /verifyEntitlement|hasPaidActivation/);
  assert.match(source, /verifyAccess:\s*\(\) => account\.verifyAccess\(\)/);
  assert.match(source, /hasActivation\(identityDir, currentIdentity\)/);
});
