import assert from 'node:assert/strict';
import test from 'node:test';
import { manifestFindings, npmTyposquatOf } from '../scan-langs.mjs';

function findings(name, extras = {}) {
  return manifestFindings(JSON.stringify({ dependencies: { [name]: '1.0.0' }, ...extras }), 'package.json');
}
const typo = (items) => items.find((r) => r.rule === 'manifest-typosquat');

test('upstream exact scoped identity is inventory only for name matching', () => {
  const actual = findings('@modelcontextprotocol/server');
  assert.equal(typo(actual), undefined);
  assert.ok(actual.some((r) => r.rule === 'dependency-inventory'));
});
test('positive scope and basename typo checks use both components', () => {
  const canonical = ['@sample-labs/widget'];
  assert.equal(npmTyposquatOf('@sampl-labs/widget', [], canonical), '@sample-labs/widget');
  assert.equal(npmTyposquatOf('@sample-labs/wdiget', [], canonical), '@sample-labs/widget');
  assert.equal(npmTyposquatOf('@sample-labs/calendar', [], canonical), null);
  assert.equal(npmTyposquatOf('@unrelated-co/widget', [], canonical), null);
});
test('ordinary unscoped controls and non-npm analysis retain their severity', () => {
  assert.equal(typo(findings('lodash')), undefined);
  assert.equal(typo(findings('lodahs'))?.severity, 'high');
  assert.equal(typo(manifestFindings('requsets==1.0.0', 'requirements.txt'))?.severity, 'high');
  const hooks = findings('@modelcontextprotocol/server', { scripts: { postinstall: 'echo fixture only' } });
  assert.equal(hooks.find((r) => r.rule === 'manifest-install-hook')?.severity, 'medium');
});
