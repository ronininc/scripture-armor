import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';
import {catalogDisposition} from './catalog-disposition.mjs';

const registry = JSON.parse(readFileSync(new URL('../tool-registry.json', import.meta.url), 'utf8'));

test('every checked-in entry has a separate native-drop disposition; no legacy entry point is admitted', () => {
  const result = catalogDisposition(registry);
  assert.equal(result.length, 274);
  assert.deepEqual(result.map(x => x.id), registry.tools.map(x => x.id));
  assert.ok(result.every(x => x.legacyExecution === 'not-admitted'));
  assert.deepEqual(result.filter(x => x.review === 'limited-source-candidate').map(x => x.id), ['source-scan']);
});

test('a tool declaration has no effect on drop behavior or report schema', () => {
  const flagged = {schema: registry.schema, tools: [
    {id:'source-scan', runnable:true, binding:{ executable:'unused' }},
    {id:'unknown-legacy', defaultStage:'source-scan', toolPath:'unused', runnable:true},
  ]};
  assert.deepEqual(catalogDisposition(flagged), [
    {id:'source-scan', legacyExecution:'not-admitted', review:'limited-source-candidate'},
    {id:'unknown-legacy', legacyExecution:'not-admitted', review:'no-verified-offline-replacement'},
  ]);
});

test('bad, duplicate, and missing IDs fail the audit instead of inflating coverage', () => {
  for (const tools of [
    [{id:'source-scan'}, {id:'source-scan'}],
    [{id:'source-scan'}, {id:'bad/id'}],
    [{id:'non-source'}],
  ]) assert.throws(() => catalogDisposition({schema:registry.schema,tools}));
});
