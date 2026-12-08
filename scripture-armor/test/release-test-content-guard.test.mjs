import {test} from 'node:test';
import assert from 'node:assert/strict';
import {assertNoReleaseTests} from '../release-test-content-guard.mjs';
test('rejects nested package tests, fixtures and stray test scripts before sealing',()=>{
 const runtime={path:'lib/runtime.mjs'};
 assert.equal(assertNoReleaseTests([runtime,{path:'lib/testament.mjs'},{path:'licenses/node.txt'}]),3);
 for(const p of ['vendor/example/test/support.mjs','tools/example/__tests__/spec.json','lib/helper.test.mjs','assets/fixtures/input.json']) {
   assert.throws(()=>assertNoReleaseTests([runtime,{path:p}]),/1 test or fixture files/);
 }
});
test('does not accept an empty, invalid or escaping inventory',()=>{
 for(const rows of [[],[{path:'../runtime.mjs'}],[{path:'tools\\test\\fixture.mjs'}],[{path:'/runtime.mjs'}]]) assert.throws(()=>assertNoReleaseTests(rows),/release refused/);
});
