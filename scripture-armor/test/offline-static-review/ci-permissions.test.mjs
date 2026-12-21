import assert from 'node:assert/strict';
import test from 'node:test';
import {reviewUploadedFile} from '../../offline-static-review/sandbox-review.mjs';

function syntheticWorkflow(setting) {
  return Buffer.from([
    'name: Synthetic owner test fixture',
    'on: workflow_dispatch',
    setting,
    'jobs:',
    '  test:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - run: echo synthetic',
    '',
  ].join('\n'));
}

test('offline worker reports exact top-level write-all workflow permissions without echoing content', async () => {
  const input=syntheticWorkflow('permissions: "write-all" # INTERNAL-CANARY');
  const result=await reviewUploadedFile(input,'test.yml');
  assert.deepEqual(result.findings,[{rule:'CI_WORKFLOW_WRITE_ALL',line:3}]);
  assert.equal(result.targetExecuted,false);
  assert.equal(JSON.stringify(result).includes('INTERNAL-CANARY'),false);
});

test('offline worker leaves narrower permissions, comments, indented examples and other config unclassified', async () => {
  for(const input of [
    syntheticWorkflow('permissions: read-all'),
    syntheticWorkflow('# permissions: write-all'),
    syntheticWorkflow('description: |\n  permissions: write-all'),
    Buffer.from('on: true\npermissions: write-all\njobs:\n'),
    Buffer.from('permissions: write-all\nname: unrelated configuration\n'),
  ]) {
    const result=await reviewUploadedFile(input,'test.yml');
    assert.deepEqual(result.findings,[]);
    assert.equal(result.targetExecuted,false);
  }
});
