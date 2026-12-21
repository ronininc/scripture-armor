import assert from 'node:assert/strict';
import test from 'node:test';
import {reviewUploadedFile} from '../../offline-static-review/sandbox-review.mjs';
import {generateIdentityRecord, identityFromRecord, parsePublicBlock, publicBlock} from '../../armor.mjs';
import {createPqcWrapCore} from '../../pqc-wrap.mjs';

function fixture(version, deps = {}, workspaces) {
  const root = {name:'synthetic-lock-fixture',version:'1.0.0',...(workspaces ? {workspaces} : {})};
  return Buffer.from(JSON.stringify({
    name:root.name,version:root.version,lockfileVersion:version,packages:{'':root,...deps},
  },null,2));
}
const dep = resolved => ({version:'1.0.0',resolved});

const rule = {rule:'NPM_LOCK_PLAINTEXT_DISTRIBUTION',line:1};
const packagePath = 'node_modules/synthetic-dependency';
const plaintext = 'http://package-distribution.invalid/PRIVATE-CANARY.tgz';

test('offline worker reports plaintext npm v2/v3 distribution metadata without exposing names or URLs', async () => {
  for (const [version,path,name] of [
    [2,packagePath,'package-lock.json'],
    [3,packagePath + '/node_modules/@scope/second','package-lock.json'],
    [3,'node_modules/@scope/second','npm-shrinkwrap.json'],
  ]) {
    const input=fixture(version, {[path]:dep(plaintext)});
    const result=await reviewUploadedFile(input,name);
    assert.deepEqual(result.findings,[rule]);
    assert.equal(JSON.stringify(result).includes('PRIVATE-CANARY'),false);
    assert.equal(JSON.stringify(result).includes('synthetic-dependency'),false);
    assert.equal(result.targetExecuted,false);
    assert.equal(result.isolation.network,false);
  }
});

test('lockfile policy leaves HTTPS, local links, malformed metadata and unrelated JSON unclassified', async () => {
  for(const input of [
    fixture(3,{[packagePath]:dep('https://package-distribution.invalid/synthetic.tgz')}),
    fixture(3,{[packagePath]:{resolved:'../local-project',link:true}}),
    fixture(3,{[packagePath]:{resolved:plaintext,link:true}}),
    fixture(3,{[packagePath]:dep('http://')}),
    fixture(3,{'my-description':dep(plaintext)}),
    fixture(1,{[packagePath]:dep(plaintext)}),
    Buffer.from(JSON.stringify({lockfileVersion:3,packages:{[packagePath]:dep(plaintext)}})),
    Buffer.from(JSON.stringify({description:plaintext})),
  ]) {
    const result=await reviewUploadedFile(input,'package-lock.json');
    assert.deepEqual(result.findings,[]);
    assert.equal(result.targetExecuted,false);
  }
});

test('a local hybrid-sealed synthetic lockfile reaches the sandbox only after verified open', async () => {
  const a = generateIdentityRecord('synthetic-lock-intake');
  const b = generateIdentityRecord('synthetic-lock-inspector');
  const sender = createPqcWrapCore({me:identityFromRecord(a),peer:parsePublicBlock(publicBlock(b))});
  const receiver = createPqcWrapCore({me:identityFromRecord(b),peer:parsePublicBlock(publicBlock(a))});
  const sample = fixture(3,{[packagePath]:dep(plaintext)});
  const sealed = sender.wrapPayload(sample);
  const opened = receiver.unwrapPayload(sealed);
  try {
    assert.deepEqual((await reviewUploadedFile(opened,'package-lock.json')).findings,[rule]);
  } finally {
    opened.fill(0);
    sample.fill(0);
  }
  const unsigned = {...sealed,frame:{...sealed.frame,sig_pq:null}};
  assert.throws(() => receiver.unwrapPayload(unsigned), /refusing a frame/);
});

test('workspace dependencies need explicit local link evidence and canonical nested package paths', async () => {
  const workspace = 'packages/synthetic-workspace';
  const nested = workspace + '/node_modules/@scope/second';
  const deps = {
    [workspace]:{name:'synthetic-workspace',version:'1.0.0'},
    [nested]:dep(plaintext),
  };
  const linked = {...deps,'node_modules/synthetic-workspace':{resolved:workspace,link:true}};
  const accepted = await reviewUploadedFile(fixture(3,linked,['packages/*']),'package-lock.json');
  assert.deepEqual(accepted.findings,[rule]);
  for (const input of [
    fixture(3,deps,['packages/*']),
    fixture(3,linked),
    fixture(3,linked,['unrelated/*']),
    fixture(3,{...deps,'node_modules/synthetic-workspace':{resolved:'../packages/synthetic-workspace',link:true}},['packages/*']),
    fixture(3,{[packagePath + '/trailing/subfolder']:dep(plaintext)}),
    fixture(3,{['node_modules/@scope']:dep(plaintext)}),
    fixture(3,{['node_modules/@scope/second/trailing']:dep(plaintext)}),
    fixture(3,{['node_modules/first/node_modules/@scope/../second']:dep(plaintext)}),
    fixture(3,{[packagePath]:{resolved:plaintext}}),
  ]) {
    assert.deepEqual((await reviewUploadedFile(input,'package-lock.json')).findings, []);
  }
  assert.deepEqual((await reviewUploadedFile(fixture(3,{[packagePath]:dep(plaintext)}),'data.json')).findings, []);
});
