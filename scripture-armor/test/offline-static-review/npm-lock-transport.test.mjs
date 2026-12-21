import assert from 'node:assert/strict';
import test from 'node:test';
import {reviewUploadedFile} from '../../offline-static-review/sandbox-review.mjs';
import {generateIdentityRecord, identityFromRecord, parsePublicBlock, publicBlock} from '../../armor.mjs';
import {createPqcWrapCore} from '../../pqc-wrap.mjs';

function fixture(version, deps = {}) {
  return Buffer.from(JSON.stringify({
    name:'synthetic-lock-fixture', lockfileVersion:version, packages:{'':{},...deps},
  },null,2));
}

const rule = {rule:'NPM_LOCK_PLAINTEXT_DISTRIBUTION',line:1};
const packagePath = 'node_modules/synthetic-dependency';
const plaintext = 'http://package-distribution.invalid/PRIVATE-CANARY.tgz';

test('offline worker reports plaintext npm v2/v3 distribution metadata without exposing names or URLs', async () => {
  for (const version of [2,3]) {
    const input=fixture(version, {
      [packagePath]:{resolved:plaintext},
      [packagePath + '/node_modules/second']:{resolved:plaintext},
    });
    const result=await reviewUploadedFile(input,'package-lock.json');
    assert.deepEqual(result.findings,[rule]);
    assert.equal(JSON.stringify(result).includes('PRIVATE-CANARY'),false);
    assert.equal(JSON.stringify(result).includes('synthetic-dependency'),false);
    assert.equal(result.targetExecuted,false);
    assert.equal(result.isolation.network,false);
  }
});

test('lockfile policy leaves HTTPS, local links, malformed metadata and unrelated JSON unclassified', async () => {
  for(const input of [
    fixture(3,{[packagePath]:{resolved:'https://package-distribution.invalid/synthetic.tgz'}}),
    fixture(3,{[packagePath]:{resolved:'../local-project',link:true}}),
    fixture(3,{[packagePath]:{resolved:plaintext,link:true}}),
    fixture(3,{[packagePath]:{resolved:'http://'}}),
    fixture(3,{'my-description':{resolved:plaintext}}),
    fixture(1,{[packagePath]:{resolved:plaintext}}),
    Buffer.from(JSON.stringify({lockfileVersion:3,packages:{[packagePath]:{resolved:plaintext}}})),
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
  const sample = fixture(3,{[packagePath]:{resolved:plaintext}});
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
