import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
import {reviewUploadedFile} from '../../sandbox-review.mjs';

const worker = fileURLToPath(new URL('../../sandbox-review-static-worker.mjs',import.meta.url));
function run(data, hint='auto') {
  const child = spawnSync(process.execPath,[worker,hint],{input:data,encoding:'utf8',timeout:5000});
  assert.equal(child.status,0);
  assert.equal(child.stderr,'');
  return JSON.parse(child.stdout);
}

test('fixed worker emits only rule ids and line numbers, never input text', () => {
  const data = '-----BEGIN PRIVATE KEY-----\nFAKE_CANARY\n"verify_tls": false\nDEBUG=true\n';
  const report = run(data);
  assert.deepEqual(report,{reason:'narrow_static_checks_only',findings:[
    {rule:'PRIVATE_KEY_HEADER',line:1},
    {rule:'TLS_VERIFY_DISABLED',line:3},
    {rule:'DEBUG_ENABLED',line:4}
  ],moreFindings:false});
});
test('fixture that looks executable is treated only as text', () => {
  const fake = '#!/usr/bin/env node\nthrow new Error("not intended to execute");\n';
  assert.equal(run(fake).reason,'narrow_static_checks_only');
});
test('container and unsupported bytes never become a scan verdict', () => {
  for (const report of [run('debug=true','container'),run(Buffer.from('504b0304','hex'))])
    assert.deepEqual(report,{reason:'container_not_scanned',findings:[],moreFindings:false});
  assert.deepEqual(run(Buffer.from([0xff,0xfe,0])),{reason:'unsupported_text',findings:[],moreFindings:false});
});
test('line, text, and finding output limits apply', () => {
  assert.equal(run(Buffer.alloc(1024*1024+1,97)).reason,'text_limits_exceeded');
  assert.equal(run('z'.repeat(8193)).reason,'text_limits_exceeded');
  assert.equal(run('\n'.repeat(10001)).reason,'text_limits_exceeded');
  const repeated = run('DEBUG=true\n'.repeat(26));
  assert.equal(repeated.moreFindings,true);
  assert.equal(repeated.findings.length,25);
});
test('launcher rejects privileges, caller options, empty and malformed inputs', async () => {
  const bytes = Buffer.from('DEBUG=true');
  await assert.rejects(reviewUploadedFile(bytes,'test',{readRoots:['/']}),/no extra read roots/);
  await assert.rejects(reviewUploadedFile(bytes,'test',{retentionIdentityDir:'/'}),/no extra read roots/);
  await assert.rejects(reviewUploadedFile(bytes,'test',{protectedRoots:[]}),/no extra read roots/);
  await assert.rejects(reviewUploadedFile(bytes,'a\nb'),/bounded file/);
  await assert.rejects(reviewUploadedFile(Buffer.alloc(0),'test'),/bounded file/);
});
test('native launcher either issues a constrained receipt or fails closed', async t => {
  const bytes = Buffer.from('DEBUG=true');
  let receipt;
  try {
    receipt = await reviewUploadedFile(bytes,'synthetic.txt',{readRoots:[],retentionIdentityDir:null});
  } catch (error) {
    assert.match(error.message,/OS sandbox review unavailable or invalid; no review receipt/);
    t.diagnostic('Seatbelt review unavailable on this execution host; no confinement proof.');
    return;
  }
  assert.equal(process.platform,'darwin');
  assert.equal(receipt.status,'limited');
  assert.equal(receipt.contentSha256,createHash('sha256').update(bytes).digest('hex'));
  assert.deepEqual(receipt.findings,[{rule:'DEBUG_ENABLED',line:1}]);
  assert.deepEqual(receipt.isolation,
    {network:false,vault:false,ownerKeysCopied:false,workspaceDestroyedOnReturn:true});
  assert.equal(receipt.targetExecuted,false);
  assert.equal(receipt.commandAuthority,false);
  t.diagnostic('A benign worker completed through Seatbelt. Denial properties require separate host verification.');
});
