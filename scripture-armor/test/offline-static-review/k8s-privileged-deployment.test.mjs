import assert from 'node:assert/strict';
import test from 'node:test';
import { reviewUploadedFile } from '../../offline-static-review/sandbox-review.mjs';

const container = privileged => ({name:'owned-canary-container',image:'owned-canary-image',securityContext:{privileged}});
const deployment = (containers, extra = {}) => ({apiVersion:'apps/v1',kind:'Deployment',
  metadata:{name:'owned-canary-deployment'},spec:{selector:{matchLabels:{app:'fixture'}},
    template:{metadata:{labels:{app:'fixture'}},spec:{containers,...extra}}}});
const text = value => JSON.stringify(value);
const detects = async value => {
  const report=await reviewUploadedFile(Buffer.from(value),'synthetic-deployment.json');
  return report.findings.some(f => f.rule==='K8S_DEPLOYMENT_PRIVILEGED_CONTAINER');
};

test('structural deployment rule distinguishes explicit boolean container settings', async () => {
  assert.equal(await detects(text(deployment([container(true)]))),true);
  assert.equal(await detects(text(deployment([container(false)],{initContainers:[container(true)]}))),true);
  for (const value of [
    deployment([container(false)]), deployment([container('true')]),
    deployment([container(false)],{securityContext:{privileged:true}}),
    {...deployment([container(true)]),kind:'Pod'}, {privileged:true},
    deployment([container(true),{name:'bad-entry'}]), [deployment([container(true)])],
  ]) assert.equal(await detects(text(value)),false);
  assert.equal(await detects('{"kind":"Deployment"'),false);
});
test('actual no-egress sandbox emits one document finding without input names', async () => {
  const bytes=Buffer.from(text(deployment([container(true)],{initContainers:[container(true)]})));
  const report=await reviewUploadedFile(bytes,'owned-canary-file.json');
  assert.deepEqual(report.findings,[{rule:'K8S_DEPLOYMENT_PRIVILEGED_CONTAINER',line:1}]);
  assert.equal(report.targetExecuted,false);
  assert.equal(report.commandAuthority,false);
  assert.equal(report.isolation.network,false);
  assert.equal(JSON.stringify(report).includes('owned-canary'),false);
});
