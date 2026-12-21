import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,open,realpath,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createHash} from 'node:crypto';
import {performance} from 'node:perf_hooks';
import {reviewFrozenKubeStream} from '../../offline-static-review/review-frozen-text-stream.mjs';

const fixed={metadata:{name:'owned fixture'},apiVersion:'apps/v1',kind:'Deployment',
 spec:{selector:{},template:{spec:{containers:[{name:'test',image:'owned:test',
 securityContext:{privileged:true}}]}}}};
const json=JSON.stringify(fixed);
const expected=[{rule:'K8S_DEPLOYMENT_PRIVILEGED_CONTAINER',line:1}];
async function review(t,parts){
 const frozenRoot=await realpath(await mkdtemp(join(tmpdir(),'armor-kube-stream-test-')));
 t.after(()=>rm(frozenRoot,{force:true,recursive:true}));
 const name='fixture.json', file=await open(join(frozenRoot,name),'wx',0o600);
 const hash=createHash('sha256');let n=0;
 try{
  for(const part of parts){
   const b=Buffer.from(part);
   await file.writeFile(b);hash.update(b);n+=b.length;
  }
  await file.chmod(0o400);await file.sync();
 }finally{await file.close();}
 const expectedSha256=hash.digest('hex');
 const start=performance.now(),r=await reviewFrozenKubeStream({frozenRoot,name,expectedSha256});
 const seconds=(performance.now()-start)/1000;
 assert.equal(r.eof,true);assert.equal(r.contentSha256,expectedSha256);
 assert.equal(r.byteLength,n);assert.equal(r.sandbox,'macos-seatbelt');
 return {r,seconds,mib:n/1048576};
}
test('late fields after 16 MiB of owned synthetic syntax; full hashes and fixed result',async t=>{
 const block='["'+('x'.repeat(1024))+'",-6.02e+23,false,null],';
 const parts=['{"ignored":[',...Array(32).fill(block.repeat(512)),'null],',json.slice(1)];
 const {r,mib,seconds}=await review(t,parts);
 assert.equal(r.reason,'kube_declaration_only');assert.deepEqual(r.findings,expected);
 t.diagnostic(`fsynced generated fixture, possibly warm: ${r.byteLength} bytes in ${seconds.toFixed(9)} s, ${(mib/seconds).toFixed(2)} MiB/s`);
});
test('key escapes, actual boolean and init containers; never raw names',async t=>{
 const init={...fixed,spec:{selector:{},template:{spec:{containers:[{name:'fixture',image:'test'}],
 initContainers:fixed.spec.template.spec.containers}}}};
 const content=JSON.stringify(init).replace('privileged','privileg\\u0065d');
 const {r}=await review(t,[content]);assert.deepEqual(r.findings,expected);
 assert.equal(JSON.stringify(r).includes('fixture'),false);
});
test('missing and false are not positive findings',async t=>{
 const {r}=await review(t,[json.replace('true','false')]);
 assert.equal(r.reason,'kube_declaration_only');assert.deepEqual(r.findings,[]);
});
test('wrong declaration, duplicates, truncation, trailing syntax, invalid utf8 and width all unscanned',async t=>{
 for(const input of [json.replace('true','"true"'),json.replace('"privileged":true','"privileged":true,"privileg\\u0065d":false'),
  json.replace('apps/v1','apps/v2'),json.slice(0,-1),json+' false',Buffer.concat([Buffer.from(json),Buffer.from([255])]),
  '{"more":"'+('a'.repeat(16385))+'",'+json.slice(1),json.replace('{}','{"bad":[1,]}')]){
  const {r}=await review(t,[input]);assert.equal(r.reason,'kube_json_not_scanned');assert.deepEqual(r.findings,[]);
 }
});
