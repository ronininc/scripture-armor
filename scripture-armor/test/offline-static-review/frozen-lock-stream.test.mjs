import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,open,realpath,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createHash} from 'node:crypto';
import {performance} from 'node:perf_hooks';
import {reviewFrozenLockStream} from '../../offline-static-review/review-frozen-text-stream.mjs';

const expected=[{rule:'NPM_LOCK_PLAINTEXT_DISTRIBUTION',line:1}];
async function review(t,parts){
 const frozenRoot=await realpath(await mkdtemp(join(tmpdir(),'armor-lock-stream-test-')));
 t.after(()=>rm(frozenRoot,{force:true,recursive:true}));
 const name='package-lock.json', file=await open(join(frozenRoot,name),'wx',0o600);
 const hash=createHash('sha256');let n=0;
 try{
  for(const part of parts){
   const b=Buffer.from(part);
   await file.writeFile(b);hash.update(b);n+=b.length;
  }
  await file.chmod(0o400);await file.sync();
 }finally{await file.close();}
 const expectedSha256=hash.digest('hex');
 const start=performance.now(),r=await reviewFrozenLockStream({frozenRoot,name,expectedSha256});
 const seconds=(performance.now()-start)/1000;
 assert.equal(r.eof,true);assert.equal(r.contentSha256,expectedSha256);
 assert.equal(r.byteLength,n);assert.equal(r.sandbox,'macos-seatbelt');
 return {r,seconds,mib:n/1048576};
}
const root={name:'fixture',version:'1.2.3',workspaces:['work/*']};
const insecure={version:'2.3.4',resolved:'http://fixture.invalid/tar'};
const key='work/a/node_modules/@owned/lib/node_modules/sub';
const entries={
 [key]:insecure,
 'node_modules/work-a':{link:true,resolved:'work/a'},
 'work/a':{},
 '':root
};
const doc=(packages=entries,extra={})=>({packages,version:'1.2.3',name:'fixture',lockfileVersion:3,...extra});
test('workspace-bound nested/scoped marker and final binding arrive late',async t=>{
 const block='["'+('x'.repeat(1024))+'",-6.02e+23,false,null],';
 const before=JSON.stringify({'work/a':{}}).slice(1,-1);
 const after=JSON.stringify(doc(Object.fromEntries(Object.entries(entries).filter(([name])=>name!=='work/a')))).slice(13);
 const parts=['{"packages":{',before,',"ignored":{"padding":[',...Array(32).fill(block.repeat(512)),'null]},',after];
 const {r,mib,seconds}=await review(t,parts);
 assert.equal(r.reason,'npm_lock_distribution_only');assert.deepEqual(r.findings,expected);
 assert.equal(JSON.stringify(r).includes('fixture.invalid'),false);
 t.diagnostic(`fsynced generated fixture, possibly warm: ${r.byteLength} bytes in ${seconds.toFixed(9)} s, ${(mib/seconds).toFixed(2)} MiB/s`);
});
test('standalone v2 nested/scoped path without workspace is supported',async t=>{
 const {r}=await review(t,[JSON.stringify(doc({'':root,'node_modules/@owned/lib/node_modules/sub':insecure},{lockfileVersion:2}))]);
 assert.deepEqual(r.findings,expected);
});
test('invalid or missing workspace binding is not a finding',async t=>{
 for(const p of [
  {...entries,'node_modules/work-a':{link:false,resolved:'work/a'}},
  {...entries,'work/a':false},
  {...entries,'':{...root,workspaces:['other/*']}},
  {...entries,[key]:{...insecure,link:true}},
  {...entries,[key]:{...insecure,version:'not-semver'}},
  {...entries,[key]:{...insecure,resolved:'https://fixture.invalid/tar'}}
 ]){
  const {r}=await review(t,[JSON.stringify(doc(p))]);
  assert.equal(r.reason,'npm_lock_distribution_only');assert.deepEqual(r.findings,[]);
 }
});
test('unsupported version/root mismatch, duplicate, truncation, excess width unscanned',async t=>{
 const json=JSON.stringify(doc());
 for(const input of [JSON.stringify(doc(entries,{lockfileVersion:'3'})),JSON.stringify(doc(entries,{name:'wrong'})),
  json.replace('"name":"fixture"','"name":"fixture","name":"fixture"'),json.slice(0,-1),
  '{"overflow":"'+('a'.repeat(16385))+'",'+json.slice(1),
  JSON.stringify(doc(Object.assign({'':root},Object.fromEntries(Array.from({length:4096},(_,i)=>['k'+i,{}])))))]){
  const {r}=await review(t,[input]);assert.equal(r.reason,'npm_lock_not_scanned');assert.deepEqual(r.findings,[]);
 }
});
