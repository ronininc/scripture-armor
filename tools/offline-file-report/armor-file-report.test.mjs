import {test} from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {mkdtempSync,rmSync,writeFileSync,symlinkSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
const cli=fileURLToPath(new URL('./armor-file-report.mjs',import.meta.url));
const reviewer=`
import {createHash} from 'node:crypto';
export async function reviewUploadedFile(bytes,name,options) {
  if(options.readRoots.length || options.retentionIdentityDir!==null) throw Error('unsafe options');
  return {
    schema:'scripture-armor.file-review/1',contentSha256:createHash('sha256').update(bytes).digest('hex'),
    status:'reviewed_static',findings:[{secret:'fixture-only'}],limitations:[],
    targetExecuted:false,commandAuthority:false,sandbox:'macos-seatbelt',
    isolation:{network:false,vault:false,ownerKeysCopied:false,workspaceDestroyedOnReturn:true}
  };
}`;
function fixture(t,module=reviewer) {
  const root=mkdtempSync(join(tmpdir(),'armor-file-report-test-'));
  t.after(()=>rmSync(root,{recursive:true,force:true}));
  const file=join(root,'sample.txt');
  writeFileSync(file,'inert test input');
  if(module) writeFileSync(join(root,'sandbox-review.mjs'),module);
  return {file,root,run:(f=file)=>spawnSync(process.execPath,[cli,root,f],{encoding:'utf8',timeout:5000})};
}
test('emits only a bounded summary for a matching receipt', t=>{
  const {run}=fixture(t);const x=run();
  assert.equal(x.status,0);const out=JSON.parse(x.stdout);
  assert.equal(out.targetExecuted,false);assert.equal(out.findingCount,1);
  assert.equal(out.byteLength,16);assert.doesNotMatch(x.stdout,/fixture-only|inert test input/);
});
test('refuses an invalid receipt or absent reviewer', t=>{
  for(const m of [reviewer.replace('network:false','network:true'),'']) {
    const x=fixture(t,m).run();assert.equal(x.status,2);assert.equal(x.stdout,'');
  }
});
test('refuses symlink and directory inputs', t=>{
  const {root,file,run}=fixture(t);const link=join(root,'link.txt');symlinkSync(file,link);
  for(const p of [link,root]) {const x=run(p);assert.equal(x.status,2);assert.equal(x.stdout,'');}
});
