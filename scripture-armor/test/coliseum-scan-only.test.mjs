import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {runArsenalPass,makeArsenalHumanGate} from '../arsenal-runner.mjs';
import {scanDroppedColiseumFile} from '../tools/ronin/scanner-box/coliseum-file-scan.mjs';
import {PROFILES} from '../tools/ronin/boxed-defense/analyze.mjs';

test('legacy registry calls cannot resolve or execute a target even with prior confirmation',async()=>{
 const target={get url(){assert.fail('must not read target');}};
 const slot={id:'synthetic-slot',toolPath:'test-only',defaultStage:'sandbox-review'};
 const states=[];
 const result=await runArsenalPass({tools:[slot],target,humanGate:makeArsenalHumanGate(),record:(id,stage,state)=>states.push([id,stage,state])});
 assert.deepEqual(states,[[slot.id,slot.defaultStage,'skipped']]);
 assert.deepEqual([result.called,result.ran,result.gated],[0,0,true]);
});

test('fixed file scan rejects URLs, missing profiles, and install-path aliases',async()=>{
 const profileId=PROFILES.profiles.find(p=>p.kind==='report-template').id;
 await assert.rejects(scanDroppedColiseumFile({file:'https://invalid.example/',profileId}),/absolute path/);
 await assert.rejects(scanDroppedColiseumFile({file:'/never-open',profileId:'unknown'}),/registered defensive/);
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'armor-file-only-'));
 try{
  const original=path.join(root,'fixture.txt'),symlink=path.join(root,'alias.txt');
  fs.writeFileSync(original,'synthetic report template\n');
  fs.symlinkSync(original,symlink);
  await assert.rejects(scanDroppedColiseumFile({file:symlink,profileId}),{code:'ELOOP'});
  if(process.platform==='darwin'){
   const r=await scanDroppedColiseumFile({file:original,profileId});
   assert.equal(r.complete,true);assert.equal(r.fileEvidence.bytes,26);
   assert.ok(r.findings.some(f=>f.id==='boxed-report-template'));
  }
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});
