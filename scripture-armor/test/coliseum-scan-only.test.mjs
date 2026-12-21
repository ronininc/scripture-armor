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

test('three remaining local artifact slots run without legacy tool execution', {skip:process.platform!=='darwin'}, async()=>{
 const {scanUploadedColiseumFile}=await import('../tools/ronin/scanner-box/coliseum-file-scan.mjs');
 const header=Buffer.alloc(32);header.write('MDMP',0,'ascii');
 const cases=[
  ['colosseum-a-002','fixture.yml',Buffer.from('attack_technique: fixture\natomic_tests: []\n'),/^boxed-attack-definition$/],
  ['colosseum-d-022','synthetic.dmp',header,/^minidump$/],
  ['colosseum-f-033','synthetic.cs',Buffer.from('using System.Runtime.Serialization.Formatters.Binary;\n// BinaryFormatter fixture; nothing executes\n'),/^dotnet-/],
 ];
 for(const [profileId,name,bytes,expected] of cases){
  const result=await scanUploadedColiseumFile({profileId,name,bytes});
  assert.equal(result.complete,true,JSON.stringify(result));
  assert.ok(result.findings.some(f=>expected.test(f.id)),JSON.stringify(result));
 }
 const unsupported=await scanUploadedColiseumFile({profileId:'colosseum-f-033',name:'unrelated.png',bytes:Buffer.from('plain data')});
 assert.equal(unsupported.complete,false);
});

test('seven former network slots accept only sealed, local reference artifacts', {skip:process.platform!=='darwin'}, async()=>{
 const {scanUploadedColiseumFile}=await import('../tools/ronin/scanner-box/coliseum-file-scan.mjs');
 const cases=[
  ['f-001','fixture.graphql','# __schema marker for review'],
  ['f-004','fixture.graphql','# introspection: true'],
  ['f-007','fixture.json','{"querystring":[]}'],
  ['f-008','fixture.js','// child_process mention in documentation only'],
  ['f-013','fixture.py','# render_template_string mentioned in documentation'],
  ['f-024','fixture.ini','[remote "origin"]'],
  ['j-013','fixture.zone','example.test. 300 IN SOA ns.example.test. admin.example.test. 1 300 300 300 300'],
 ];
 for(const [slot,name,text] of cases){
  const profileId='colosseum-'+slot;
  const r=await scanUploadedColiseumFile({profileId,name,bytes:Buffer.from(text)});
  assert.equal(r.complete,true,JSON.stringify(r));
  assert.ok(r.findings.some(f=>f.id==='boxed-string-indicator'),JSON.stringify(r));
  assert.deepEqual(r.boundary,[]);
 }
});

test('all and only the Coliseum registry slots have a corresponding static file profile', async()=>{
 const {coliseumFileProfiles}=await import('../tools/ronin/scanner-box/coliseum-file-scan.mjs');
 const registry=JSON.parse(fs.readFileSync(new URL('../tool-registry.json',import.meta.url)));
 const slots=registry.tools.filter(x=>x.id.startsWith('colosseum-')).map(x=>x.id).sort();
 const profiles=coliseumFileProfiles().map(x=>x.id).sort();
 assert.equal(slots.length,269);
 assert.deepEqual(profiles,slots);
 assert.equal(new Set(profiles).size,profiles.length);
});
