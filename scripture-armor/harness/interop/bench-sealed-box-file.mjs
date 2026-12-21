import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {runInBox} from '../../tools/ronin/scanner-box/scanner-box.mjs';
import {PROFILES} from '../../tools/ronin/boxed-defense/analyze.mjs';
const p=PROFILES.profiles.find(p=>p.kind==='report-template'&&/^colosseum-[a-z]-[0-9]{3}$/.test(p.id));
assert.ok(p);
const dir=process.argv[2], mib=Number(process.argv[3]);
assert.ok(dir && Number.isSafeInteger(mib) && mib>0 && mib<=1024, 'Supply an empty scratch directory and a size from 1 to 1024 MiB');
const source=path.join(dir,'owned-'+mib+'.txt');
const block=Buffer.alloc(256*1024,65), marker=Buffer.from('\nsynthetic report template\n'), h=createHash('sha256');
const fd=fs.openSync(source,'wx',0o600);
try{
 for(let i=0;i<mib*4;i++){
  if(i===mib*4-1)marker.copy(block,block.length-marker.length);
  assert.equal(fs.writeSync(fd,block),block.length);h.update(block);
 }
 fs.fsyncSync(fd);
}finally{fs.closeSync(fd);}
const expected=h.digest('hex');
const denied=await runInBox({module:'format-inspection',boxedFile:{fd:8,name:'owned.txt'},workerArgs:['--profile',p.id]});
assert.equal(denied.attempted,false);
const read=fs.openSync(source,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);
try{
 const start=performance.now();
 const r=await runInBox({module:'boxed-defense',boxedFile:{fd:read,name:'owned.txt'},workerArgs:['--profile',p.id],timeoutMs:90000});
 const seconds=(performance.now()-start)/1000;
 const detected=r.findings?.some(f=>f.id==='boxed-report-template')??false;
 console.log(JSON.stringify({MiB:mib,seconds,sealMilliseconds:r.sealMilliseconds,MiBps:mib/seconds,contained:r.contained,attempted:r.attempted,timedOut:r.timedOut,
   exitCode:r.exitCode,eof:r.fileEvidence?.eof??false,bytes:r.fileEvidence?.bytes??0,digestMatched:r.fileEvidence?.sha256===expected,
   tailMarker:detected,boundary:r.boundary?.map(x=>x.id)??[],reason:r.reason??null,stderr:r.stderrPreview?.slice(0,160)??null}));
 assert.equal(r.fileEvidence?.bytes,mib*1024**2);
 assert.equal(r.fileEvidence.sha256,expected);
 assert.equal(r.fileEvidence.eof,true);
 assert.equal(r.contained,true);assert.equal(r.exitCode,0);assert.equal(detected,true);
 if(mib===1024)assert.ok(mib/seconds>16,'end-to-end includes sealing, unsealing and analysis');
}finally{fs.closeSync(read);fs.unlinkSync(source);}
