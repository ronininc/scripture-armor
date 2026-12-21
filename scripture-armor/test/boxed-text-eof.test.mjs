import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {analyzeBoxedTree,PROFILES} from '../tools/ronin/boxed-defense/analyze.mjs';
const root=fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(),'armor-literal-test-')));
try{
 const profiles=PROFILES.profiles;
 const generic=profiles.find(p=>!['secret-scan','credential-exposure','sudoers','forensic','sbom','attack-definition','report-template','lsass-indicator','graphql-schema','ike-config','snmp-config'].includes(p.kind)&&p.stringIndicators?.some(s=>/^[A-Za-z0-9 ]{4,28}$/.test(s)));
 const marker=generic.stringIndicators.find(s=>/^[A-Za-z0-9 ]{4,28}$/.test(s));
 const f=path.join(root,'owned-fixture.txt'), io=fs.openSync(f,'wx',0o600);
 const MiB=1024*1024, total=8*MiB;
 // Real populated file, exact 8 MiB with an indicator crossing the last 256 KiB boundary.
 const block=Buffer.alloc(256*1024,0x41);const first=Buffer.from(marker.slice(0,2));const spill=Buffer.from(marker.slice(2));
 for(let i=0;i<32;i++){
  const data=i===30?Buffer.concat([block.subarray(0,block.length-first.length),first]):i===31?Buffer.concat([spill,block.subarray(spill.length)]):block;
  assert.equal(fs.writeSync(io,data),block.length);
 }
 fs.fsyncSync(io);fs.closeSync(io);
 assert.equal(fs.statSync(f).size,total);
 const start=performance.now();
 const result=analyzeBoxedTree(root,generic.id);
 const rate=8/((performance.now()-start)/1000);
 assert.ok(result.some(x=>x.id==='boxed-string-indicator'));
 assert.ok(!result.some(x=>x.id==='boxed-content-not-verified'||x.id==='boxed-defense-clean'));
 const special=profiles.find(p=>p.kind==='secret-scan');
 const negative=analyzeBoxedTree(root,special.id);
 assert.ok(!negative.some(x=>x.id==='boxed-specialized-check-not-verified'||x.id==='boxed-plaintext-secret-key'));
 console.log(JSON.stringify({test:'existing boxed text path finds cross-chunk marker near EOF',bytes:total,MiBps:rate,
  specializedNegativePassed:true,patternsChecked:generic.stringIndicators.length,profileCount:profiles.length}));
}finally{fs.rmSync(root,{recursive:true,force:true});}
