import test from 'node:test';import assert from 'node:assert/strict';import fs from 'node:fs';import os from 'node:os';import path from 'node:path';import crypto from 'node:crypto';
import {verifyRuntimeReuse,collectBundleRecords} from '../build-standalone.mjs';
test('explicit runtime reuse binds all bytes and refuses missing, tampered, extra and denied paths',()=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'armor-runtime-reuse-'));
 try {const g=path.join(dir,'g'),j=path.join(dir,'j'),m=path.join(dir,'manifest.json');fs.mkdirSync(path.join(g,'Ghidra'),{recursive:true});fs.mkdirSync(j);fs.writeFileSync(path.join(g,'Ghidra/application.properties'),'application.version=12.2\n');fs.writeFileSync(path.join(j,'java'),'fixture');
 const refresh=()=>{fs.writeFileSync(m,JSON.stringify({schema:'scripture-armor.verified-runtime-reuse/1',ghidra:collectBundleRecords(g),jdk:collectBundleRecords(j)}));return crypto.createHash('sha256').update(fs.readFileSync(m)).digest('hex');};let sha=refresh();const run=()=>verifyRuntimeReuse({manifestPath:m,sha256:sha,ghidraHome:g,jdkHome:j});assert.ok(run());
 assert.throws(()=>verifyRuntimeReuse({manifestPath:m,sha256:'0'.repeat(64),ghidraHome:g,jdkHome:j}),/digest/);
 fs.writeFileSync(path.join(j,'java'),'tamper');assert.throws(run,/tree differs/);fs.rmSync(path.join(j,'java'));assert.throws(run,/tree differs/);fs.writeFileSync(path.join(j,'java'),'fixture');fs.writeFileSync(path.join(j,'extra'),'extra');assert.throws(run,/tree differs/);fs.rmSync(path.join(j,'extra'));fs.mkdirSync(path.join(g,'docs'));fs.writeFileSync(path.join(g,'docs','x'),'denied');sha=refresh();assert.throws(run,/denied runtime path/);
 }finally{fs.rmSync(dir,{recursive:true,force:true});}
});
