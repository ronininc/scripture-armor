import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {reviewUploadedFile} from '../sandbox-review.mjs';
import {createDefensiveCheckRecorder,registryCounts} from '../defensive-check-activity.mjs';
import {toolActivityRows} from '../dashboard-view.mjs';

const registry=JSON.parse(fs.readFileSync(new URL('../tool-registry.json',import.meta.url),'utf8'));

test('two harmless local fixtures run sequentially and reports match terminal events by link',async()=>{
 const fixtures=[{link:'fixture://first',name:'first.txt',bytes:Buffer.from('harmless first fixture\n')},{link:'fixture://second',name:'second.js',bytes:Buffer.from('const harmless = true;\n')}],feed=[],reports=[],calls=[];let active=0,peak=0;
 for(const fixture of fixtures){active++;peak=Math.max(peak,active);calls.push(fixture.link);const recorder=createDefensiveCheckRecorder({scan:'fixture-run',link:fixture.link,label:fixture.name,emit:event=>feed.unshift({type:'tool-activity',...event})});await reviewUploadedFile(fixture.bytes,fixture.name,{onProgress:recorder.progress});reports.push(recorder.report());active--;}
 assert.equal(peak,1);assert.deepEqual(calls,fixtures.map(x=>x.link));
 const terminal=toolActivityRows(feed,registry);assert.deepEqual(terminal.links.map(x=>x.link),fixtures.map(x=>x.link));
 for(const report of reports){const rows=terminal.links.find(x=>x.link===report.link).rows;assert.deepEqual(rows.map(x=>({id:x.toolId,state:x.state,status:x.status})),report.checks.map(x=>({id:x.id,state:x.state,status:x.status})));assert.deepEqual(report.checks.map(x=>x.id),['format-inspection','source-scan','rea-inspection']);assert.ok(report.checks.every(x=>x.state==='completed'));}
 assert.equal(feed.some(event=>event.toolId.startsWith('colosseum-')),false);
});

test('catalog-only and local-file-only IDs cannot emit link activity',()=>{const emitted=[],recorder=createDefensiveCheckRecorder({scan:'s',link:'fixture://one',emit:event=>emitted.push(event)});assert.equal(recorder.progress({tool:'colosseum-a-001',phase:'done'}),false);assert.equal(recorder.progress({tool:'binary-analysis',phase:'done'}),false);assert.equal(recorder.progress({tool:'format-inspection',phase:'done',detail:'ok'}),true);assert.deepEqual(emitted.map(x=>x.toolId),['format-inspection']);assert.deepEqual(registryCounts(registry),{total:267,live:4,catalogOnly:262,unverified:1});});

test('native batch reuses one scan ID and the returned review carries the exact check report',()=>{const controls=fs.readFileSync(new URL('../review-controls.mjs',import.meta.url),'utf8'),dashboard=fs.readFileSync(new URL('../dashboard.mjs',import.meta.url),'utf8');assert.match(controls,/runWebTestJob\(job,scanId\)/);assert.match(controls,/postMessage\(\{url:job\.url,scanId,linkLabel:job\.label\|\|job\.url\}\)/);assert.match(dashboard,/review\.defensiveChecks=checkRecorder\.report\(\)/);assert.match(dashboard,/invalid or non-live tool activity/);});
