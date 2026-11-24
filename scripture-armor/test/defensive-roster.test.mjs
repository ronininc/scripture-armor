import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {assertRequiredDefensiveRoster,reconcileDefensiveRoster,REQUIRED_DEFENSIVE_TOOLS} from '../defensive-roster.mjs';

test('every imported registry entry has exactly one evidence-only disposition and reason',()=>{const rows=reconcileDefensiveRoster();assert.equal(rows.length,267);assert.equal(new Set(rows.map(x=>x.id)).size,267);assert.ok(rows.every(row=>['required','duplicate','unsupported','excluded'].includes(row.disposition)&&row.reason));assert.deepEqual(Object.fromEntries(['required','duplicate','unsupported','excluded'].map(kind=>[kind,rows.filter(row=>row.disposition===kind).length])),{required:3,duplicate:0,unsupported:1,excluded:263});assert.deepEqual(rows.filter(x=>x.disposition==='required').map(x=>x.id),Object.keys(REQUIRED_DEFENSIVE_TOOLS));assert.ok(rows.filter(x=>x.inventoryOnly).every(x=>x.disposition==='excluded'));});

test('acceptance fails when a required implementation is absent or only a label',()=>{const root=fs.mkdtempSync(path.join(os.tmpdir(),'armor-roster-'));try{assert.throws(()=>assertRequiredDefensiveRoster(root),/packaged implementation missing/);for(const file of ['review-worker.mjs','agnostic-review.mjs','review-presentation.mjs','scan.mjs'])fs.writeFileSync(path.join(root,file),'');fs.mkdirSync(path.join(root,'rea'));for(const file of ['rea.mjs','rea-rules.mjs'])fs.writeFileSync(path.join(root,'rea',file),'');assert.throws(()=>assertRequiredDefensiveRoster(root),/only a display label/);fs.writeFileSync(path.join(root,'review-worker.mjs'),Object.keys(REQUIRED_DEFENSIVE_TOOLS).map(id=>`tool:'${id}'`).join('\n'));assert.equal(assertRequiredDefensiveRoster(root).counts.required,3);}finally{fs.rmSync(root,{recursive:true,force:true});}});
