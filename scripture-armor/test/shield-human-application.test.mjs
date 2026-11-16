import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {authorizeApplication,applicationDigest} from '../shield-loop.mjs';
import {loadGenerated,saveGenerated} from '../shield-eval.mjs';
async function fixture(fn){const stateDir=fs.mkdtempSync(path.join(os.tmpdir(),'armor-human-gate-'));try{await fn({stateDir},loadGenerated(stateDir));}finally{fs.rmSync(stateDir,{recursive:true,force:true});}}
const candidate={cycle_id:'synthetic',layers:[{shape:'scan-root',root:'/owned/fixture'}]};
test('no adapter or caller supplied boolean cannot authorize; no configuration writes',()=>fixture(async(ctx,gen)=>{assert.equal((await authorizeApplication({...ctx,approved:true},candidate,gen)).approved,false);assert.deepEqual(fs.readdirSync(ctx.stateDir),[]);}));
test('denied/wrong digest and unapproved root cannot authorize',()=>fixture(async(ctx,gen)=>{for(const approval of [{approved:false},{approved:true,digest:'wrong',scanRoots:['/owned/fixture']},{approved:true,digest:applicationDigest(candidate,gen),scanRoots:['/other']}])assert.equal((await authorizeApplication({...ctx,authorizeApplication:async()=>approval},candidate,gen)).approved,false);assert.deepEqual(fs.readdirSync(ctx.stateDir),[]);}));
test('authenticated host approval for exact candidate and exact root succeeds without writes',()=>fixture(async(ctx,gen)=>{assert.equal((await authorizeApplication({...ctx,authorizeApplication:async({digest,scanRoots})=>({approved:true,digest,scanRoots})},candidate,gen)).approved,true);assert.deepEqual(fs.readdirSync(ctx.stateDir),[]);}));
test('scope traversal and root expansion rejected even with permissive adapter',()=>fixture(async(ctx,gen)=>{for(const root of ['/','relative','/owned/../other'])assert.equal((await authorizeApplication({...ctx,authorizeApplication:async q=>({approved:true,...q})},{...candidate,layers:[{shape:'scan-root',root}]},gen)).approved,false);}));
test('candidate mutation or active state drift invalidates approval',()=>fixture(async(ctx,gen)=>{const copy=structuredClone(candidate);assert.equal((await authorizeApplication({...ctx,authorizeApplication:async q=>{copy.layers[0].root='/elsewhere';return {approved:true,digest:q.digest,scanRoots:q.scanRoots};}},copy,gen)).approved,false);assert.equal((await authorizeApplication({...ctx,authorizeApplication:async q=>{saveGenerated(ctx.stateDir,{...gen,scanRoots:['/changed']});return {approved:true,digest:q.digest,scanRoots:q.scanRoots};}},candidate,gen)).approved,false);}));
