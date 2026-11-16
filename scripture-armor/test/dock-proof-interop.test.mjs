import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {pathToFileURL} from 'node:url';
import {generateIdentityRecord,identityFromRecord} from '../armor.mjs';
import {createDockProof} from '../dock-proof.mjs';
const consumerPath=process.env.ARMOR_DOCK_CONSUMER;
test('independent Kingmaker consumer verifies real Armor hybrid proof and rejects replay', {skip:!consumerPath},async()=>{
 const {createArmorDockChallenge}=await import(pathToFileURL(consumerPath));
 const id=identityFromRecord(generateIdentityRecord('interop-fixture'));
 const publicIdentity=Object.fromEntries(Object.entries({x25519:id.sealPriv,ed25519:id.signPriv,mlkem768:id.kemPriv,mldsa65:id.mldsaPriv}).map(([n,k])=>[n,crypto.createPublicKey(k).export({format:'der',type:'spki'}).toString('base64')]));
 const now=Date.now(); const c=createArmorDockChallenge({publicIdentity,now:()=>now});
 const response=createDockProof(id,c.request,now); const result=c.verify(response); assert.ok(result);
 assert.throws(()=>c.verify(response));
 const other=createArmorDockChallenge({publicIdentity,now:()=>now});
 assert.throws(()=>other.verify({...response,doc:{...response.doc,challenge:other.request.challenge}}));
});

test('independent consumer authenticates real standalone daemon through owner socket', {skip:!consumerPath||process.platform==='win32',timeout:15000},async()=>{
 const fs=await import('node:fs'); const {spawn}=await import('node:child_process');
 const {fileURLToPath}=await import('node:url'); const {createIdentity}=await import('../armor.mjs');
 const {requestStandaloneArmorProof}=await import(pathToFileURL(consumerPath));
 const home=fs.mkdtempSync('/tmp/armor-interop-'),dir=home+'/.scripture-armor';
 const id=createIdentity(dir,'socket-interop-fixture');
 const publicIdentity=Object.fromEntries(Object.entries({x25519:id.sealPriv,ed25519:id.signPriv,mlkem768:id.kemPriv,mldsa65:id.mldsaPriv}).map(([n,k])=>[n,crypto.createPublicKey(k).export({format:'der',type:'spki'}).toString('base64')]));
 fs.cpSync(fileURLToPath(new URL('../',import.meta.url)),home+'/product',{recursive:true});
 fs.writeFileSync(home+'/product/product.json',JSON.stringify({schema:'scripture-armor.product/1',product:'standalone'}));
 const child=spawn(process.execPath,[home+'/product/vaultd.mjs','serve','--identity-dir',dir],{env:{...process.env,HOME:home},stdio:['ignore','pipe','pipe']});
 let diagnostics='';child.stdout.on('data',b=>diagnostics+=b);child.stderr.on('data',b=>diagnostics+=b);
 const exited=new Promise(r=>child.once('exit',r));
 try {
  for(let i=0;i<100&&!fs.existsSync(dir+'/owner/vaultd.sock.owner');i++){if(child.exitCode!==null)break;await new Promise(r=>setTimeout(r,50));}
  assert.ok(fs.existsSync(dir+'/owner/vaultd.sock.owner'),diagnostics);
  const proof=await requestStandaloneArmorProof({publicIdentity,home});assert.ok(proof);
 }finally{child.kill('SIGTERM');await exited;fs.rmSync(home,{recursive:true,force:true});}
});
