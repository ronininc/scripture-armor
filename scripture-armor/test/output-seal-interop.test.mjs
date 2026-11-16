import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import {spawn} from 'node:child_process';
import {pathToFileURL,fileURLToPath} from 'node:url';
import {createIdentity,identityFromRecord,generateIdentityRecord,parseScriptureFile,unsealFileKey,openSealedFile,armorDecode} from '../armor.mjs';
import {sealGeneratedOutput} from '../output-seal.mjs';
const consumerPath=process.env.ARMOR_OUTPUT_CONSUMER;
const publicIdentity=id=>Object.fromEntries(Object.entries({x25519:id.sealPriv,ed25519:id.signPriv,mlkem768:id.kemPriv,mldsa65:id.mldsaPriv}).map(([n,k])=>[n,crypto.createPublicKey(k).export({format:'der',type:'spki'}).toString('base64')]));
test('actual standalone socket encrypt → independent consumer receipt verify → byte-exact recipient decrypt', {skip:!consumerPath||process.platform==='win32',timeout:15000},async()=>{
 const {requestStandaloneArmorSeal,createArmorOutputChallenge}=await import(pathToFileURL(consumerPath));
 const home=fs.mkdtempSync('/tmp/armor-seal-'),dir=home+'/.scripture-armor';
 const id=createIdentity(dir,'socket-provider-fixture'),receiver=identityFromRecord(generateIdentityRecord('recipient-fixture'));
 fs.cpSync(fileURLToPath(new URL('../',import.meta.url)),home+'/product',{recursive:true});
 fs.writeFileSync(home+'/product/product.json',JSON.stringify({schema:'scripture-armor.product/1',product:'standalone'}));
 const child=spawn(process.execPath,[home+'/product/vaultd.mjs','serve','--identity-dir',dir],{env:{...process.env,HOME:home},stdio:['ignore','pipe','pipe']});
 let diagnostics='';child.stdout.on('data',b=>diagnostics+=b);child.stderr.on('data',b=>diagnostics+=b);const exited=new Promise(r=>child.once('exit',r));
 try {
  for(let i=0;i<100&&!fs.existsSync(dir+'/owner/vaultd.sock.owner');i++){if(child.exitCode!==null)break;await new Promise(r=>setTimeout(r,50));}
  assert.ok(fs.existsSync(dir+'/owner/vaultd.sock.owner'),diagnostics);
  const bytes=Buffer.from('generated source\nconst π = "你好";\n');
  const options={bytes,language:'javascript',recipient:publicIdentity(receiver),publicIdentity:publicIdentity(id),home};
  const verified=await requestStandaloneArmorSeal(options);
  const {frame,body}=parseScriptureFile(verified.packageBytes.toString());const fk=unsealFileKey(receiver,frame);
  assert.deepEqual(openSealedFile(fk,frame,armorDecode(body,Buffer.from(frame.armor_seed,'base64'))),bytes);fk.fill(0);
  const c=createArmorOutputChallenge(options),response=sealGeneratedOutput(id,c.request);assert.ok(c.verify(response));assert.throws(()=>c.verify(response));
  const tamper=createArmorOutputChallenge(options),r=sealGeneratedOutput(id,tamper.request);assert.throws(()=>tamper.verify({...r,package:r.package+'tamper'}));
 }finally {child.kill('SIGTERM');await exited;fs.rmSync(home,{recursive:true,force:true});}
});
