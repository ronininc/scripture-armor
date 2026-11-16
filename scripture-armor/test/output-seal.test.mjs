import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {generateIdentityRecord,identityFromRecord,parseScriptureFile,verifyFrameSignature,unsealFileKey,openSealedFile,armorDecode} from '../armor.mjs';
import {sealGeneratedOutput,OUTPUT_SCHEMA,MAX_OUTPUT_BYTES} from '../output-seal.mjs';
const owner=identityFromRecord(generateIdentityRecord('synthetic-provider')),recipientId=identityFromRecord(generateIdentityRecord('synthetic-recipient'));
export const publicIdentity=id=>Object.fromEntries(Object.entries({x25519:id.sealPriv,ed25519:id.signPriv,mlkem768:id.kemPriv,mldsa65:id.mldsaPriv}).map(([n,k])=>[n,crypto.createPublicKey(k).export({format:'der',type:'spki'}).toString('base64')]));
const request=plain=>({audience:'kingmaker.output/1',challenge:crypto.randomBytes(32).toString('hex'),language:'javascript',plaintext:plain.toString('base64'),recipient:publicIdentity(recipientId)});
test('existing v4 hybrid encrypt, dual receipt verification, recipient decrypt byte equality',()=>{
 const plain=Buffer.from('const café = "你好";\n\x00binary\xff','utf8'),req=request(plain),res=sealGeneratedOutput(owner,req,1000);
 assert.equal(res.receipt.inputHash,crypto.createHash('sha256').update(plain).digest('hex'));
 assert.equal(res.receipt.packageHash,crypto.createHash('sha256').update(res.package).digest('hex'));
 const bytes=Buffer.from(OUTPUT_SCHEMA+'\n'+JSON.stringify(res.receipt));
 for(const [name,key] of [['ed25519',owner.signPriv],['mldsa65',owner.mldsaPriv]])assert.equal(crypto.verify(null,bytes,crypto.createPublicKey(key),Buffer.from(res.signatures[name],'base64')),true);
 const {frame,body}=parseScriptureFile(res.package);assert.equal(verifyFrameSignature(frame,body),true);
 const fk=unsealFileKey(recipientId,frame);assert.deepEqual(openSealedFile(fk,frame,armorDecode(body,Buffer.from(frame.armor_seed,'base64'))),plain);fk.fill(0);
 assert.throws(()=>unsealFileKey(owner,frame));
 assert.equal(res.receipt.expiresAt,61000);assert.equal(res.package.includes(plain.toString()),false);
});
test('bounded bytes, canonical encoding, fixed audience/language and recipient types',()=>{
 const req=request(Buffer.from('x'));
 for(const patch of [{audience:'elsewhere'},{language:'../../path'},{challenge:'bad'},{plaintext:'YQ==='},{plaintext:Buffer.alloc(MAX_OUTPUT_BYTES+1).toString('base64')},{recipient:{...req.recipient,mlkem768:req.recipient.ed25519}}])assert.throws(()=>sealGeneratedOutput(owner,{...req,...patch}));
 const max=sealGeneratedOutput(owner,request(Buffer.alloc(MAX_OUTPUT_BYTES,42)));assert.ok(Buffer.byteLength(max.package)<2*1024*1024);
 assert.throws(()=>sealGeneratedOutput({...owner,mldsaPriv:null},req),/hybrid/);
});
