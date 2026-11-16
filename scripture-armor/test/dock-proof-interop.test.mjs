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
