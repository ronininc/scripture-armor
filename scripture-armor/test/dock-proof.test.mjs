import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {generateIdentityRecord,identityFromRecord} from '../armor.mjs';
import {createDockProof,dockChallengeTranscript,DOCK_DOMAIN} from '../dock-proof.mjs';
const id = identityFromRecord(generateIdentityRecord('synthetic-dock'));
function challenge() {
  const eph=crypto.generateKeyPairSync('x25519');
  const kem=crypto.encapsulate(crypto.createPublicKey(id.kemPriv));
  const req={audience:'kingmaker.dock/1',challenge:crypto.randomBytes(32).toString('hex'),ephemeralX25519:eph.publicKey.export({format:'der',type:'spki'}).toString('base64'),kemCiphertext:kem.ciphertext.toString('base64')};
  const transcript=dockChallengeTranscript(req);
  const x=crypto.diffieHellman({privateKey:eph.privateKey,publicKey:crypto.createPublicKey(id.sealPriv)});
  const hash=crypto.createHash('sha256').update(transcript).digest();
  const key=Buffer.from(crypto.hkdfSync('sha256',Buffer.concat([x,kem.sharedKey]),hash,Buffer.from('scripture-armor.dock-possession/1'),32));
  return {req,commit:crypto.createHmac('sha256',key).update(transcript).digest('hex')};
}
test('actual hybrid possession and dual signature roundtrip bound to typed identity',()=>{
 const {req,commit}=challenge(), p=createDockProof(id,req,1000);
 assert.equal(p.doc.possessionCommitment,commit); assert.equal(p.doc.expiresAt,61000);
 const bytes=Buffer.from(DOCK_DOMAIN+JSON.stringify(p.doc));
 for(const [name,key] of [['ed25519',id.signPriv],['mldsa65',id.mldsaPriv]]) {
  assert.equal(crypto.verify(null,bytes,crypto.createPublicKey(key),Buffer.from(p.signatures[name],'base64')),true);
  const changed={...p.doc,challenge:'00'.repeat(32)};
  assert.equal(crypto.verify(null,Buffer.from(DOCK_DOMAIN+JSON.stringify(changed)),crypto.createPublicKey(key),Buffer.from(p.signatures[name],'base64')),false);
 }
 assert.deepEqual(Object.keys(p.doc.publicIdentity),['x25519','ed25519','mlkem768','mldsa65']);
 assert.equal(JSON.stringify(p).includes(id.seal_priv),false); assert.equal(JSON.stringify(p).includes(id.kem_priv),false);
});
test('fixed purpose rejects absent hybrid keys, audience, wrong key type, malformed ciphertext',()=>{
 const {req}=challenge();
 for(const patch of [{audience:'arbitrary-message'},{challenge:'bad'},{kemCiphertext:'AA=='},{ephemeralX25519:crypto.createPublicKey(id.signPriv).export({format:'der',type:'spki'}).toString('base64')}]) assert.throws(()=>createDockProof(id,{...req,...patch}));
 assert.throws(()=>createDockProof({...id,kemPriv:null},req),/complete hybrid/);
 assert.throws(()=>createDockProof({...id,mldsaPriv:id.signPriv},req),/complete hybrid/);
});
