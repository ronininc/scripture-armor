// Fixed-purpose, bounded creation sealing. Authorization by the owner socket;
// paid/fleet authority is a separate consumer gate, never inferred here.
import crypto from 'node:crypto';
import {sealPlaintext} from './armor.mjs';
export const OUTPUT_SCHEMA='scripture-armor.output-receipt/1';
export const OUTPUT_AUDIENCE='kingmaker.output/1';
export const MAX_OUTPUT_BYTES=262144;
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
const types={x25519:'x25519',ed25519:'ed25519',mlkem768:'ml-kem-768',mldsa65:'ml-dsa-65'};
function pubIdentity(source, privateKeys=false) {
 const canonical={},keys={};
 for(const [name,type] of Object.entries(types)) {
  let key;
  if(privateKeys) { const k=source[name];if(!k||k.type!=='private'||k.asymmetricKeyType!==type)throw Error('complete hybrid identity required');key=crypto.createPublicKey(k); }
  else {
   const s=source?.[name];if(typeof s!=='string'||s.length>8192||!/^[A-Za-z0-9+/]+={0,2}$/.test(s))throw Error('invalid recipient');
   const bytes=Buffer.from(s,'base64');if(bytes.toString('base64')!==s)throw Error('invalid recipient');
   key=crypto.createPublicKey({key:bytes,format:'der',type:'spki'});
   if(key.asymmetricKeyType!==type)throw Error('recipient key type mismatch');
  }
  canonical[name]=key.export({format:'der',type:'spki'}).toString('base64');keys[name]=key;
  if(!privateKeys&&canonical[name]!==source[name])throw Error('noncanonical recipient');
 }
 return {canonical,keys};
}
export function sealGeneratedOutput(id,req,now=Date.now()) {
 if(req.audience!==OUTPUT_AUDIENCE||typeof req.challenge!=='string'||!/^[0-9a-f]{64}$/.test(req.challenge)||typeof req.language!=='string'||!/^[A-Za-z0-9_.+-]{1,64}$/.test(req.language))throw Error('invalid output request');
 if(!Number.isSafeInteger(now)||now<0)throw Error('invalid receipt time');
 if(typeof req.plaintext!=='string'||req.plaintext.length>Math.ceil(MAX_OUTPUT_BYTES/3)*4||!/^[A-Za-z0-9+/]*={0,2}$/.test(req.plaintext))throw Error('invalid output encoding/size');
 const plain=Buffer.from(req.plaintext,'base64');
 try {
  if(plain.length>MAX_OUTPUT_BYTES||plain.toString('base64')!==req.plaintext)throw Error('invalid output encoding/size');
  const recipient=pubIdentity(req.recipient);
  const providerIdentity=pubIdentity({x25519:id.sealPriv,ed25519:id.signPriv,mlkem768:id.kemPriv,mldsa65:id.mldsaPriv},true).canonical;
  const peer={seal_pub:recipient.keys.x25519.export({format:'jwk'}).x,sign_pub:recipient.keys.ed25519.export({format:'jwk'}).x,kem_pub:recipient.canonical.mlkem768,mldsa_pub:recipient.canonical.mldsa65};
  const sealed=sealPlaintext(plain,id,peer);
  const receipt={schema:OUTPUT_SCHEMA,audience:req.audience,challenge:req.challenge,issuedAt:now,expiresAt:now+60000,language:req.language,inputHash:sha(plain),packageHash:sha(sealed.text),recipientHash:sha(JSON.stringify(recipient.canonical)),providerIdentity};
  const bytes=Buffer.from(OUTPUT_SCHEMA+'\n'+JSON.stringify(receipt));
  return {ok:true,package:sealed.text,receipt,signatures:{ed25519:crypto.sign(null,bytes,id.signPriv).toString('base64'),mldsa65:crypto.sign(null,bytes,id.mldsaPriv).toString('base64')}};
 }finally {plain.fill(0);}
}
