// Owner-authenticated, fixed-purpose possession attestation. No grant is issued.
// Does not load/migrate identity stores; receives the daemon's existing KeyObjects.
import crypto from 'node:crypto';
export const DOCK_AUDIENCE = 'kingmaker.dock/1';
export const DOCK_SCHEMA = 'scripture-armor.dock-proof/1';
export const DOCK_DOMAIN = DOCK_SCHEMA + '\n';
const b64 = b => b.toString('base64');
function decode(s, max) {
  if (typeof s !== 'string' || s.length > max * 2 || !/^[A-Za-z0-9+/]+={0,2}$/.test(s)) throw Error('invalid dock challenge encoding');
  const b = Buffer.from(s, 'base64');
  if (b.length > max || b64(b) !== s) throw Error('invalid dock challenge encoding');
  return b;
}
export function dockChallengeTranscript(req) {
  if (req.audience !== DOCK_AUDIENCE || typeof req.challenge !== 'string' || !/^[0-9a-f]{64}$/.test(req.challenge)) throw Error('invalid dock audience or challenge');
  return JSON.stringify({schema:'scripture-armor.dock-challenge/1',audience:req.audience,challenge:req.challenge,ephemeralX25519:req.ephemeralX25519,kemCiphertext:req.kemCiphertext});
}
export function createDockProof(id, req, now = Date.now()) {
  const transcript = dockChallengeTranscript(req);
  if (!Number.isSafeInteger(now) || now < 0) throw Error('invalid proof time');
  const ephemeral = crypto.createPublicKey({key:decode(req.ephemeralX25519,128),format:'der',type:'spki'});
  if (ephemeral.asymmetricKeyType !== 'x25519') throw Error('dock challenge requires X25519');
  const kemCt = decode(req.kemCiphertext,1088);
  if (kemCt.length !== 1088) throw Error('dock challenge requires ML-KEM-768 ciphertext');
  const keys = {x25519:id.sealPriv,ed25519:id.signPriv,mlkem768:id.kemPriv,mldsa65:id.mldsaPriv};
  const types = {x25519:'x25519',ed25519:'ed25519',mlkem768:'ml-kem-768',mldsa65:'ml-dsa-65'};
  const publicIdentity = {};
  for (const [name,key] of Object.entries(keys)) {
    if (!key || key.type !== 'private' || key.asymmetricKeyType !== types[name]) throw Error('dock provider requires complete hybrid identity');
    publicIdentity[name] = b64(crypto.createPublicKey(key).export({format:'der',type:'spki'}));
  }
  let xShared, kemShared, combined, proofKey;
  try {
    xShared = crypto.diffieHellman({privateKey:id.sealPriv,publicKey:ephemeral});
    kemShared = crypto.decapsulate(id.kemPriv,kemCt);
    combined = Buffer.concat([xShared,kemShared]);
    const challengeHash = crypto.createHash('sha256').update(transcript).digest('hex');
    proofKey = Buffer.from(crypto.hkdfSync('sha256',combined,Buffer.from(challengeHash,'hex'),Buffer.from('scripture-armor.dock-possession/1'),32));
    const possessionCommitment = crypto.createHmac('sha256',proofKey).update(transcript).digest('hex');
    const doc = {schema:DOCK_SCHEMA,audience:req.audience,challenge:req.challenge,issuedAt:now,expiresAt:now+60000,
      algorithms:{ecdh:'X25519',kem:'ML-KEM-768',signature:'Ed25519',pqSignature:'ML-DSA-65'},publicIdentity,challengeHash,possessionCommitment};
    const bytes = Buffer.from(DOCK_DOMAIN+JSON.stringify(doc));
    return {ok:true,doc,signatures:{ed25519:b64(crypto.sign(null,bytes,id.signPriv)),mldsa65:b64(crypto.sign(null,bytes,id.mldsaPriv))}};
  } finally { for(const b of [xShared,kemShared,combined,proofKey]) b?.fill(0); }
}
