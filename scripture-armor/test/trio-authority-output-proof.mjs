import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {generateKeyPairSync,createHash,sign} from 'node:crypto';
import {pathToFileURL} from 'node:url';
import {resolve} from 'node:path';
import {createRequire} from 'node:module';
import fs from 'node:fs';
import {spawn} from 'node:child_process';
const platform=process.env.PLATFORM_AUTHORITY_CHECKOUT;
if(!platform||!process.env.CAPABILITY_HOST_CHECKOUT||!process.env.ARMOR_PROVIDER_ROOT)throw Error('explicit checkout paths required');
process.chdir(platform);
const require=createRequire(resolve(platform,'package.json'));
const {build}=require('esbuild');const {Miniflare,convertV4MiniflareOptions}=require('miniflare');
const armor=await import(pathToFileURL(resolve(process.env.ARMOR_PROVIDER_ROOT,'scripture-armor/armor.mjs')));
let daemon,daemonExited,temporaryHome;

const bundle=await build({entryPoints:['worker/platform-authority-bridge.ts'],bundle:true,write:false,format:'esm',platform:'node'});
const api=await import('data:text/javascript;base64,'+Buffer.from(bundle.outputFiles[0].text).toString('base64'));
const mf=new Miniflare(convertV4MiniflareOptions({workers:[{name:'authority-proof',modules:true,script:'export default {fetch(){return new Response("test")}}',d1Databases:['DB'],compatibilityDate:'2026-01-01'}]}));
try{
const db=await mf.getD1Database('DB');
for(const sql of (await readFile('docs/review/platform-authority-schema.sql','utf8')).replace(/--[^\n]*/g,'').split(';').filter(s=>s.trim())) await db.prepare(sql).run();
const now=Date.now(),keys=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
const q={memberId:'member',installId:'installation',deviceSha256:'a'.repeat(64),providerFingerprint:'b'.repeat(64),basis:'paid',grantId:'grant'};
const r={id:'current',startsAt:now-1000,expiresAt:now+120000,revokedAt:null};
const snapshot={binding:q,account:{...r,active:true},device:{...r,active:true,proofVerified:true},provider:{...r,active:true,proofVerified:true},paid:{...r,confirmed:true,product:'ronin-platform',offerId:'review-only'},fleet:null,grantRevoked:false};
const record={schema:'ronin.platform-authority-record/1',issuer:'ronin-crm-authority',evidenceId:'record',basis:'paid',issuedAt:now,expiresAt:now+120000,snapshot};
const signed=await api.signAuthorityEnvelope(record,'test',keys.privateKey);
await db.prepare('INSERT INTO platform_authority_evidence VALUES(?,?,?,?,?,?,?,?,?,?)').bind('record',q.memberId,q.installId,q.deviceSha256,q.providerFingerprint,q.basis,'test',JSON.stringify(signed),record.expiresAt,now).run();
const store=new api.D1PlatformAuthorityStore(db,new Map([['test',keys.publicKey]]),()=>now);
assert.equal((await store.readCurrentSnapshot(q)).paid.confirmed,true);
assert.equal(await store.readCurrentSnapshot({...q,deviceSha256:'c'.repeat(64)}),null);
assert.equal(await new api.D1PlatformAuthorityStore(db,new Map(),()=>now).readCurrentSnapshot(q),null);
const service={callerKeyId:'host',callerPublicKey:keys.publicKey,issuerKeyId:'crm',issuerPrivateKey:keys.privateKey};
const challenge={schema:'ronin.platform-authority-challenge/1',issuer:'ronin-update-host',audience:'ronin-crm',nonce:'1'.repeat(64),query:q,issuedAt:now,expiresAt:now+30000};
const request=async(c=challenge)=>new Request('https://synthetic.invalid/',{method:'POST',body:JSON.stringify(await api.signAuthorityEnvelope(c,'host',keys.privateKey))});
const nonces=new api.D1AuthorityNonces(db);
let response=await api.platformAuthorityBridge(await request(),service,store,nonces,now);
assert.equal(response.status,200);
const evidence=await response.json();
assert.equal(await api.verifyAuthorityEnvelope(evidence,'crm',keys.publicKey),true);
assert.equal(JSON.parse(evidence.payload).decision.current,true);
assert.equal((await api.platformAuthorityBridge(await request(),service,store,nonces,now)).status,403);
assert.equal((await api.platformAuthorityBridge(await request(),null,store,nonces,now)).status,503);
assert.equal((await api.platformAuthorityBridge(await request({...challenge,nonce:'2'.repeat(64),audience:'other'}),service,store,nonces,now)).status,403);
for(const kind of ['member','installation','provider','key','evidence','grant']){
const subject={member:q.memberId,installation:q.installId,provider:q.providerFingerprint,key:'test',evidence:'record',grant:q.grantId}[kind];
await db.prepare('INSERT INTO platform_authority_revocations VALUES(?,?,?)').bind(kind,subject,now).run();
assert.equal(await store.readCurrentSnapshot(q),null,kind+' revocation');
await db.prepare('DELETE FROM platform_authority_revocations WHERE kind=?').bind(kind).run();
}
for(const sql of [
 'CREATE TABLE launcher_device_identity_heads(current_event_id TEXT,tenant_id TEXT,certified_installation_id TEXT,application_id TEXT,member_id TEXT)',
 'CREATE TABLE launcher_device_identity_events(id TEXT,tenant_id TEXT,certified_installation_id TEXT,application_id TEXT,member_id TEXT,device_sha256 TEXT,state TEXT)',
 'CREATE TABLE member_application_bindings(tenant_id TEXT,application_id TEXT,member_id TEXT)'
]) await db.prepare(sql).run();
await db.prepare("INSERT INTO launcher_device_identity_heads VALUES('event','ronin','installation','app','member')").run();
await db.prepare("INSERT INTO launcher_device_identity_events VALUES('event','ronin','installation','app','member',?,'valid')").bind(q.deviceSha256).run();
await db.prepare("INSERT INTO member_application_bindings VALUES('ronin','app','member')").run();
const rpcInput={...q,memberId:'attacker',nonce:'3'.repeat(64)};
let rpc=await api.evaluateCapabilityEvidence(db,new Map([['test',keys.publicKey]]),rpcInput,now);
assert.equal(rpc.decision.current,true);
assert.equal(rpc.decision.memberId,'member');
await db.prepare("UPDATE launcher_device_identity_events SET state='revoked'").run();
rpc=await api.evaluateCapabilityEvidence(db,new Map([['test',keys.publicKey]]),rpcInput,now);
assert.equal(rpc.current,false);

if(process.env.CAPABILITY_HOST_CHECKOUT){
 const root=resolve(process.env.CAPABILITY_HOST_CHECKOUT);
 const host=(await import('data:text/javascript;base64,'+Buffer.from(await readFile(root+'/update-host/worker.js')).toString('base64'))).default;
 const {createUnifiedCapabilityAccessForFixture}=await import(pathToFileURL(root+'/lib/unified-capability-access.mjs'));
 const hostKeys=generateKeyPairSync('ec',{namedCurve:'P-256'}),pem=hostKeys.privateKey.export({type:'pkcs8',format:'pem'}),pub=hostKeys.publicKey.export({type:'spki',format:'pem'});
 const hash=x=>createHash('sha256').update(x).digest('hex'),bearer='synthetic-d1-authority-bearer';
 temporaryHome=fs.mkdtempSync('/tmp/armor-trio-');
 const identityDir=temporaryHome+'/.scripture-armor';
 const daemonIdentity=armor.createIdentity(identityDir,'trio-synthetic-provider');
 const recipientIdentity=armor.identityFromRecord(armor.generateIdentityRecord('trio-synthetic-recipient'));
 const {createPublicKey}=await import('node:crypto');
 const publicOf=id=>Object.fromEntries(Object.entries({x25519:id.sealPriv,ed25519:id.signPriv,mlkem768:id.kemPriv,mldsa65:id.mldsaPriv}).map(([n,k])=>[n,createPublicKey(k).export({type:'spki',format:'der'}).toString('base64')]));
 const identity=publicOf(daemonIdentity),recipient=publicOf(recipientIdentity);
 fs.cpSync(resolve(process.env.ARMOR_PROVIDER_ROOT,'scripture-armor'),temporaryHome+'/product',{recursive:true});
 fs.writeFileSync(temporaryHome+'/product/product.json',JSON.stringify({schema:'scripture-armor.product/1',product:'standalone'}));
 daemon=spawn(process.execPath,[temporaryHome+'/product/vaultd.mjs','serve','--identity-dir',identityDir],{env:{...process.env,HOME:temporaryHome},stdio:['ignore','pipe','pipe']});
 let diagnostics='';daemon.stdout.on('data',b=>diagnostics+=b);daemon.stderr.on('data',b=>diagnostics+=b);daemonExited=new Promise(r=>daemon.once('exit',r));
 for(let i=0;i<100&&!fs.existsSync(identityDir+'/owner/vaultd.sock.owner');i++){if(daemon.exitCode!==null)break;await new Promise(r=>setTimeout(r,50));}
 assert.ok(fs.existsSync(identityDir+'/owner/vaultd.sock.owner'),diagnostics);
 const {createStandaloneGeneratedOutputProtectionForFixture}=await import(pathToFileURL(root+'/lib/armor-output-provider.mjs'));

 const hostInstall='12345678-1234-1234-1234-123456789012',fp=hash(JSON.stringify(identity));
 await db.prepare("UPDATE launcher_device_identity_heads SET certified_installation_id=?").bind(hostInstall).run();
 await db.prepare("UPDATE launcher_device_identity_events SET certified_installation_id=?,state='valid'").bind(hostInstall).run();
 const certPayload=JSON.stringify({schema:'ronin.install-cert/1',issuer:'ronin-update-host',bundleId:'com.ronininc.solghost',installId:hostInstall,deviceSha256:q.deviceSha256,keySha:hash(bearer),releaseTag:'v4.5.3',issuedAt:new Date(Date.now()-1000).toISOString()});
 const cert={payload:certPayload,sig:sign('sha256',Buffer.from(certPayload),hostKeys.privateKey).toString('base64'),alg:'ES256'};
 const env={CERT_SIGNING_KEY:pem,DEVICES:{async get(k){return k==='key:'+hash(bearer)?{device:q.deviceSha256,revoked:false}:null;}},RELEASES:{async get(){return{async json(){return{tag:'v4.5.3'};}};}},CRM_CAPABILITIES:{async evaluateCapabilityEvidence(input){
   const result=await api.evaluateCapabilityEvidence(db,new Map([['test',keys.publicKey]]),input,Date.now());
   return 'decision' in result?{...result.decision,nonce:result.nonce}:result;
 }}};
 const call=(path,body)=>host.fetch(new Request('https://synthetic.invalid/'+path,{method:'POST',headers:{authorization:'Bearer '+bearer},body:JSON.stringify({installCertificate:cert,...body})}),env);
 process.env.NODE_ENV='test';process.env.KINGMAKER_DOUBLE_FIXTURE_GATE='1';
 for(const basis of ['paid','fleet']){
   const at=Date.now(),binding={memberId:q.memberId,installId:hostInstall,deviceSha256:q.deviceSha256,providerFingerprint:fp};
   const current={...r,startsAt:at-1000,expiresAt:at+120000};
   const ss={...snapshot,binding,account:{...current,active:true},device:{...current,active:true,proofVerified:true},provider:{...current,active:true,proofVerified:true},paid:{...current,confirmed:true,product:'ronin-platform',offerId:'review-only'},fleet:{...current,id:'consent',decision:'affirmative',proofVerified:true,purpose:'fleet-participation-for-platform-benefits',consentVersion:1,disclosureDigest:'d'.repeat(64),binding}};
   const rr={schema:'ronin.platform-authority-record/1',issuer:'ronin-crm-authority',evidenceId:'host-'+basis,basis,issuedAt:at,expiresAt:at+120000,snapshot:ss};
   const se=await api.signAuthorityEnvelope(rr,'test',keys.privateKey);
   await db.prepare('INSERT INTO platform_authority_evidence VALUES(?,?,?,?,?,?,?,?,?,?)').bind(rr.evidenceId,binding.memberId,hostInstall,binding.deviceSha256,fp,basis,'test',JSON.stringify(se),rr.expiresAt,at).run();
   let response=await call('capability-grant',{providerFingerprint:fp,basis});
   assert.equal(response.status,200,await response.clone().text()); const grant=await response.json();
   const access=createUnifiedCapabilityAccessForFixture({installation:{installId:hostInstall,deviceSha256:q.deviceSha256},publicIdentity:identity,readFleetConsent:()=>({optedIn:true,withdrawn:false,id:'consent',version:1,acceptedAt:at-1000})},pub);
   const challenge=access.begin(grant);response=await call('capability-status',{grant,challenge});
   assert.equal(response.status,200,await response.clone().text()); const status=await response.json();
   assert.equal((await access.authorize({capability:'ronin.skill-base',grant,status})).basis,basis);
   let withdrawn=false,statusChecks=0;
   const config={installation:{installId:hostInstall,deviceSha256:q.deviceSha256},publicIdentity:identity,recipient,home:temporaryHome,
     readFleetConsent:()=>({optedIn:!withdrawn,withdrawn,id:'consent',version:1,acceptedAt:at-1000}),
     readGrant:async()=>grant,checkGrantStatus:async({grant,challenge})=>{statusChecks++;const response=await call('capability-status',{grant,challenge});if(response.status!==200)throw Error('authoritative status refused');return response.json();}};
   const protect=createStandaloneGeneratedOutputProtectionForFixture(config,pub);
   const bytes=Buffer.from('actual D1 '+basis+' → generated JavaScript\nconst π = "你好";\n');
   const output=await protect({bytes,language:'javascript'});assert.equal(output.status,'protected');assert.ok(statusChecks>=2,'authorization before and after sealing');
   const {frame,body}=armor.parseScriptureFile(output.packageBytes.toString());
   const fileKey=armor.unsealFileKey(recipientIdentity,frame);
   assert.deepEqual(armor.openSealedFile(fileKey,frame,armor.armorDecode(body,Buffer.from(frame.armor_seed,'base64'))),bytes);fileKey.fill(0);
   const free=createStandaloneGeneratedOutputProtectionForFixture({...config,readGrant:async()=>null},pub);
   await assert.rejects(free({bytes,language:'javascript'}),'no signed grant must not deliver output');
   if(basis==='fleet'){withdrawn=true;await assert.rejects(protect({bytes,language:'javascript'}),'local withdrawal blocks output');withdrawn=false;}
   console.log('PASS one-flow '+basis+': actual signed D1 -> CRM adapter -> host grant/status -> gated consumer -> real standalone socket -> hybrid encryption -> independently verified receipt -> recipient byte equality; free/no-grant denied'+(basis==='fleet'?'; local withdrawal denied':'')+'.');

   await db.prepare('INSERT INTO platform_authority_revocations VALUES(?,?,?)').bind('evidence',rr.evidenceId,Date.now()).run();
   response=await call('capability-status',{grant,challenge:{...challenge,nonce:'9'.repeat(64)}});
   assert.notEqual(response.status,200,'D1 revocation must deny fresh status');
   await assert.rejects(protect({bytes,language:'javascript'}),'D1 revocation blocks protected output');
 }
 console.log('PASS actual signed D1 records -> CRM adapter -> real update-host ES256 paid/fleet grant/status -> actual consumer authorization; D1 revocation denied both fresh status requests.');
}
const changed={...signed,payload:signed.payload.replace('"confirmed":true','"confirmed":false')};
await db.prepare('UPDATE platform_authority_evidence SET signed_snapshot=?').bind(JSON.stringify(changed)).run();
assert.equal(await store.readCurrentSnapshot(q),null);
console.log('PASS actual local D1 signed evidence lookup, wrong binding/key, tampering, all six revocation classes, authenticated bridge, signed response, nonce replay, wrong audience, unconfigured denial. No live service/keys/billing.');
}finally{if(daemon){daemon.kill('SIGTERM');await daemonExited;}if(temporaryHome)fs.rmSync(temporaryHome,{recursive:true,force:true});await mf.dispose();}
