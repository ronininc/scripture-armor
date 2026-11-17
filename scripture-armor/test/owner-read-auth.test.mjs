import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import net from 'node:net';
import crypto from 'node:crypto';
import { DOCK_DOMAIN } from '../dock-proof.mjs';
import os from 'node:os';
import path from 'node:path';
import {spawn} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {createIdentity,parseScriptureFile,unsealFileKey,openSealedFile,armorDecode} from '../armor.mjs';
import {transportFor} from '../daemon-transport.mjs';
const sleep = ms => new Promise(r => setTimeout(r, ms));
function rpc(socket, request) {
  return new Promise((resolve, reject) => {
    const s = net.connect(socket); let buf = '';
    const timer = setTimeout(() => { s.destroy(); reject(Error('fixture RPC timeout')); }, 2500);
    s.on('error', e => { clearTimeout(timer); reject(e); });
    s.on('connect', () => s.write(JSON.stringify(request)+'\n'));
    s.on('data', chunk => { buf += chunk; if (buf.includes('\n')) {clearTimeout(timer); s.destroy(); try {resolve(JSON.parse(buf.split('\n')[0]));} catch(e) {reject(e);} } });
  });
}
test('real synthetic daemon enforces owner read token and preserves limited public status', {timeout:15000, skip:process.platform==='win32'}, async () => {
  // Short path avoids macOS sockaddr_un length limit. No real stores/keys.
  const root = fs.mkdtempSync(path.join('/tmp', 'armor-auth-'));
  const dir = path.join(root,'id'); const fixtureIdentity = createIdentity(dir, 'auth-fixture');
  const t = transportFor(dir);
  const daemon = spawn(process.execPath, [fileURLToPath(new URL('../vaultd.mjs',import.meta.url)), 'serve', '--identity-dir',dir,'--out-dir',path.join(root,'out')], {env:{...process.env,HOME:root},stdio:['ignore','pipe','pipe']});
  let diagnostics = ''; daemon.stdout.on('data', b => {diagnostics += b;}); daemon.stderr.on('data', b => {diagnostics += b;});
  const exited = new Promise(r => daemon.once('exit', r));
  try {
    for(let i=0;i<100 && !fs.existsSync(t.ownerSocket);i++) { if(daemon.exitCode!==null) break; await sleep(50); }
    assert.ok(fs.existsSync(t.ownerSocket), 'synthetic daemon failed startup: '+diagnostics);
    const token = fs.readFileSync(t.ownerTokenPath,'utf8').trim();
    for(const cmd of ['status','attempts']) {
      for(const owner_token of [undefined,'wrong-fixture-token']) {
        const denied = await rpc(t.ownerSocket,{cmd,owner_token});
        assert.equal(denied.ok,false); assert.match(denied.error,/owner-auth-required/);
        assert.equal(denied.seal_fp,undefined); assert.equal(denied.attempts,undefined);
      }
      const good = await rpc(t.ownerSocket,{cmd,owner_token:token}); assert.equal(good.ok,true);
      if(cmd==='status') assert.equal(typeof good.seal_fp,'string');
      else {assert.equal(good.schema,'scripture-armor.attempts/1'); assert.ok(Array.isArray(good.attempts));}
    }
    const eph=crypto.generateKeyPairSync('x25519');
    const kem=crypto.encapsulate(crypto.createPublicKey(fixtureIdentity.kemPriv));
    const request={cmd:'dock-proof',audience:'kingmaker.dock/1',challenge:crypto.randomBytes(32).toString('hex'),ephemeralX25519:eph.publicKey.export({format:'der',type:'spki'}).toString('base64'),kemCiphertext:kem.ciphertext.toString('base64')};
    assert.equal((await rpc(t.ownerSocket,request)).ok,false);
    assert.equal((await rpc(t.socket,{...request,owner_token:token})).ok,false);
    const proof=await rpc(t.ownerSocket,{...request,owner_token:token}); assert.equal(proof.ok,true);
    const bytes=Buffer.from(DOCK_DOMAIN+JSON.stringify(proof.doc));
    assert.equal(crypto.verify(null,bytes,crypto.createPublicKey(fixtureIdentity.signPriv),Buffer.from(proof.signatures.ed25519,'base64')),true);
    assert.equal(crypto.verify(null,bytes,crypto.createPublicKey(fixtureIdentity.mldsaPriv),Buffer.from(proof.signatures.mldsa65,'base64')),true);
    const transcript=JSON.stringify({schema:'scripture-armor.dock-challenge/1',audience:request.audience,challenge:request.challenge,ephemeralX25519:request.ephemeralX25519,kemCiphertext:request.kemCiphertext});
    const x=crypto.diffieHellman({privateKey:eph.privateKey,publicKey:crypto.createPublicKey(fixtureIdentity.sealPriv)});
    const challengeHash=crypto.createHash('sha256').update(transcript).digest();
    const key=Buffer.from(crypto.hkdfSync('sha256',Buffer.concat([x,kem.sharedKey]),challengeHash,Buffer.from('scripture-armor.dock-possession/1'),32));
    assert.equal(proof.doc.possessionCommitment,crypto.createHmac('sha256',key).update(transcript).digest('hex'));
    assert.equal((await rpc(t.ownerSocket,{...request,owner_token:token,audience:'other'})).ok,false);
    const plain=Buffer.from('socket generated output\nline two');
    const recipient=Object.fromEntries(Object.entries({x25519:fixtureIdentity.sealPriv,ed25519:fixtureIdentity.signPriv,mlkem768:fixtureIdentity.kemPriv,mldsa65:fixtureIdentity.mldsaPriv}).map(([n,k])=>[n,crypto.createPublicKey(k).export({format:'der',type:'spki'}).toString('base64')]));
    const sealReq={cmd:'seal-output',audience:'kingmaker.output/1',challenge:crypto.randomBytes(32).toString('hex'),language:'text',plaintext:plain.toString('base64'),recipient};
    assert.equal((await rpc(t.ownerSocket,sealReq)).ok,false);
    assert.equal((await rpc(t.socket,{...sealReq,owner_token:token})).ok,false);
    const sealed=await rpc(t.ownerSocket,{...sealReq,owner_token:token});assert.equal(sealed.ok,true);
    const parsed=parseScriptureFile(sealed.package),fk=unsealFileKey(fixtureIdentity,parsed.frame);
    assert.deepEqual(openSealedFile(fk,parsed.frame,armorDecode(parsed.body,Buffer.from(parsed.frame.armor_seed,'base64'))),plain);fk.fill(0);
    assert.equal(sealed.receipt.inputHash,crypto.createHash('sha256').update(plain).digest('hex'));
    const pub = await rpc(t.socket,{cmd:'status'}); assert.equal(pub.ok,true);
    for(const field of ['seal_fp','sign_fp','estate','reseal_overdue']) assert.equal(pub[field],undefined);
    const publicFeed = await rpc(t.socket,{cmd:'attempts',owner_token:token});
    assert.equal(publicFeed.ok,false); assert.match(publicFeed.error,/owner-channel-required/);
    // pending carries file paths, canaries and approval challenges: owner channel + token only (e2e gate finding)
    const publicPending = await rpc(t.socket,{cmd:'pending',owner_token:token});
    assert.equal(publicPending.ok,false); assert.match(publicPending.error,/owner-channel-required/); assert.equal(publicPending.pending,undefined);
    const noTokenPending = await rpc(t.ownerSocket,{cmd:'pending'});
    assert.equal(noTokenPending.ok,false); assert.match(noTokenPending.error,/owner-auth-required/);
    const ownerPending = await rpc(t.ownerSocket,{cmd:'pending',owner_token:token});
    assert.equal(ownerPending.ok,true); assert.ok(Array.isArray(ownerPending.pending));
  } finally { daemon.kill('SIGTERM'); await exited; fs.rmSync(root,{recursive:true,force:true}); }
});
