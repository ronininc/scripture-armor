import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import {spawn} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {createIdentity} from '../armor.mjs';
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
  const dir = path.join(root,'id'); createIdentity(dir, 'auth-fixture');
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
    const pub = await rpc(t.socket,{cmd:'status'}); assert.equal(pub.ok,true);
    for(const field of ['seal_fp','sign_fp','estate','reseal_overdue']) assert.equal(pub[field],undefined);
    const publicFeed = await rpc(t.socket,{cmd:'attempts',owner_token:token});
    assert.equal(publicFeed.ok,false); assert.match(publicFeed.error,/owner-channel-required/);
  } finally { daemon.kill('SIGTERM'); await exited; fs.rmSync(root,{recursive:true,force:true}); }
});
