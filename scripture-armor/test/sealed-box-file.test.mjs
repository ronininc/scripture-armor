import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {generateIdentityRecord,identityFromRecord,parsePublicBlock,publicBlock} from '../armor.mjs';
import {createPqcWrapCore} from '../pqc-wrap.mjs';
import {openDesktopFile,sealDesktopFile} from '../tools/ronin/scanner-box/sealed-box-file.mjs';
const make=(me,peer)=>createPqcWrapCore({me:identityFromRecord(me),peer:parsePublicBlock(publicBlock(peer))});

test('private boxed file round-trips exact bytes and rejects reordered signed frames',()=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'armor-fixed-seal-proof-'));
 try {
  const src=path.join(root,'fixture.txt'), inbox=path.join(root,'in'), good=path.join(root,'good'), bad=path.join(root,'bad');
  for(const d of [inbox,good,bad])fs.mkdirSync(d,{mode:0o700});
  const length=8*1024*1024+13;
  const data=Buffer.alloc(length,65);
  Buffer.from('tail evidence').copy(data,length-13);
  fs.writeFileSync(src,data,{mode:0o600});
  const sender=generateIdentityRecord('fixture host'), recipient=generateIdentityRecord('fixture box');
  const wrap=make(sender,recipient), unwrap=make(recipient,sender);
  const fd=fs.openSync(src,'r');
  let seal;
  try { seal=sealDesktopFile(wrap,inbox,{fd,name:'fixture.txt'}); } finally { fs.closeSync(fd); }
  assert.equal(seal.chunks,2);
  const proof=openDesktopFile(unwrap,inbox,good);
  assert.equal(proof.eof,true);
  assert.equal(proof.sha256,seal.sha256);
  assert.deepEqual(fs.readFileSync(path.join(good,'fixture.txt')),data);
  const first=path.join(inbox,'0000000000.piece'), second=path.join(inbox,'0000000001.piece'), transit=path.join(root,'transit');
  fs.renameSync(first,transit); fs.renameSync(second,first); fs.renameSync(transit,second);
  assert.throws(()=>openDesktopFile(unwrap,inbox,bad),/frame order or size mismatch/);
 } finally {fs.rmSync(root,{recursive:true,force:true});}
});
