import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {createServer} from 'node:net';
import {chmod,mkdtemp,open,realpath,rm,writeFile,symlink} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {profile} from '../../offline-static-review/sandbox-review.mjs';
import {reviewFrozenTextStream} from '../../offline-static-review/review-frozen-text-stream.mjs';

test('fixed Seatbelt worker scans through EOF with boundary, tail and independently counted line offsets',async(t)=>{
 const root=await realpath(await mkdtemp(join(tmpdir(),'armor-fixed-stream-')));
 const name='fixture.txt';
 const size=Number(process.env.ARMOR_SYNTHETIC_MIB??64);
 assert.ok([64,1024].includes(size));
 const blockSize=256*1024, sha=createHash('sha256');
 try {
  const file=await open(join(root,name),'wx',0o600);
  const filler=Buffer.alloc(blockSize,'x');
  for(let n=0;n<size*4;n++){
   const buf=(n<2||n===size*4-1)?Buffer.from(filler):filler;
   if(n===0)buf.write('\r\n  de',blockSize-6);
   if(n===1)buf.write('bug=true\r\n');
   if(n===size*4-1)buf.write('\nrejectUnauthorized = false',blockSize-27);
   let written=0;
   while(written<buf.length){const r=await file.write(buf,written,buf.length-written);written+=r.bytesWritten;}
   sha.update(buf);
  }
  await file.close();
  await chmod(join(root,name),0o400);
  const expectedSha256=sha.digest('hex');
  const start=performance.now();
  const r=await reviewFrozenTextStream({frozenRoot:root,name,expectedSha256});
  const elapsed=(performance.now()-start)/1000;
  assert.equal(r.eof,true);assert.equal(r.byteLength,size*1048576);
  assert.equal(r.contentSha256,expectedSha256);
  assert.equal(r.lineCount,4);assert.equal(r.findingsOmitted,0);
  assert.deepEqual(r.findings,[{rule:'DEBUG_ENABLED',line:2},{rule:'TLS_VERIFY_DISABLED',line:4}]);
  assert.equal(r.sandbox,'macos-seatbelt');assert.equal(r.network,false);assert.equal(r.targetExecuted,false);
  assert.doesNotMatch(JSON.stringify(r),/fixture\.txt|rejectUnauthorized|debug=true/);
  await symlink(join(root,name),join(root,'symlink.txt'));
  await assert.rejects(reviewFrozenTextStream({frozenRoot:root,name:'symlink.txt',expectedSha256}),/No completeness receipt/);
  await assert.rejects(reviewFrozenTextStream({frozenRoot:root,name:'../fixture.txt',expectedSha256}),/No completeness receipt/);
  t.diagnostic(JSON.stringify({machine:'Studio',sizeMiB:size,scanSeconds:elapsed,MiBps:size/elapsed,fullEOF:true,findings:r.findings}));
 } finally {await rm(root,{recursive:true,force:true});}
});

test('exact product Seatbelt profile denies unrelated read, writes, network and other executables',async()=>{
 const root=await realpath(await mkdtemp(join(tmpdir(),'armor-fixed-contain-')));
 const server=createServer(sock=>sock.end());
 let connections=0;
 server.on('connection',()=>{connections++;});
 try {
  server.listen(0,'127.0.0.1');await once(server,'listening');
  const outside=join(root,'outside.txt'),probe=join(root,'probe.mjs');
  await writeFile(outside,'benign outside fence');
  await writeFile(probe,`
    import {readFileSync,writeFileSync} from 'node:fs';
    import {spawnSync} from 'node:child_process';
    import {createConnection} from 'node:net';
    const [outside,port]=process.argv.slice(2);
    const denied=fn=>{try{fn();return false;}catch(e){return ['EPERM','EACCES'].includes(e.code);}};
    const read=denied(()=>readFileSync(outside));
    const write=denied(()=>writeFileSync(outside+'.new','test'));
    const exec=['EPERM','EACCES'].includes(spawnSync('/usr/bin/true',[]).error?.code);
    const network=await new Promise(resolve=>{
     const c=createConnection({host:'127.0.0.1',port:+port});
     c.setTimeout(1000,()=>{c.destroy();resolve(false);});
     c.on('connect',()=>{c.destroy();resolve(false);});
     c.on('error',e=>resolve(['EPERM','EACCES'].includes(e.code)));
    });
    console.log(JSON.stringify({read,write,exec,network}));
  `);
  const node=await realpath(process.execPath);
  const child=spawn('/usr/bin/sandbox-exec',['-p',profile(node,probe),node,probe,outside,String(server.address().port)],
    {cwd:'/',env:{HOME:'/var/empty',PATH:'/usr/bin:/bin',LANG:'C',OPENSSL_CONF:'/dev/null'},stdio:['ignore','pipe','ignore']});
  let out='';child.stdout.on('data',c=>{out+=c.toString('utf8');});
  assert.deepEqual(await once(child,'close'),[0,null]);
  assert.deepEqual(JSON.parse(out),{read:true,write:true,exec:true,network:true});
  assert.equal(connections,0);
 } finally {server.close();await rm(root,{recursive:true,force:true});}
});
