import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {chmod,mkdtemp,open,realpath,rm,symlink} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import test from 'node:test';
import {crc32,deflateSync} from 'node:zlib';
import {
  parseFrozenPngWorkerResult,reviewFrozenPngStream,
} from '../../offline-static-review/review-frozen-text-stream.mjs';
import {createPngFramingParser} from '../../offline-static-review/fixed-png-stream-worker.mjs';
import {reviewUploadedFile} from '../../offline-static-review/sandbox-review.mjs';

const sig=Buffer.from('89504e470d0a1a0a','hex');
const sha=bytes=>createHash('sha256').update(bytes).digest('hex');
const u32=n=>{const b=Buffer.alloc(4);b.writeUInt32BE(n);return b;};
function makeChunk(type,data=Buffer.alloc(0)){
  const payload=Buffer.concat([Buffer.from(type,'latin1'),data]);
  return Buffer.concat([u32(data.length),payload,u32(crc32(payload))]);
}
const header=makeChunk('IHDR',Buffer.from('00000001000000010800000000','hex'));
const end=makeChunk('IEND'), data=makeChunk('IDAT',deflateSync(Buffer.from([0,40])));
const clean=Buffer.concat([sig,header,data,end]);
const file=(...chunks)=>Buffer.concat([sig,...chunks]);

test('framing and CRC decisions are byte-split invariant, not an IEND substring search',()=>{
  const privateAncillary=makeChunk('raNd',Buffer.concat([Buffer.from('owned-marker'),end]));
  const bigCount=Array(1100).fill(makeChunk('raNd'));
  for(const bytes of [clean,file(header,privateAncillary,data,end),file(header,...bigCount,data,end)]){
    const parser=createPngFramingParser();
    for(const b of Buffer.concat([bytes,Buffer.from('ignored after IEND')]))parser.consume(Buffer.from([b]));
    assert.equal(parser.checkedEnd(),bytes.length);
  }
  const badCrc=Buffer.from(end);badCrc[badCrc.length-1]^=1;
  for(const bytes of [
    file(header,data),file(header,data,badCrc),file(header,end),file(header,makeChunk('IDAT'),privateAncillary,data,end),
    file(header,makeChunk('éXTa'),data,end),file(header,makeChunk('ABCD'),data,end),
    Buffer.concat([sig,header,u32(0xffffffff),Buffer.from('raNd')]),
  ]){
    const parser=createPngFramingParser();
    for(let p=0;p<bytes.length;p+=3)parser.consume(bytes.subarray(p,p+3));
    assert.equal(parser.checkedEnd(),null);
  }
});

async function frozen(root,name,parts){
  const handle=await open(join(root,name),'wx',0o600);
  const digest=createHash('sha256');
  let length=0;
  try {
    for(const part of parts){
      let off=0;
      while(off<part.length){
        const {bytesWritten:n}=await handle.write(part,off,part.length-off);
        assert.ok(n>0);
        off+=n;
      }
      digest.update(part);length+=part.length;
    }
    await handle.sync();
  } finally {await handle.close();}
  await chmod(join(root,name),0o400);
  return {byteLength:length,expectedSha256:digest.digest('hex')};
}

test('exact fixed Seatbelt PNG worker measures a durable 16 MiB file through CRC, IEND and physical EOF',async(t)=>{
  const root=await realpath(await mkdtemp(join(tmpdir(),'armor-frozen-png-')));
  const name='synthetic-canary.png', tail=Buffer.from('owned-tail-canary');
  const prefix=Buffer.concat([sig,header]), suffix=Buffer.concat([data,end,tail]);
  const total=16*1024**2, length=total-prefix.length-12-suffix.length;
  const type=Buffer.from('raNd'), block=Buffer.alloc(256*1024,65);
  const canaryOffset=64*1024-6-prefix.length-8;
  end.copy(block,canaryOffset); // Looks like a terminal chunk inside opaque data.
  try{
    let crc=crc32(type);
    for(let n=length;n>0;n-=block.length)crc=crc32(block.subarray(0,Math.min(n,block.length)),crc);
    function *parts(){
      yield prefix;yield u32(length);yield type;
      for(let n=length;n>0;n-=block.length)yield block.subarray(0,Math.min(n,block.length));
      yield u32(crc);yield suffix;
    }
    const input=await frozen(root,name,parts());
    assert.equal(input.byteLength,total);
    const start=performance.now();
    const result=await reviewFrozenPngStream({frozenRoot:root,name,expectedSha256:input.expectedSha256});
    const seconds=(performance.now()-start)/1000;
    assert.equal(result.byteLength,total);assert.equal(result.eof,true);
    assert.equal(result.contentSha256,input.expectedSha256);
    assert.equal(result.reason,'png_chunk_framing_only');
    assert.deepEqual(result.findings,[{rule:'PNG_BYTES_AFTER_IEND',byteOffset:total-tail.length}]);
    assert.equal(result.sandbox,'macos-seatbelt');assert.equal(result.network,false);
    assert.equal(result.targetExecuted,false);assert.equal(result.extraReadRoots,false);
    assert.doesNotMatch(JSON.stringify(result),/canary|raNd/);
    t.diagnostic(JSON.stringify({bytes:total,seconds,MiBps:16/seconds,
      source:'fsynced synthetic regular file, possible warm OS cache',authenticatedIntakeTimed:false}));
  }finally{await rm(root,{recursive:true,force:true});}
});

test('frozen PNG preserves explicit unscanned/complete and refuses digest, alias and legacy mismatch',async()=>{
  const root=await realpath(await mkdtemp(join(tmpdir(),'armor-frozen-png-refusals-')));
  try{
    const name='synthetic.png', malformed=Buffer.concat([clean.subarray(0,-1),Buffer.from([clean.at(-1)^1])]);
    const receipt=await frozen(root,name,[malformed]);
    const input={frozenRoot:root,name,expectedSha256:receipt.expectedSha256};
    const result=await reviewFrozenPngStream(input);
    assert.equal(result.eof,true);assert.equal(result.byteLength,malformed.length);
    assert.equal(result.contentSha256,sha(malformed));assert.deepEqual(result.findings,[]);
    assert.equal(result.reason,'png_structure_not_scanned');
    await assert.rejects(reviewFrozenPngStream({...input,expectedSha256:'0'.repeat(64)}),/No completeness receipt/);
    await assert.rejects(reviewFrozenPngStream({...input,name:'../synthetic.png'}),/No completeness receipt/);
    await assert.rejects(reviewFrozenPngStream({...input,name:'synthetic.txt'}),/No completeness receipt/);
    const controller=new AbortController();controller.abort();
    await assert.rejects(reviewFrozenPngStream({...input,signal:controller.signal}),/No completeness receipt/);
    await symlink(join(root,name),join(root,'alias.png'));
    await assert.rejects(reviewFrozenPngStream({...input,name:'alias.png'}),/No completeness receipt/);
    const legacy=await reviewUploadedFile(clean,'synthetic.png',{mode:'png-structure-v1'});
    assert.equal(legacy.schema,'scripture-armor.png-structure-review/1');
    assert.equal(Object.hasOwn(legacy,'eof'),false);
    assert.throws(()=>parseFrozenPngWorkerResult(JSON.stringify(legacy),clean.length,sha(clean)));
  }finally{await rm(root,{recursive:true,force:true});}
});
