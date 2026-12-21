import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import test from 'node:test';
import {crc32,deflateSync} from 'node:zlib';
import {parseLegacyWorkerResult,parsePngWorkerResult,reviewUploadedFile} from '../../offline-static-review/sandbox-review.mjs';

const sig = Buffer.from('89504e470d0a1a0a','hex');
function chunk(type, data=Buffer.alloc(0)) {
  const payload = Buffer.concat([Buffer.from(type,'latin1'),data]);
  const out = Buffer.alloc(data.length+12);
  out.writeUInt32BE(data.length);
  payload.copy(out,4);
  out.writeUInt32BE(crc32(payload),out.length-4);
  return out;
}
const header = chunk('IHDR',Buffer.from('00000001000000010800000000','hex'));
const data = chunk('IDAT',deflateSync(Buffer.from([0,90])));
const end = chunk('IEND');
// Opaque synthetic private ancillary data deliberately contains IEND-like
// bytes; these are not a terminal chunk at a parsed boundary.
const meta = chunk('raNd',Buffer.concat([Buffer.from('report-canary'),end]));
const file = (...chunks) => Buffer.concat([sig,...chunks]);
const png = file(header,meta,data,end);
const mode = 'png-structure-v1';
const review = (bytes,name='filename-canary.png') => reviewUploadedFile(bytes,name,{mode});

test('Seatbelt reports exactly the first byte after a verified terminal chunk without copying input', async () => {
  const tail = Buffer.alloc(280,0x2e);
  tail.write('tail-canary');
  tail.write('ustar',257-png.length);
  const result = await review(Buffer.concat([png,tail]));
  assert.equal(result.schema,'scripture-armor.png-structure-review/1');
  assert.equal(result.mode, mode);
  assert.deepEqual(result.findings,[{rule:'PNG_BYTES_AFTER_IEND',byteOffset:png.length}]);
  assert.deepEqual(result.limitations,['png_chunk_framing_only']);
  assert.equal(result.isolation.network,false);
  assert.equal(result.commandAuthority,false);
  assert.equal(result.targetExecuted,false);
  assert.equal(JSON.stringify(result).includes('canary'),false);
  const clean = await review(png);
  assert.deepEqual(clean.findings,[]);
  assert.deepEqual(clean.limitations,['png_chunk_framing_only']);
});

test('Seatbelt will not infer PNG findings from malformed, unsupported, or opaque container input', async () => {
  const badCrc = Buffer.from(end);
  badCrc[11] ^= 1;
  const badLength = Buffer.from(end);
  badLength.writeUInt32BE(0xffffffff);
  for (const sample of [
    file(header,meta,data), file(header,data,badCrc),file(header,data,badLength),
    file(header,end), file(header,chunk('IDAT'),meta,data,end),
    file(header,data,chunk('ABCD'),end),file(header,data,chunk('éXTa'),end),
    file(header,...Array(1024).fill(chunk('tEXt')),data,end),
    Buffer.concat([png,Buffer.alloc(1024*1024)]),
  ]) {
    const result=await review(sample);
    assert.deepEqual(result.findings,[]);
    assert.deepEqual(result.limitations,['png_structure_not_scanned']);
  }
  await assert.rejects(review(png,'declared.zip'),/no review receipt/);
  await assert.rejects(review(Buffer.from('not a PNG')),/no review receipt/);
  await assert.rejects(reviewUploadedFile(png,'declared.png',{mode:'png-structure-v2'}),/no extra read roots/);
  const container=await reviewUploadedFile(png,'declared.zip');
  assert.deepEqual(container.findings,[]);
  assert.deepEqual(container.limitations,['container_not_scanned']);
});

test('PNG worker protocol strictly whitelists modes, reason, finding shape and offset bounds', () => {
  const receipt = {mode,reason:'png_chunk_framing_only',findings:[{rule:'PNG_BYTES_AFTER_IEND',byteOffset:60}]};
  assert.deepEqual(parsePngWorkerResult(JSON.stringify(receipt),61),
    {findings:receipt.findings,limitations:[receipt.reason]});
  for (const invalid of [
    {...receipt,mode:'auto'}, {...receipt,raw:'canary'}, {...receipt,reason:'unspecified'},
    {...receipt,findings:[{...receipt.findings[0],line:1}]},
    {...receipt,findings:[{...receipt.findings[0],rule:'DEBUG_ENABLED'}]},
    {...receipt,findings:[{...receipt.findings[0],byteOffset:61}]},
    {...receipt,findings:[{...receipt.findings[0],byteOffset:57}]},
    {...receipt,findings:[{...receipt.findings[0],byteOffset:60.5}]},
    {...receipt,findings:receipt.findings.concat(receipt.findings)},
    {...receipt,reason:'png_structure_not_scanned'},
  ]) assert.throws(() => parsePngWorkerResult(JSON.stringify(invalid),61),/no review receipt/);
  assert.throws(() => parsePngWorkerResult('{',61));
  assert.throws(() => parseLegacyWorkerResult(JSON.stringify({...receipt,moreFindings:false}),false),/no review receipt/);
  assert.throws(() => parseLegacyWorkerResult(JSON.stringify({...receipt,mode:undefined,moreFindings:false}),false),/no review receipt/);
  assert.throws(() => parsePngWorkerResult(JSON.stringify({
    reason:'narrow_static_checks_only',findings:[{rule:'DEBUG_ENABLED',line:1}],moreFindings:false
  }),61),/no review receipt/);
});

test('the ordinary review preserves the exact legacy receipt and never auto-opts into PNG', async () => {
  const fixture=Buffer.from('debug=true\n');
  const ordinary=await reviewUploadedFile(fixture,'test.txt');
  const expected={schema:'scripture-armor.file-review/1',status:'limited',sandbox:'macos-seatbelt',
    contentSha256:createHash('sha256').update(fixture).digest('hex'),
    findings:[{rule:'DEBUG_ENABLED',line:1}],limitations:['narrow_static_checks_only'],
    targetExecuted:false,commandAuthority:false,
    isolation:{network:false,vault:false,ownerKeysCopied:false,workspaceDestroyedOnReturn:true}};
  assert.equal(JSON.stringify(ordinary),JSON.stringify(expected));
  const noOpt=await reviewUploadedFile(Buffer.concat([png,Buffer.from('unreported')]),'manifest.png');
  assert.equal(noOpt.schema,'scripture-armor.file-review/1');
  assert.equal(Object.hasOwn(noOpt,'mode'),false);
  assert.deepEqual(noOpt.findings,[]);
  assert.deepEqual(noOpt.limitations,['unsupported_text']);
});
