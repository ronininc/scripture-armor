// Fixed local PNG framing only: stdin is data, never decoded or executed.
import {createHash} from 'node:crypto';
import {fileURLToPath} from 'node:url';
import {crc32} from 'node:zlib';

const SIG=Buffer.from('89504e470d0a1a0a','hex');
const depths={0:[1,2,4,8,16],2:[8,16],3:[1,2,4,8],4:[8,16],6:[8,16]};

export function createPngFramingParser() {
  const scratch=Buffer.alloc(8), ihdr=Buffer.alloc(13);
  let phase='signature', used=0, length=0, left=0, type='', crc=0,
    pos=0, end=null, first=true, color, depth, palette=false,
    sawImageData=false, imageDataEnded=false, imageData=false;
  function acceptHeader() {
    length=scratch.readUInt32BE(0);
    type=scratch.toString('latin1',4,8);
    if(length>0x7fffffff || !/^[A-Za-z]{2}[A-Z][A-Za-z]$/u.test(type)) return false;
    if(first) return type==='IHDR'&&length===13;
    if(type==='IHDR')return false;
    if(type==='PLTE')return !palette&&!sawImageData&&length>0&&length%3===0&&length<=768&&
      color!==0&&color!==4&&(color!==3||length/3<=2**depth);
    if(type==='IDAT')return !imageDataEnded&&(color!==3||palette);
    if(type==='IEND')return length===0&&imageData;
    return !/^[A-Z]/u.test(type);
  }
  function checkChunk() {
    if(first){
      const w=ihdr.readUInt32BE(0),h=ihdr.readUInt32BE(4);
      depth=ihdr[8];color=ihdr[9];
      if(!w||w>0x7fffffff||!h||h>0x7fffffff||!depths[color]?.includes(depth)||
        ihdr[10]!==0||ihdr[11]!==0||ihdr[12]>1)return false;
      first=false;
    } else if(type==='PLTE')palette=true;
    else if(type==='IDAT'){sawImageData=true;imageData||=length>0;}
    else if(type==='IEND'){end=pos;phase='done';return true;}
    else if(sawImageData)imageDataEnded=true;
    phase='header';
    return true;
  }
  return {
    consume(chunk) {
      let offset=0;
      while(offset<chunk.length&&phase!=='done'&&phase!=='unscanned'){
        if(phase==='data'){
          const n=Math.min(left,chunk.length-offset);
          if(first)chunk.copy(ihdr,length-left,offset,offset+n);
          crc=crc32(chunk.subarray(offset,offset+n),crc);
          left-=n;offset+=n;pos+=n;
          if(!left)phase='crc';
          continue;
        }
        const need=phase==='crc'?4:8, n=Math.min(need-used,chunk.length-offset);
        chunk.copy(scratch,used,offset,offset+n);
        used+=n;offset+=n;pos+=n;
        if(used<need)continue;
        used=0;
        if(phase==='signature')phase=scratch.equals(SIG)?'header':'unscanned';
        else if(phase==='header'){
          if(!acceptHeader()){phase='unscanned';continue;}
          crc=crc32(scratch.subarray(4,8));left=length;phase=left?'data':'crc';
        } else if(crc!==scratch.readUInt32BE(0)||!checkChunk())phase='unscanned';
      }
    },
    checkedEnd() {return end;},
  };
}

if(process.argv[1]===fileURLToPath(import.meta.url)){
  try {
    if(process.argv.length!==2)throw Error();
    const hash=createHash('sha256'), parser=createPngFramingParser();
    let byteLength=0;
    for await(const chunk of process.stdin){
      byteLength+=chunk.length;
      if(!Number.isSafeInteger(byteLength))throw Error();
      hash.update(chunk);
      // Continue hashing every input byte after IEND or an unsupported frame.
      parser.consume(chunk);
    }
    if(!byteLength)throw Error();
    const end=parser.checkedEnd();
    process.stdout.write(JSON.stringify({schema:'scripture-armor.fixed-png-eof/1',byteLength,
      contentSha256:hash.digest('hex'),eof:true,reason:end===null?'png_structure_not_scanned':'png_chunk_framing_only',
      findings:end!==null&&end<byteLength?[{rule:'PNG_BYTES_AFTER_IEND',byteOffset:end}]:[]}));
  } catch {process.exitCode=2;}
}
