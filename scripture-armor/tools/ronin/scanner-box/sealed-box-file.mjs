// Private boxed-defense file transfer only. Reuse the approved v4 sealer
// unchanged for each bounded message; the authenticated manifest binds order,
// size and digest. No path or recipient key is supplied by job data.
import fs from 'node:fs';
import path from 'node:path';
import {createHash,randomUUID} from 'node:crypto';

const PIECE=8*1024*1024;
export const MAX_BOXED_FILE_BYTES=1024**3;
const MESSAGE_LIMIT=24*1024*1024;
const SIGNATURE='ronin.boxed-file.v4/2';
const MAGIC=Buffer.from('RBX2');
const FRAME_HEADER=44; // tag, 36 ASCII bytes transfer, u32 sequence
const validName=x=>typeof x==='string'&&/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,89}$/.test(x);
const h=()=>createHash('sha256');
const zero=s=>!!(s.mode&0o077);
const mark=s=>[s.dev,s.ino,s.size,s.mode,s.mtimeNs,s.ctimeNs,s.nlink].join(':');
const part=i=>String(i).padStart(10,'0')+'.piece';
function sealedWrite(core, abs, payload){
  const wire=JSON.stringify(core.wrapPayload(Buffer.isBuffer(payload)?payload:Buffer.from(JSON.stringify(payload))));
  if(Buffer.byteLength(wire)>MESSAGE_LIMIT)throw Error('Boxed file frame too large');
  fs.writeFileSync(abs,wire,{mode:0o600,flag:'wx'});
}
function sealedRead(core, abs){
  const fd=fs.openSync(abs,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW|fs.constants.O_NONBLOCK);
  try {
    const s=fs.fstatSync(fd);
    if(!s.isFile()||s.uid!==process.getuid()||zero(s)||s.size<1||s.size>MESSAGE_LIMIT)throw Error('Invalid boxed file frame');
    const b=Buffer.alloc(s.size);let n=0;
    while(n<b.length){const took=fs.readSync(fd,b,n,b.length-n,null);if(!took)throw Error('Short boxed file frame');n+=took;}
    const after=fs.fstatSync(fd);
    if(s.ctimeMs!==after.ctimeMs||s.size!==after.size)throw Error('Boxed file frame changed');
    return core.unwrapPayload(JSON.parse(b.toString('utf8')));
  } finally {fs.closeSync(fd);}
}
export function sealDesktopFile(core,directory,{fd,name}){
  if(!Number.isSafeInteger(fd)||fd<3||!validName(name))throw Error('Held regular file required');
  const before=fs.fstatSync(fd,{bigint:true});
  if(!before.isFile()||before.uid!==BigInt(process.getuid())||before.size<1n||before.nlink!==1n)
    throw Error('Held regular owner file required');
  if(before.size>BigInt(MAX_BOXED_FILE_BYTES))throw Error('Boxed file exceeds the 1 GiB intake limit');
  const expected=Number(before.size), transfer=randomUUID(), hash=h(), bytes=Buffer.alloc(PIECE);
  let pos=0,index=0;
  try {
    while(pos<expected){
      const size=Math.min(PIECE,expected-pos);let n=0;
      while(n<size){const took=fs.readSync(fd,bytes,n,size-n,pos+n);if(!took)throw Error('Source ended before bound size');n+=took;}
      const chunk=bytes.subarray(0,size);
      hash.update(chunk);
      if(index>0xffffffff)throw Error('Boxed file sequence overflow');
      const frame=Buffer.alloc(FRAME_HEADER+size);
      MAGIC.copy(frame);
      frame.write(transfer,4,36,'ascii');
      frame.writeUInt32BE(index,40);
      chunk.copy(frame,FRAME_HEADER);
      try { sealedWrite(core,path.join(directory,part(index)),frame); }
      finally { frame.fill(0); }
      index++;pos+=size;
    }
    const extra=Buffer.alloc(1);
    if(fs.readSync(fd,extra,0,1,pos)!==0||mark(before)!==mark(fs.fstatSync(fd,{bigint:true})))throw Error('Held file changed');
    const bound={schema:SIGNATURE,transfer,name,bytes:pos,chunks:index,sha256:hash.digest('hex')};
    sealedWrite(core,path.join(directory,'file.manifest'),bound);
    return Object.freeze(bound);
  }finally{bytes.fill(0);}
}
export function openDesktopFile(core,directory,target){
  const m=JSON.parse(sealedRead(core,path.join(directory,'file.manifest')).toString('utf8'));
  if(m?.schema!==SIGNATURE||!validName(m.name)||!/^[-a-f0-9]{36}$/.test(m.transfer??'')||
     !Number.isSafeInteger(m.bytes)||m.bytes<1||m.bytes>MAX_BOXED_FILE_BYTES||m.chunks!==Math.ceil(m.bytes/PIECE)||
     !/^[a-f0-9]{64}$/.test(m.sha256??''))throw Error('Invalid boxed file manifest');
  if(fs.readdirSync(directory).length!==m.chunks+1)throw Error('Boxed file frame count mismatch');
  const fd=fs.openSync(path.join(target,m.name),fs.constants.O_WRONLY|fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_NOFOLLOW,0o400);
  const hash=h();let pos=0;
  try{
    for(let index=0;index<m.chunks;index++){
      const frame=sealedRead(core,path.join(directory,part(index)));
      const size=Math.min(PIECE,m.bytes-pos);
      try{
        if(frame.length!==FRAME_HEADER+size||!frame.subarray(0,4).equals(MAGIC)||
           !frame.subarray(4,40).equals(Buffer.from(m.transfer,'ascii'))||frame.readUInt32BE(40)!==index)
          throw Error('Boxed file frame order or size mismatch');
        const bytes=frame.subarray(FRAME_HEADER);
        hash.update(bytes);
        let offset=0;
        while(offset<size){const n=fs.writeSync(fd,bytes,offset,size-offset);if(!n)throw Error('Short box write');offset+=n;}
      }finally{frame.fill(0);}
      pos+=size;
    }
    const digest=hash.digest('hex');
    if(pos!==m.bytes||digest!==m.sha256||fs.fstatSync(fd).size!==m.bytes)throw Error('Boxed file EOF digest mismatch');
    return {transfer:m.transfer,bytes:pos,sha256:digest,eof:true};
  }finally{fs.closeSync(fd);}
}
