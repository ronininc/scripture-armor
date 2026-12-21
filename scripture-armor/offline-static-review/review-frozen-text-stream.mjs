// Frozen local transport for fixed text, PNG, Deployment JSON and package-lock; no legacy upload path.
import {spawn} from 'node:child_process';
import {open,lstat,realpath} from 'node:fs/promises';
import {constants,realpathSync} from 'node:fs';
import {join,resolve} from 'node:path';
import {once} from 'node:events';
import {createHash} from 'node:crypto';
import {fileURLToPath} from 'node:url';
import {pipeline} from 'node:stream/promises';
import {Transform} from 'node:stream';
import {profile} from './sandbox-review.mjs';

const DEFAULT_ERROR='Frozen fixed-text review failed. No completeness receipt issued.';
const keys=['schema','byteLength','contentSha256','eof','reason','lineCount','findings','findingsOmitted'];
const allowed=['PRIVATE_KEY_HEADER','TLS_VERIFY_DISABLED','DEBUG_ENABLED'];
const reasons=['fixed_text_rules_only','container_not_scanned','unsupported_text'];
const pathName=/^[A-Za-z0-9._-]{1,128}$/;
const containers=/\.(?:zip|jar|war|apk|docx|xlsx|pptx|epub|gz|bz2|xz|zst|tar|tgz|7z|rar|iso|dmg)$/i;
const WORKER=fileURLToPath(new URL('./fixed-text-stream-worker.mjs', import.meta.url));

const PNG_WORKER=fileURLToPath(new URL('./fixed-png-stream-worker.mjs', import.meta.url));
const KUBE_WORKER=fileURLToPath(new URL('./fixed-kube-stream-worker.mjs', import.meta.url));
const kubeKeys=['schema','byteLength','contentSha256','eof','reason','findings'];
function parseKube(raw,expectedBytes,expectedSha) {
  const r=JSON.parse(raw);
  if(!r||Object.keys(r).length!==kubeKeys.length||kubeKeys.some(k=>!Object.hasOwn(r,k))||
    r.schema!=='scripture-armor.fixed-kube-eof/1'||r.byteLength!==expectedBytes||
    r.contentSha256!==expectedSha||r.eof!==true||
    !['kube_declaration_only','kube_json_not_scanned'].includes(r.reason)||
    !Array.isArray(r.findings)||r.findings.length>1)throw Error(DEFAULT_ERROR);
  if(r.findings.length){
    const f=r.findings[0];
    if(r.reason!=='kube_declaration_only'||!f||Object.keys(f).length!==2||
      f.rule!=='K8S_DEPLOYMENT_PRIVILEGED_CONTAINER'||f.line!==1)throw Error(DEFAULT_ERROR);
  }
  return r;
}

const LOCK_WORKER=fileURLToPath(new URL('./fixed-lock-stream-worker.mjs', import.meta.url));
const lockKeys=['schema','byteLength','contentSha256','eof','reason','findings'];
function parseLock(raw,expectedBytes,expectedSha) {
  const r=JSON.parse(raw);
  if(!r||Object.keys(r).length!==lockKeys.length||lockKeys.some(k=>!Object.hasOwn(r,k))||
    r.schema!=='scripture-armor.fixed-lock-eof/1'||r.byteLength!==expectedBytes||
    r.contentSha256!==expectedSha||r.eof!==true||
    !['npm_lock_distribution_only','npm_lock_not_scanned'].includes(r.reason)||
    !Array.isArray(r.findings)||r.findings.length>1)throw Error(DEFAULT_ERROR);
  if(r.findings.length){
    const f=r.findings[0];
    if(r.reason!=='npm_lock_distribution_only'||!f||Object.keys(f).length!==2||
      f.rule!=='NPM_LOCK_PLAINTEXT_DISTRIBUTION'||f.line!==1)throw Error(DEFAULT_ERROR);
  }
  return r;
}

function parse(raw,expectedBytes,expectedSha) {
  const r=JSON.parse(raw);
  if(!r||keys.length!==Object.keys(r).length||keys.some(k=>!Object.hasOwn(r,k))||
    r.schema!=='scripture-armor.fixed-text-eof/1'||r.byteLength!==expectedBytes||r.contentSha256!==expectedSha||
    r.eof!==true||!reasons.includes(r.reason)||!Array.isArray(r.findings)||r.findings.length>25||
    !Number.isSafeInteger(r.findingsOmitted)||r.findingsOmitted<0||
    (r.reason==='fixed_text_rules_only' ? !Number.isSafeInteger(r.lineCount)||r.lineCount<1 :
      r.lineCount!==null||r.findings.length!==0||r.findingsOmitted!==0))throw Error(DEFAULT_ERROR);
  for(const f of r.findings)
    if(!f||Object.keys(f).length!==2||!allowed.includes(f.rule)||!Number.isSafeInteger(f.line)||
      f.line<1||f.line>r.lineCount)throw Error(DEFAULT_ERROR);
  return r;
}

function exactKeys(value,expected) {
  return value!==null&&typeof value==='object'&&!Array.isArray(value)&&
    Object.keys(value).length===expected.length&&expected.every(k=>Object.hasOwn(value,k));
}
export function parseFrozenPngWorkerResult(raw,expectedBytes,expectedSha) {
  const r=JSON.parse(raw);
  if(!exactKeys(r,['schema','byteLength','contentSha256','eof','reason','findings']) ||
    r.schema!=='scripture-armor.fixed-png-eof/1'||r.byteLength!==expectedBytes||
    r.contentSha256!==expectedSha||r.eof!==true||!Array.isArray(r.findings)||
    !['png_chunk_framing_only','png_structure_not_scanned'].includes(r.reason)||
    r.findings.length>(r.reason==='png_chunk_framing_only'?1:0)||
    (r.reason==='png_chunk_framing_only'&&expectedBytes<58))throw Error(DEFAULT_ERROR);
  for(const f of r.findings)
    if(!exactKeys(f,['rule','byteOffset'])||f.rule!=='PNG_BYTES_AFTER_IEND'||
      !Number.isSafeInteger(f.byteOffset)||f.byteOffset<58||f.byteOffset>=expectedBytes)throw Error(DEFAULT_ERROR);
  return r;
}

/** Input contract: exact owner-authorized immutable fingerprint in its owned,
 * canonical 0700 staging root; no recursive paths or arbitrary live inputs. */
export function reviewFrozenTextStream(options) { return reviewFrozenStream(options,'text'); }
export function reviewFrozenKubeStream(options) { return reviewFrozenStream(options,'kube'); }
export function reviewFrozenPngStream(options) { return reviewFrozenStream(options,'png'); }
export function reviewFrozenLockStream(options) { return reviewFrozenStream(options,'lock'); }
async function reviewFrozenStream({frozenRoot, name, expectedSha256, signal}={},mode) {
  if(process.platform!=='darwin'||process.getuid()===0||typeof frozenRoot!=='string'||
    resolve(frozenRoot)!==frozenRoot||typeof name!=='string'||!pathName.test(name)||['.','..'].includes(name)||
    containers.test(name)||(mode==='kube'&&!/\.json$/i.test(name))||(mode==='png'&&!/\.png$/i.test(name))||(mode==='lock'&&name!=='package-lock.json')||!/^[a-f0-9]{64}$/.test(expectedSha256??'')||
    (signal!==undefined&&!(signal instanceof AbortSignal))||signal?.aborted)
    throw Error(DEFAULT_ERROR);
  let fd, child, abort;
  try {
    const root=await lstat(frozenRoot);
    if(!root.isDirectory()||root.uid!==process.getuid()||(root.mode&0o077)||await realpath(frozenRoot)!==frozenRoot)
      throw Error(DEFAULT_ERROR);
    const path=join(frozenRoot,name);
    fd=await open(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
    const before=await fd.stat({bigint:true});
    if(!before.isFile()||before.uid!==BigInt(process.getuid())||(before.mode&0o277n)||
      (before.mode&0o100n)||before.nlink!==1n||before.size<1n||before.size>BigInt(Number.MAX_SAFE_INTEGER-1))
      throw Error(DEFAULT_ERROR);
    const byteLength=Number(before.size), sha=createHash('sha256');
    const node=realpathSync(process.execPath),worker=realpathSync(mode==='png'?PNG_WORKER:mode==='kube'?KUBE_WORKER:mode==='lock'?LOCK_WORKER:WORKER);
    child=spawn('/usr/bin/sandbox-exec',['-p',profile(node,worker),node,'--max-old-space-size=64',worker],
      {cwd:'/',env:{HOME:'/var/empty',PATH:'/usr/bin:/bin',LANG:'C',OPENSSL_CONF:'/dev/null'},
       stdio:['pipe','pipe','ignore'],detached:true});
    const ac=new AbortController();
    abort=()=>{ac.abort();if(child.pid)try {process.kill(-child.pid,'SIGKILL');} catch{}};
    signal?.addEventListener('abort',abort,{once:true});
    if(signal?.aborted)abort();
    let out='', bytes=0;
    let outputBytes=0;
    child.stdout.on('data',buf=>{
      outputBytes+=buf.length;
      if(outputBytes>8192){child.stdout.destroy();abort();return;}
      out+=buf.toString('utf8');
    });
    const count=new Transform({transform(buf,_encoding,cb) {
      bytes+=buf.length;
      if(bytes>byteLength){cb(Error(DEFAULT_ERROR));return;}
      sha.update(buf);
      cb(null,buf);
    }});
    // No total-time/size truncation, but stop if the pipeline stops progressing.
    const check=setInterval(()=>{if(last===bytes)abort();last=bytes;},10000);
    let last=-1;
    try {
      const [[code,sig]]=await Promise.all([once(child,'close'),pipeline(
        fd.createReadStream({autoClose:false,highWaterMark:256*1024}),count,child.stdin,{signal:ac.signal})]);
      if(code!==0||sig||ac.signal.aborted||bytes!==byteLength||sha.digest('hex')!==expectedSha256)
        throw Error(DEFAULT_ERROR);
    } finally { clearInterval(check); }
    const after=await fd.stat({bigint:true}), endRoot=await lstat(frozenRoot), named=await lstat(path,{bigint:true});
    if(!['dev','ino','size','mtimeNs','ctimeNs','mode'].every(k=>before[k]===after[k]&&after[k]===named[k])||
      root.ino!==endRoot.ino||root.dev!==endRoot.dev||root.mode!==endRoot.mode||root.uid!==endRoot.uid||signal?.aborted)
      throw Error(DEFAULT_ERROR);
    const receipt=(mode==='png'?parseFrozenPngWorkerResult:mode==='kube'?parseKube:mode==='lock'?parseLock:parse)(out,byteLength,expectedSha256);
    return Object.freeze({...receipt,status:'limited_static',sandbox:'macos-seatbelt',
      targetExecuted:false,commandAuthority:false,network:false,extraReadRoots:false});
  } catch {
    abort?.();
    throw Error(DEFAULT_ERROR);
  } finally {
    signal?.removeEventListener('abort',abort);
    await fd?.close().catch(()=>{});
  }
}
