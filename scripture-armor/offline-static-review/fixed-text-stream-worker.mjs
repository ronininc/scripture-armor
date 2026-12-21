// Fixed, report-only protocol. Input is untrusted UTF-8 on stdin, never code.
import {createHash} from 'node:crypto';

const LIMIT_REPORT=25, CARRY=192;
const rules=[
  ['PRIVATE_KEY_HEADER', /-----BEGIN (?:[A-Z0-9]{1,24} ){0,4}PRIVATE KEY-----/],
  ['TLS_VERIFY_DISABLED', /\b(?:["']?(?:rejectUnauthorized|verify_ssl|verify_tls|verify_certs|ssl_verify)["']? *[:=] *(?:false|0)\b|["']?insecure_skip_verify["']? *[:=] *true\b|NODE_TLS_REJECT_UNAUTHORIZED *= *["']?0(?:["']| |$))/i],
  ['DEBUG_ENABLED', /\b["']?(?:debug|app_debug|debug_mode)["']? *[:=] *["']?(?:true|yes|1)\b/i],
];
const archive=['504b0304','504b0506','504b0708','1f8b','425a68','fd377a585a00','377abcaf271c','526172211a07','28b52ffd'];

const sha=createHash('sha256'), decoder=new TextDecoder('utf-8',{fatal:true});
let bytes=0, lines=1, count=0, carry='', priorCR=false, priorSpace=false, sentinel='', seen=0, reason='fixed_text_rules_only';
const findings=[], intro=Buffer.alloc(262);
let copied=0;

// Collapse runs of horizontal ASCII spaces before applying bounded-size
// patterns, so even arbitrarily long separation can cross the window.
function segment(src, final=false) {
  if(!src && !final)return;
  let text=src.replace(/[ \t]+/g,' ');
  if(priorSpace&&text.startsWith(' '))text=text.slice(1);
  if(src)priorSpace=/[ \t]$/.test(src);
  const s=sentinel+carry+text;
  // An unfinished final token might gain a word character in the next
  // chunk. Hold the final character outside the search until resolved.
  const body=final?s:s+'a';
  for(let i=0;i<rules.length;i++) {
    if(seen&(1<<i))continue;
    if(rules[i][1].test(body)){
      seen|=1<<i;
      count++;
      if(findings.length<LIMIT_REPORT)findings.push({rule:rules[i][0],line:lines});
    }
  }
  if(s.length>CARRY){
    const first=s.length-CARRY;
    sentinel=/[A-Za-z0-9_]/.test(s[first-1])?'a':' ';
    carry=s.slice(first);
  } else if(!sentinel) carry=s;
  else carry=s.slice(1);
}
function scan(text) {
  if(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\x9F]/u.test(text)) { reason='unsupported_text'; return; }
  const breaks=/\r\n|[\r\n]/g;
  let from=0;
  if(priorCR&&text.startsWith('\n')) {from=1;breaks.lastIndex=1;}
  if(text)priorCR=text.endsWith('\r');
  for(let m;(m=breaks.exec(text));){
    segment(text.slice(from,m.index),true);
    if(!Number.isSafeInteger(++lines))throw Error();
    from=breaks.lastIndex;
    carry=sentinel='';priorSpace=false;seen=0;
  }
  segment(text.slice(from));
}
try {
  if(process.argv.length!==2)throw Error();
  for await(const chunk of process.stdin){
    bytes+=chunk.length;
    if(!Number.isSafeInteger(bytes))throw Error();
    sha.update(chunk);
    if(copied<intro.length)copied+=chunk.copy(intro,copied,0,Math.min(chunk.length,intro.length-copied));
    if(reason==='fixed_text_rules_only') {
      try {scan(decoder.decode(chunk,{stream:true}));}
      catch {reason='unsupported_text';}
    }
  }
  if(!bytes)throw Error();
  if(reason==='fixed_text_rules_only'){
    try { scan(decoder.decode()); segment('',true); }
    catch {reason='unsupported_text';}
  }
  const head=intro.subarray(0,Math.min(copied,8)).toString('hex');
  if(archive.some(x=>head.startsWith(x))||intro.subarray(257,262).toString('ascii')==='ustar')reason='container_not_scanned';
  process.stdout.write(JSON.stringify({schema:'scripture-armor.fixed-text-eof/1',byteLength:bytes,contentSha256:sha.digest('hex'),eof:true,
    reason,lineCount:reason==='fixed_text_rules_only'?lines:null,findings:reason==='fixed_text_rules_only'?findings:[],
    findingsOmitted:reason==='fixed_text_rules_only'?count-findings.length:0}));
} catch {process.exitCode=2;}
