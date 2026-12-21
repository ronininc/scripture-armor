// Fixed owned package-lock JSON bytes only. No dependency lookup or execution.
import {createHash} from 'node:crypto';

// Support ordinary npm v2/v3 installed package keys: node_modules/name or
// node_modules/@scope/name, optionally nested or under a recorded workspace.
const NPM_NAME_PART = /^[A-Za-z0-9][A-Za-z0-9._~-]{0,213}$/u;
const NPM_VERSION = /^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/u;
const record = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const namePart = value => typeof value === 'string' && NPM_NAME_PART.test(value) && value !== 'node_modules';

function nextInstalledPackage(parts, start) {
  if (parts[start] !== 'node_modules') return -1;
  const name = parts[start+1];
  if (name?.startsWith('@')) {
    return namePart(name.slice(1)) && namePart(parts[start+2]) ? start+3 : -1;
  }
  return namePart(name) ? start+2 : -1;
}

function installedMapPath(parts, first) {
  let cursor = first;
  while (cursor < parts.length) {
    cursor = nextInstalledPackage(parts,cursor);
    if (cursor < 0) return null;
  }
  return cursor === parts.length;
}

function registryMapPath(path, linkedWorkspaces) {
  const parts = path.split('/');
  const first = parts.indexOf('node_modules');
  if (first < 0 || parts.length > 80) return null;
  if (first > 0 && !linkedWorkspaces.has(parts.slice(0,first).join('/'))) return null;
  return installedMapPath(parts,first);
}

function declaredWorkspace(workspaces, location) {
  const parent = location.split('/').slice(0,-1).join('/');
  return workspaces.some(pattern => typeof pattern === 'string' &&
    (pattern === location || (parent && pattern === parent + '/*')));
}

function hasPlaintextLockfileRegistry(data) {
  if (!record(data) || ![2,3].includes(data.lockfileVersion) || !record(data.packages) ||
      !Object.hasOwn(data.packages,'') || !record(data.packages[''])) return null;
  const root = data.packages[''];
  if (typeof data.name !== 'string' || typeof root.name !== 'string' || root.name !== data.name ||
      !/^(?:@[A-Za-z0-9][A-Za-z0-9._~-]{0,213}\/)?[A-Za-z0-9][A-Za-z0-9._~-]{0,213}$/u.test(data.name) ||
      typeof data.version !== 'string' || !NPM_VERSION.test(data.version) || root.version !== data.version) return null;
  const packages = Object.entries(data.packages);
  const linkedWorkspaces = new Set();
  if (Array.isArray(root.workspaces) && root.workspaces.some(value => typeof value === 'string' && value.trim())) {
    for (const [path,entry] of packages) {
      const parts = path.split('/');
      if (nextInstalledPackage(parts,0) !== parts.length || !record(entry) || entry.link !== true ||
          typeof entry.resolved !== 'string' || !entry.resolved.split('/').every(namePart) ||
          !declaredWorkspace(root.workspaces,entry.resolved) || !Object.hasOwn(data.packages,entry.resolved) ||
          !record(data.packages[entry.resolved])) continue;
      linkedWorkspaces.add(entry.resolved);
    }
  }
  return packages.some(([path,entry]) => {
    if (!registryMapPath(path,linkedWorkspaces) || !record(entry) || entry.link === true ||
        typeof entry.version !== 'string' || !NPM_VERSION.test(entry.version) ||
        typeof entry.resolved !== 'string' || !/^http:\/\//i.test(entry.resolved)) return false;
    // URL parses the literal only; it never resolves DNS or opens a socket.
    try { return new URL(entry.resolved).protocol === 'http:'; }
    catch { return false; }
  });
}

const ws=/[ \t\r\n]+/y;
// Each character has at most one branch. JSON.parse below handles escapes;
// terminal-delimiter validation prevents accepting split/partial scalars.
const lex=/"(?:[^"\\\u0000-\u001f]|\\(?:["\\/bfnrt]|u[\da-fA-F]{4}))*"|true|false|null|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?|[{}\[\]:,]/y;
const delim=/[ \t\r\n,}\]]/;
const LIMIT=16384;
let stack=[], ended=false, failed=false, tail='', retained=0, data;
const map=()=>Object.create(null);
const scalarFields=new Set(['name','version','resolved','link']);
function reject(){throw Error('unsupported_lock_json');}
function budget(amount){retained+=amount;if(retained>1048576)reject();}
function roleFor(frame){
 if(!frame)return 'root';
 const key=frame.key;
 if(frame.role==='root'){
   if(key==='packages')return 'packages';
   if(['name','version','lockfileVersion'].includes(key))return 'scalar';
 }
 if(frame.role==='packages')return key===''?'rootEntry':'entry';
 if(frame.role==='rootEntry'&&key==='workspaces')return 'workspaces';
 if((frame.role==='rootEntry'||frame.role==='entry')&&scalarFields.has(key))return 'scalar';
 if(frame.role==='workspaces')return 'workspace';
 return 'skip';
}
function note(parent,value){
 if(parent){
  if(parent.out&&value!==undefined){
   if(parent.type==='array'){
    if(parent.out.length===4096)reject();
    parent.out.push(value);
   }else parent.out[parent.key]=value;
  }
  parent.state='end';
 }else{ended=true;data=value;}
}
function begin(token,role,parent){
 const type=token==='{'?'object':token==='['?'array':'scalar';
 if(type!=='scalar'){
  if(stack.length===64)reject();
  const out=type==='object'&&['root','packages','rootEntry','entry'].includes(role)?
   map():type==='array'&&role==='workspaces'?[]:undefined;
  if(out)budget(8);
  stack.push({role:out?role:'skip',type,out,state:'first',seen:new Set()});return;
 }
 if(role!=='scalar'&&role!=='workspace'){note(parent);return;}
 const value=JSON.parse(token);
 // Non-string workspaces do not count as declarations in the legacy rule.
 if(role==='workspace'&&typeof value!=='string'){note(parent);return;}
 budget(typeof value==='string'?value.length+1:1);
 note(parent,value);
}
function finish(frame){stack.pop();note(stack.at(-1),frame.out);}
function consume(token){
 const frame=stack.at(-1);
 if(!frame){
  if(ended||token!=='{')reject();
  begin(token,'root');return;
 }
 const state=frame.state, object=frame.type==='object', close=object?'}':']';
 if(state==='end'){
  if(token===close){finish(frame);return;}
  if(token!==',')reject();
  frame.state='next';return;
 }
 if(state==='first'&&token===close){finish(frame);return;}
 if(object&&(state==='first'||state==='next')){
  if(token[0]!=='"')reject();
  const key=JSON.parse(token);
  const pkgs=frame.role==='packages';
  if(key.length>(pkgs?2048:256)||frame.seen.size===(pkgs?4096:128)||frame.seen.has(key))reject();
  if(pkgs)budget(key.length+1);
  frame.seen.add(key);frame.key=key;frame.state='colon';return;
 }
 if(state==='colon'){if(token!==':')reject();frame.state='value';return;}
 if(/^[}:,\]]$/.test(token))reject();
 begin(token,roleFor(frame),frame);
}
function feed(part,final=false){
 const text=tail+part; tail='';
 for(let p=0;p<text.length;){
  ws.lastIndex=p;
  if(ws.test(text)){p=ws.lastIndex;continue;}
  lex.lastIndex=p;
  const match=lex.exec(text), stop=lex.lastIndex;
  const atomic=match&&match[0].length>0&&!/^[{}\[\]:,"]/.test(match[0]);
  if(!match||(atomic&&stop===text.length&&!final)){
   if(final||text.length-p>LIMIT)reject();
   tail=text.slice(p);return;
  }
  if(atomic&&!delim.test(text[stop]??'')&&stop<text.length){
   // Fractions/exponents can straddle reads; recheck one bounded suffix.
   if(!final&&text.length-p<=LIMIT){tail=text.slice(p);return;}
   reject();
  }
  if(stop-p>LIMIT)reject();
  consume(match[0]);p=stop;
 }
}
const hash=createHash('sha256'), decoder=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true});
let byteLength=0, hit=null;
for await(const chunk of process.stdin){
 byteLength+=chunk.length;hash.update(chunk);
 if(!failed)try {feed(decoder.decode(chunk,{stream:true}));}
 catch {failed=true;stack=[];tail='';data=undefined;}
}
if(!failed)try{feed(decoder.decode(),true);if(ended)hit=hasPlaintextLockfileRegistry(data);}
catch {hit=null;}
process.stdout.write(JSON.stringify({schema:'scripture-armor.fixed-lock-eof/1',
 byteLength,contentSha256:hash.digest('hex'),eof:true,
 reason:hit===null?'npm_lock_not_scanned':'npm_lock_distribution_only',
 findings:hit?[{rule:'NPM_LOCK_PLAINTEXT_DISTRIBUTION',line:1}]:[]}));
