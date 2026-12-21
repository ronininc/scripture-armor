// A JSON declaration check only: no cluster, YAML, execution or schema admission.
import {createHash} from 'node:crypto';

const unknown={type:'any'}, obj=(fields={})=>({type:'object',fields}),
 str=(literal)=>({type:'string',literal}), opt=(v)=>({...v,optional:true}),
 arr=(item,nonempty=false)=>({type:'array',item,nonempty});
const container=obj({name:str(),image:str(),securityContext:opt(obj({
  privileged:opt({type:'boolean',finding:true})
}))});
const root=obj({apiVersion:str('apps/v1'),kind:str('Deployment'),metadata:obj({name:str()}),
 spec:obj({selector:obj(),template:obj({spec:obj({
  containers:arr(container,true),initContainers:opt(arr(container))
 })})})});
const ws=/[ \t\r\n]+/y;
// Each character has at most one branch. JSON.parse below handles escapes;
// terminal-delimiter validation prevents accepting split/partial scalars.
const lex=/"(?:[^"\\\u0000-\u001f]|\\(?:["\\/bfnrt]|u[\da-fA-F]{4}))*"|true|false|null|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?|[{}\[\]:,]/y;
const delim=/[ \t\r\n,}\]]/;
const LIMIT=16384;
let stack=[], ended=false, found=false, failed=false, tail='';
function reject(){ throw Error('unsupported_kube_json'); }
function note(parent,hit){
 if(parent){parent.hit ||= hit; parent.state='end';}
 else {ended=true;found=hit;}
}
function begin(token,rule,parent) {
 const type=token==='{'?'object':token==='['?'array':token[0]==='"'?'string':
  token==='true'||token==='false'?'boolean':'other';
 if(rule.type!=='any'&&rule.type!==type)reject();
 if(type==='object'||type==='array'){
  if(stack.length===64)reject();
  stack.push({rule,type,state:'first',seen:new Set(),hit:false,count:0});return;
 }
 if(rule.type==='string'){
  const value=JSON.parse(token);
  if(rule.literal===undefined ? !value.trim() : value!==rule.literal)reject();
 }
 note(parent,Boolean(rule.finding&&token==='true'));
}
function finish(frame){
 if(frame.type==='object'){
  for(const [key,value] of Object.entries(frame.rule.fields??{}))
   if(!value.optional&&!frame.seen.has(key))reject();
 } else if(frame.rule.nonempty&&!frame.count)reject();
 stack.pop(); note(stack.at(-1),frame.hit);
}
function consume(token){
 const frame=stack.at(-1);
 if(!frame){if(ended)reject();begin(token,root);return;}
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
  if(key.length>256||frame.seen.size===128||frame.seen.has(key))reject();
  frame.seen.add(key);frame.key=key;frame.state='colon';return;
 }
 if(state==='colon'){if(token!==':')reject();frame.state='value';return;}
 if(/^[}:,\]]$/.test(token))reject();
 if(!object)frame.count=1;
 const fields=frame.rule.fields;
 const rule=object?(fields&&Object.hasOwn(fields,frame.key)?fields[frame.key]:unknown):
  frame.rule.item??unknown;
 begin(token,rule,frame);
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
let byteLength=0;
for await(const chunk of process.stdin){
 byteLength+=chunk.length;hash.update(chunk);
 if(!failed)try {feed(decoder.decode(chunk,{stream:true}));}
 catch {failed=true;stack=[];tail='';}
}
if(!failed)try{feed(decoder.decode(),true);if(!ended)reject();}
catch{failed=true;}
const hit=!failed&&found;
process.stdout.write(JSON.stringify({schema:'scripture-armor.fixed-kube-eof/1',
 byteLength,contentSha256:hash.digest('hex'),eof:true,
 reason:failed?'kube_json_not_scanned':'kube_declaration_only',
 findings:hit?[{rule:'K8S_DEPLOYMENT_PRIVILEGED_CONTAINER',line:1}]:[]}));
