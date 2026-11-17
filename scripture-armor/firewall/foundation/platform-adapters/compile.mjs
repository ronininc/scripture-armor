// Pure compilation only. No subprocess, OS mutation or privilege request.
import {compilePolicy} from '../firewall-core.mjs';
const table='scripture_armor';
function supported(input){
 const policy=compilePolicy(input);
 for(const r of policy.rules){
  if(r.appId!==undefined)throw Error('per-app predicate unsupported by these candidate backends');
  if(r.protocol==='other')throw Error('other-protocol predicate requires native specification');
 }
 return policy;
}
export function compileNft(input){
 const p=supported(input);
 const lines=[`add table inet ${table}`,`add chain inet ${table} outbound { type filter hook output priority 0; policy ${p.defaultAction==='allow'?'accept':'drop'}; }`];
 // nft evaluates rule order: deny-overrides-allow matches the reference contract.
 for(const action of ['block','allow'])for(const r of p.rules.filter(r=>r.action===action)){
  const clauses=[];
  if(r.family)clauses.push(`meta nfproto ipv${r.family}`);
  if(r.address)clauses.push(`${r.address.includes(':')?'ip6':'ip'} daddr ${r.address}`);
  if(r.protocol==='tcp'||r.protocol==='udp')clauses.push(`meta l4proto ${r.protocol}`);
  else if(r.protocol==='icmp')clauses.push('meta l4proto { icmp, ipv6-icmp }');
  if(r.port)clauses.push(`${r.protocol} dport ${r.port}`);
  clauses.push(action==='block'?'drop':'accept');
  lines.push(`add rule inet ${table} outbound ${clauses.join(' ')} comment "armor:${p.revision}:${r.id}"`);
 }
 return Object.freeze({backend:'nftables-candidate/v1',scope:'host-network-namespace-local-output',batch:lines.join('\n')+'\n',active:false,coverageVerified:false});
}
export function compileWfp(input){
 const p=supported(input),filters=[];
 for(const family of [4,6]){
  const layer=`FWPM_LAYER_ALE_AUTH_CONNECT_V${family}`;
  for(const r of p.rules){
   if(r.family&&r.family!==family)continue;
   if(r.address&&(r.address.includes(':')?6:4)!==family)continue;
   const conditions=[];
   if(r.address)conditions.push({field:'FWPM_CONDITION_IP_REMOTE_ADDRESS',family,exactAddress:r.address});
   if(r.protocol)conditions.push({field:'FWPM_CONDITION_IP_PROTOCOL',value:r.protocol==='tcp'?6:r.protocol==='udp'?17:family===4?1:58});
   if(r.port)conditions.push({field:'FWPM_CONDITION_IP_REMOTE_PORT',value:r.port});
   filters.push({layer,ruleId:r.id,weight:r.action==='block'?65535:32768,action:r.action==='block'?'FWP_ACTION_BLOCK':'FWP_ACTION_PERMIT',conditions});
  }
  filters.push({layer,ruleId:'default',weight:1,action:p.defaultAction==='block'?'FWP_ACTION_BLOCK':'FWP_ACTION_PERMIT',conditions:[]});
 }
 return Object.freeze({backend:'wfp-ale-candidate/v1',revision:p.revision,scope:'outbound-connection-authorization',filters,active:false,coverageVerified:false});
}
