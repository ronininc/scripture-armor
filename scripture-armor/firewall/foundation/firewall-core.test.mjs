import test from 'node:test';
import assert from 'node:assert/strict';
import {compilePolicy,decideFlow,createMembershipGate,adapters,activationStatus,validateAdapter} from './firewall-core.mjs';
const policy=(rules=[],defaultAction='allow')=>compilePolicy({version:1,revision:1,defaultAction,rules});
const flow={direction:'outbound',protocol:'tcp',family:4,address:'192.0.2.2',port:443,appId:'app.example'};
test('default block and no implicit loopback bypass',()=>{
 assert.equal(decideFlow(policy([],'block'),flow).action,'block');
 assert.equal(decideFlow(policy([],'block'),{...flow,address:'127.0.0.1'}).action,'block');
});
test('deny overrides broader allow regardless order',()=>{
 const allow={id:'allow',action:'allow'}, block={id:'deny',action:'block',address:'192.0.2.2'};
 for(const rules of [[allow,block],[block,allow]]) assert.equal(decideFlow(policy(rules),flow).ruleId,'deny');
});
test('per application matching has no header/user string bypass',()=>{
 const p=policy([{id:'app',appId:'app.example',action:'allow'}],'block');
 assert.equal(decideFlow(p,flow).action,'allow');
 assert.equal(decideFlow(p,{...flow,appId:'other'}).action,'block');
 assert.equal(decideFlow(p,{...flow,headers:{appId:'app.example'}}).reason,'invalid-flow');
});
test('IPv6 UDP QUIC path is not silently omitted',()=>{
 const p=policy([{id:'quic',action:'block',protocol:'udp',family:6,port:443}]);
 assert.equal(decideFlow(p,{...flow,protocol:'udp',family:6,address:'2001:db8::2'}).action,'block');
});
test('unknown input fail closed',()=>{
 for(const patch of [{protocol:'bogus'},{port:0},{family:6},{direction:'inbound'},{address:'example.com'}]) assert.equal(decideFlow(policy(),{...flow,...patch}).action,'block');
});
test('invalid policy and unknown fields refused',()=>{
 for(const r of [{id:'a',action:'allow',command:'curl'},{id:'a',action:'allow',port:44},{id:'a',action:'block',address:'hostname'}]) assert.throws(()=>policy([r]));
 assert.throws(()=>policy([{id:'a',action:'allow'},{id:'a',action:'block'}]));
 assert.throws(()=>decideFlow({rules:[]},flow));
});
test('policy snapshot cannot be changed by caller',()=>{
 const rule={id:'a',action:'block'}; const p=policy([rule]);rule.action='allow';
 assert.equal(decideFlow(p,flow).action,'block');assert.throws(()=>p.rules.push(rule));
});
function setup(){
 let wall=1000000,mono=100,failed=false;
 const gate=createMembershipGate({wallNow:()=>wall,monotonicNow:()=>mono,maxOfflineMs:10000,verify:async()=>{
  if(failed)throw Error('offline');
  return {schema:'scripture-armor.verified-entitlement/1',verified:true,state:'valid',product:'scripture-armor',verifiedAt:wall/1000,term:{startsAt:900,endsAt:1020}};
 }});
 return {gate,tick:n=>{wall+=n;mono+=n;},rollback:()=>wall-=1000,offline:()=>failed=true};
}
test('existing membership not separate addon',async()=>{const s=setup();assert.equal(s.gate.status(),'refresh-required');assert.equal(await s.gate.refresh({},{}),'current');});
test('outage preserves bounded existing lease not permanent access',async()=>{const s=setup();await s.gate.refresh();s.offline();await assert.rejects(s.gate.refresh());s.tick(5000);assert.equal(s.gate.status(),'current');s.tick(5000);assert.equal(s.gate.status(),'refresh-required');});
test('clock rollback invalidates lease',async()=>{const s=setup();await s.gate.refresh();s.rollback();assert.equal(s.gate.status(),'clock-invalid');});
test('revocation expires immediately',async()=>{const s=setup();await s.gate.refresh();s.gate.revoke();assert.equal(s.gate.status(),'revoked');});
test('fresh process cannot inherit fabricated activation marker',()=>{assert.equal(setup().gate.status(),'refresh-required');});
test('different product rejected',async()=>{const g=createMembershipGate({verify:async()=>({product:'kingmaker'})});await assert.rejects(g.refresh());});
test('all platform declarations honestly unimplemented',()=>{for(const a of adapters){const s=activationStatus({adapter:a,membership:'current',osApproved:true,ownerEnabled:true,healthy:true,installed:true});assert.equal(s.state,'not-protected');assert.equal(s.wholeDeviceProtected,false);}});
test('app-only provider cannot claim device protection',()=>{const a=validateAdapter({...adapters[0],enforcement:'native',scope:'application',coverageVerified:true,protocols:['tcp','udp','icmp','other'],families:[4,6]});assert.ok(activationStatus({adapter:a,membership:'current'}).reasons.includes('device-coverage-unverified'));});
test('OS and owner approvals mandatory',()=>{const a=validateAdapter({...adapters[0],enforcement:'native',coverageVerified:true,protocols:['tcp','udp','icmp','other'],families:[4,6]});assert.ok(activationStatus({adapter:a,membership:'current',installed:true,healthy:true}).reasons.includes('approval-required'));});
test('simulated readiness never asserts live protection',()=>{const a=validateAdapter({...adapters[0],enforcement:'native',coverageVerified:true,protocols:['tcp','udp','icmp','other'],families:[4,6]});const s=activationStatus({adapter:a,membership:'current',osApproved:true,ownerEnabled:true,healthy:true,installed:true});assert.equal(s.state,'ready');assert.equal(s.wholeDeviceProtected,false);});
test('offline lease never extends subscription term',async()=>{
 let wall=1000000,mono=0;
 const gate=createMembershipGate({wallNow:()=>wall,monotonicNow:()=>mono,verify:async()=>({schema:'scripture-armor.verified-entitlement/1',verified:true,state:'valid',product:'scripture-armor',verifiedAt:1000,term:{startsAt:900,endsAt:1001}})});
 await gate.refresh();wall+=1000;mono+=1000;assert.equal(gate.status(),'refresh-required');
});
test('expired and stale entitlement rejected',async()=>{
 for(const receipt of [
  {schema:'scripture-armor.verified-entitlement/1',verified:true,state:'valid',product:'scripture-armor',verifiedAt:1000,term:{startsAt:900,endsAt:1000}},
  {schema:'scripture-armor.verified-entitlement/1',verified:true,state:'valid',product:'scripture-armor',verifiedAt:1,term:{startsAt:900,endsAt:1100}}
 ]) {
  const g=createMembershipGate({wallNow:()=>1000000,verify:async()=>receipt});await assert.rejects(g.refresh());assert.equal(g.status(),'refresh-required');
 }
});
test('null and missing flow are denied rather than crashing',()=>{
 for(const f of [null,undefined,{},[]])assert.equal(decideFlow(policy(),f).action,'block');
});
