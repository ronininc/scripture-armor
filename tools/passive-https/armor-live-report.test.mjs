import {test} from 'node:test';
import assert from 'node:assert/strict';
import {exactTarget,report,publicV4} from './armor-live-report.mjs';
const url='https://example.com/';
test('rejects credentials, queries, fragments and IPs',()=>{
  for (const u of ['http://example.com/','https://a@example.com/','https://example.com/?a=1','https://example.com/#x','https://127.0.0.1/'])
    assert.throws(()=>exactTarget(u));
});
test('no DNS or HTTP before exact approval',async()=>{
  await assert.rejects(report(url,'yes',{resolveDns:()=>assert.fail(),requestHead:()=>assert.fail()}),/approval/);
});
test('nonpublic DNS response refuses before HTTP',async()=>{
  for (const ip of ['127.0.0.1','10.0.0.1','169.254.169.254','192.168.1.1','203.0.113.1','240.1.1.1']){
    assert.equal(publicV4(ip),false);
    await assert.rejects(report(url,url,{resolveDns:async()=>[{address:ip}],requestHead:()=>assert.fail()}),/public IPv4/);
  }
});
test('single approved request, reports 302 without following it',async()=>{
  let calls=0;
  const r=await report(url,url,{resolveDns:async()=>[{address:'93.184.216.34'}],requestHead:async(u,ip)=>{
    calls++;assert.equal(u.href,url);assert.equal(ip,'93.184.216.34');return {status:302,headerPresent:{}};
  }});
  assert.equal(calls,1);assert.equal(r.status,302);assert.equal(r.redirectsFollowed,false);assert.equal(r.requestBody,false);
});
