import { test } from 'node:test';
import assert from 'node:assert/strict';
import { promises as fs } from 'node:fs';
import { createHash } from 'node:crypto';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

const app=process.env.ARMOR_REVIEW_APP;
const resources=process.env.ARMOR_REVIEW_RESOURCE;
test('packaged dashboard binary inspection returns an actual Ghidra report without executing the file', {skip: !app && !resources && 'set ARMOR_REVIEW_APP to the exact macOS app bundle',timeout:90000},async()=>{
 const armor=resources || join(app,'Contents','Resources','armor');
 process.env.SCRIPTURE_GHIDRA_HOME=join(armor,'tools','ghidra');
 process.env.JAVA_HOME=join(armor,'tools','jdk');
 process.env._JAVA_OPTIONS='-Xmx512m -XX:ActiveProcessorCount=1';
 const {createArmorDashboard}=await import(pathToFileURL(join(armor,'dashboard.mjs')));
 const work=await fs.mkdtemp(join(tmpdir(),'armor-ghidra-dashboard-'));
 const file=join(work,'fixture.bin'), identityDir=join(work,'identity');
 const bytes=await fs.readFile('/usr/bin/true');
 await fs.writeFile(file,bytes,{mode:0o600});
 const sha=createHash('sha256').update(bytes).digest('hex');
 const now=Math.floor(Date.now()/1000);
 const json=(data,status=200,headers={})=>new Response(JSON.stringify(data),{status,headers:{'content-type':'application/json',...headers}});
 let installation;
 const server=createArmorDashboard({identityDir,fetchImpl:async(uri,options)=>{
  assert.equal(new URL(uri).origin,'https://www.ronininc.org');
  const action=new URL(uri).pathname.split('/').pop();
  const body=options.body?JSON.parse(options.body):null;
  if(action==='login')return json({ok:true,emailCodeRequired:true,email:'fixture@example.test',purpose:'login',challengeId:'fixture',expiresAt:now+300},202);
  if(action==='verify')return json({ok:true,mfaVerified:true,member:{email:'fixture@example.test',paid:true}},200,{'set-cookie':'ronin_armor='+'d'.repeat(64)+';HttpOnly;Secure;Path=/;SameSite=Strict'});
  if(action==='me')return json({ok:true,mfaVerified:true,member:{email:'fixture@example.test',paid:true,mfa_verified_at:now}});
  if(action==='reserve'){installation=body;return json({installationId:body.installationId,reserved:true,quotaReservationOnly:true,deviceAdmissionGranted:false});}
  if(action==='check'){assert.deepEqual(body,installation);return json({ok:true,installationId:body.installationId,active:true,quotaReservationOnly:true,deviceAdmissionGranted:false});}
  if(action==='entitlement')return json({schema:'ronin.armor-entitlement/v1',product:'scripture-armor',entitled:true,verifiedAt:now,term:{startsAt:now-10,endsAt:now+3600},discordAccess:'separate_verified_admission_required'});
  throw Error('Unexpected external service operation: '+action);
 }});
 try {
  await new Promise((resolve,reject)=>server.listen(0,'127.0.0.1',resolve).once('error',reject));
  const origin='http://127.0.0.1:'+server.address().port;
  const html=await(await fetch(origin)).text();
  const token=JSON.parse(/const TOKEN=("[^"]+")/.exec(html)[1]);
  const headers={origin,'content-type':'application/json','x-scripture-armor-token':token};
  async function post(route,value,expected=200){
   const response=await fetch(origin+route,{method:'POST',headers,body:JSON.stringify(value)});
   const body=await response.json();
   assert.equal(response.status,expected,JSON.stringify(body));
   return body;
  }
  await post('/api/scan',{path:file},401);
  await post('/api/account/login',{email:'fixture@example.test',password:'synthetic-password'});
  await post('/api/account/verify',{code:'12345678'});
  await post('/api/activate',{acceptTerms:true,confirmMigration:true});
  const scan=await post('/api/scan',{path:file});
  const {record,runId}=scan;
  assert.equal(record.target_class,'binary'); assert.equal(record.engine.name,'ghidra-headless');
  assert.match(record.engine.version,/12\.2/); assert.equal(record.target_sha256,sha);
  assert.equal(record.verdict,'pass'); assert.equal(record.analysis_confidence,'full'); assert.ok(record.duration_ms>0);
  assert.ok(record.findings.some(f=>f.rule==='library-identification-status'));
  const status=await (await fetch(origin+'/api/status',{headers})).json();
  assert.ok(status.feed.some(e=>e.type==='tool-activity'&&e.toolId==='binary-analysis'&&e.state==='completed'&&e.run===runId));
  const {toolActivityRows,scanReportHtml}=await import(pathToFileURL(join(armor,'dashboard-view.mjs')));
  const registry=JSON.parse(await fs.readFile(join(armor,'tool-registry.json'),'utf8'));
  const shown=toolActivityRows(status.feed,registry);
  assert.equal(shown.scan,runId);
  const row=shown.rows.find(row=>row.tool==='Ghidra binary analysis');
  assert.equal(row?.state,'completed');
  const report=scanReportHtml(scan);
  assert.ok(report.includes(runId));
  assert.ok(report.includes(sha));
  assert.match(report,/ghidra-headless/);
  const text=join(work,'safe.txt');
  await fs.writeFile(text,'harmless non-binary fixture');
  const nonbinary=await post('/api/scan',{path:text});
  assert.notEqual(nonbinary.record.engine.name,'ghidra-headless');
  const after=await (await fetch(origin+'/api/status',{headers})).json();
  assert.ok(!after.feed.some(e=>e.toolId==='binary-analysis'&&e.run===nonbinary.runId));
  assert.ok(!toolActivityRows(after.feed,registry,nonbinary.runId).rows.some(row=>row.toolId==='binary-analysis'));
  assert.equal(toolActivityRows(after.feed,registry,runId).scan,runId);
  assert.deepEqual(await fs.readFile(file),bytes);
  assert.equal((await fs.stat(file)).mode&0o777,0o600);
  if(process.env.ARMOR_GHIDRA_HTML)await fs.writeFile(process.env.ARMOR_GHIDRA_HTML,report,{flag:'wx',mode:0o600});
  if(process.env.ARMOR_GHIDRA_REPORT)await fs.writeFile(process.env.ARMOR_GHIDRA_REPORT,JSON.stringify({scope:'packaged loopback dashboard with synthetic account service and non-executable harmless fixture',runId,terminal:{scan:shown.scan,toolId:row.toolId,state:row.state},plainText:{runId:nonbinary.runId,ghidraCompletion:false},...record},null,2)+'\n',{flag:'wx',mode:0o600});
 } finally {
  server.closeAllConnections();
  await new Promise(resolve=>server.close(resolve));
  await fs.rm(work,{recursive:true,force:true});
 }
});
