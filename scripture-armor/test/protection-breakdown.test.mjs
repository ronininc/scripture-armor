import test from 'node:test';
import assert from 'node:assert/strict';
import {buildProtectionBreakdown,firewallPresentation,renderArmorDashboard} from '../dashboard-view.mjs';

test('protection breakdown keeps distinct evidence badges and overlapping counts',()=>{
  const now=Date.parse('2026-11-24T18:00:00Z');
  const result=buildProtectionBreakdown({
    deviceScan:{updatedAt:'2026-11-24T17:59:30Z',checked:80,blocked:10,findings:7,totalFiles:100,wholeDeviceCoverageVerified:false},
    deviceHistory:[
      {at:'2026-11-24T17:58:00Z',checked:40,findings:3},
      {at:'2026-11-24T17:59:30Z',checked:80,findings:7},
    ],
    protection:{connected:true,state:'routed_work_active',sampledAt:'2026-11-24T17:59:59Z',receivedAt:'2026-11-24T17:59:59Z',checkedAt:'2026-11-24T17:59:59Z'},
    repositoryReview:{id:'fixture-review',scanned:5,deferred:1,findings:2,totalFiles:8},
    firewall:{installationFilesPresent:true,pfEnabled:true,mainRulesetReferencesAnchor:true,liveAnchorRulesPresent:true,baselineRulesVerified:true},
  },{now,staleAfterMs:120_000});
  assert.equal(result.mode,'trend');
  assert.equal(result.stale,false);
  assert.deepEqual(result.current,{checked:80,awaitingReview:7,deferred:10,remaining:10});
  assert.equal(result.corpus[0].findings,7);
  assert.deepEqual(result.corpus[1],{key:'repository',label:'Repository review',checked:5,deferred:1,remaining:2,findings:2,total:8});
  assert.equal(result.badges.find(x=>x.key==='daemon').status,'Connected');
  assert.equal(result.badges.find(x=>x.key==='routed').status,'Active');
  assert.equal(result.badges.find(x=>x.key==='whole').status,'Unverified');
  assert.equal(result.badges.find(x=>x.key==='firewall').tone,'verified');
});

test('missing and stale inputs stay unknown and totals are never invented',()=>{
  const missing=buildProtectionBreakdown({}, {now:100_000});
  assert.equal(missing.mode,'current');
  assert.equal(missing.stale,true);
  assert.equal(missing.corpus[0].total,null);
  assert.equal(missing.corpus[0].remaining,null);
  assert.ok(missing.badges.every(x=>x.tone!=='verified'));
  const stale=buildProtectionBreakdown({deviceScan:{updatedAt:'2026-11-24T10:00:00Z',checked:3},protection:{connected:true,state:'routed_work_active',checkedAt:'2026-11-24T10:00:00Z',receivedAt:'2026-11-24T10:00:00Z'}},{now:Date.parse('2026-11-24T10:05:00Z')});
  assert.equal(stale.stale,true);
  assert.equal(stale.badges.find(x=>x.key==='daemon').status,'Stale');
  const html=renderArmorDashboard({token:'fixture',logo:'',reportLogo:'',emblemMasks:{},termsText:'',checkout:{download:'#',discordMembership:'#'}});
  const script=html.slice(html.indexOf('<script>')+8,html.lastIndexOf('</script>'));
  assert.doesNotThrow(()=>new Function(script));
  assert.match(html,/Counts only — no verified denominator/);
  assert.doesNotMatch(html,/health score/i);
});

test('daemon probe freshness is independent of the scoped device corpus',()=>{
  const now=Date.parse('2026-11-24T18:00:00Z');
  const checkedAt='2026-11-24T17:59:59Z';
  const snapshot={deviceScan:{state:'queued',wholeDeviceCoverageVerified:false},
    protection:{connected:true,state:'waiting_for_routed_work',receivedAt:checkedAt,sampledAt:null,checkedAt}};
  const view=buildProtectionBreakdown(snapshot,{now});
  assert.equal(view.stale,true);
  assert.deepEqual(view.badges.slice(0,3).map(b=>b.status),['Connected','Waiting','Unverified']);
  assert.match(view.badges[0].detail,/Last reply received .* · 1 s old/);
  const delayed=buildProtectionBreakdown({...snapshot,protection:{...snapshot.protection,sampledAt:'2026-11-24T17:55:00Z'}},{now});
  assert.equal(delayed.badges[0].status,'Stale');
  const unavailable=buildProtectionBreakdown({...snapshot,protection:{...snapshot.protection,connected:false,state:'daemon_unavailable'}},{now});
  assert.deepEqual(unavailable.badges.slice(0,2).map(b=>b.status),['Disconnected','Unverified']);
});

test('firewall labels distinguish absent, unreadable, inactive and active evidence',()=>{
  assert.deepEqual(firewallPresentation({installationFilesPresent:false}),{state:'not-installed',tone:'inactive',label:'Firewall not installed',detail:'Installation files were not found.'});
  const unreadable=firewallPresentation({installationFilesPresent:true,pfEnabled:null,mainRulesetReferencesAnchor:null,liveAnchorRulesPresent:null});
  assert.equal(unreadable.label,'Firewall installed; enforcement unverified');
  assert.match(unreadable.detail,/unreadable/);
  const denied=firewallPresentation({installationFilesPresent:true,pfEnabled:null,mainRulesetReferencesAnchor:true,liveAnchorRulesPresent:null,readErrors:{info:'permission-denied',anchor:'permission-denied'}});
  assert.match(denied.detail,/PF permission denied · main reference present · live anchor rules permission denied/);
  const inactive=firewallPresentation({installationFilesPresent:true,pfEnabled:true,mainRulesetReferencesAnchor:false,liveAnchorRulesPresent:false});
  assert.equal(inactive.label,'Firewall verified inactive');
  const active=firewallPresentation({installationFilesPresent:true,pfEnabled:true,mainRulesetReferencesAnchor:true,liveAnchorRulesPresent:true,baselineRulesVerified:true});
  assert.equal(active.label,'Firewall baseline verified active');
  assert.equal(active.tone,'verified');
});

test('overview renderer is read-only and firewall rendering does not mutate policy',()=>{
  const html=renderArmorDashboard({token:'fixture',logo:'',reportLogo:'',emblemMasks:{},termsText:'',checkout:{download:'#',discordMembership:'#'}});
  const chart=html.slice(html.indexOf('function renderChart'),html.indexOf('function render(s)'));
  assert.doesNotMatch(chart,/fetch\(|call\(|postMessage|onclick|\/api\//);
  const firewall=html.slice(html.indexOf('function renderFirewall'),html.indexOf('let firewallPolls'));
  assert.doesNotMatch(firewall,/fetch\(|call\(|postMessage|onclick|pfctl/);
  assert.match(firewall,/textContent=text/);
});
