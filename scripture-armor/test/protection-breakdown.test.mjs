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
    protection:{state:'routed_work_active'},
    repositoryReview:{id:'fixture-review',scanned:5,deferred:1,findings:2,totalFiles:8},
    firewall:{installationFilesPresent:true,pfEnabled:true,mainRulesetReferencesAnchor:true,liveAnchorRulesPresent:true},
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
  const stale=buildProtectionBreakdown({deviceScan:{updatedAt:'2026-11-24T10:00:00Z',checked:3},protection:{state:'routed_work_active'}},{now:Date.parse('2026-11-24T10:05:00Z')});
  assert.equal(stale.stale,true);
  assert.equal(stale.badges.find(x=>x.key==='daemon').status,'Stale');
  const html=renderArmorDashboard({token:'fixture',logo:'',reportLogo:'',emblemMasks:{},termsText:'',checkout:{download:'#',discordMembership:'#'}});
  const script=html.slice(html.indexOf('<script>')+8,html.lastIndexOf('</script>'));
  assert.doesNotThrow(()=>new Function(script));
  assert.match(html,/Counts only — no verified denominator/);
  assert.doesNotMatch(html,/health score/i);
});

test('firewall labels distinguish absent, unreadable, inactive and active evidence',()=>{
  assert.deepEqual(firewallPresentation({installationFilesPresent:false}),{state:'not-installed',tone:'inactive',label:'Firewall not yet installed',detail:'First install has not completed.'});
  assert.equal(firewallPresentation({install:{running:true,step:'admin-install'}}).state,'installing');
  assert.deepEqual(firewallPresentation({receiptLoaded:true,install:{step:'bootstrap-daemon',errorLine:'launchctl: bootstrap failed'}}),{
    state:'install-failed',tone:'inactive',label:'Firewall install failed at bootstrap-daemon',detail:'launchctl: bootstrap failed',
  });
  const unreadable=firewallPresentation({installationFilesPresent:true,pfEnabled:null,mainRulesetReferencesAnchor:null,liveAnchorRulesPresent:null});
  assert.equal(unreadable.label,'Firewall installed; enforcement unverified');
  assert.match(unreadable.detail,/unreadable/);
  const inactive=firewallPresentation({installationFilesPresent:true,pfEnabled:true,mainRulesetReferencesAnchor:false,liveAnchorRulesPresent:false});
  assert.equal(inactive.label,'Firewall verified inactive');
  const active=firewallPresentation({installationFilesPresent:true,pfEnabled:true,mainRulesetReferencesAnchor:true,liveAnchorRulesPresent:true});
  assert.equal(active.label,'Firewall enforcement verified active');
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
