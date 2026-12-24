import { paintScanProgress, scanProgressView } from './scan-progress.mjs';
import {REVIEW_INTAKE_MARKUP,REVIEW_INTAKE_SCRIPT} from './review-controls.mjs';
import {CODE_SCAN_MARKUP,CODE_SCAN_SCRIPT} from './code-scan-controls.mjs';
import { LIVE_MARKUP, attachLive } from './live-controls.mjs';
import { PERMISSIONS_MARKUP, attachPermissions } from './permissions-controls.mjs';
import { GLASS_STYLE } from './glass-style.mjs';
import { PHONES_MARKUP, attachPhones } from './phone-controls.mjs';
import { SEALED_MARKUP, attachSealed } from './sealed-controls.mjs';
import {BRAIN_PICKER_MARKUP,BRAIN_PICKER_SCRIPT} from './brain-controls.mjs';
import TOOL_CATALOG from './tool-catalog.json' with {type:'json'};
import TOOL_REGISTRY from './tool-registry.json' with {type:'json'};

const count = value => Number.isFinite(Number(value)) && Number(value) >= 0 ? Number(value) : 0;
const knownCount = value => Number.isFinite(Number(value)) && Number(value) >= 0 ? Number(value) : null;

export function firewallPresentation(firewall) {
  if (!firewall) return {state:'missing',tone:'unknown',label:'Firewall data missing',detail:'Enforcement unverified.'};
  const install = firewall.install;
  if (install?.running) return {state:'installing',tone:'unknown',label:'Firewall installing',detail:install.step};
  if (install?.errorLine) return {state:'install-failed',tone:'inactive',label:'Firewall install failed at ' + install.step,detail:install.errorLine};
  const installed = firewall.installationFilesPresent === true || firewall.installed === true;
  if (!installed) return {state:'not-installed',tone:'inactive',label:'Firewall not yet installed',detail:'First install has not completed.'};
  // The bridge's verdict governs when it carries one (2026-11-27,
  // the continuity fix): its evidence legs include the root
  // daemon's fresh reload receipt, which the raw fields below
  // cannot see — re-deriving from them alone pinned the panel at
  // "enforcement unverified" forever.
  if (firewall.state === 'verified-active' || firewall.enforcementActive === true) return {state:'verified-active',tone:'verified',label:'Firewall enforcement verified active',detail:firewall.receiptLoaded===true?'Verified by the root firewall daemon’s reload receipt — fresh within 90 s, loaded=true. The daemon re-loads the Armor anchor every 30 s; direct PF reads are root-only from the app.':'PF enabled · main ruleset references Armor · live Armor anchor rules present.'};
  if (firewall.state === 'verified-inactive') return {state:'verified-inactive',tone:'inactive',label:'Firewall verified inactive',detail:firewall.detail||'The readable evidence does not show enforcement active.'};
  const parts = [firewall.pfEnabled, firewall.mainRulesetReferencesAnchor, firewall.liveAnchorRulesPresent];
  const complete = parts.every(value => typeof value === 'boolean');
  if (complete && parts.every(Boolean)) return {state:'verified-active',tone:'verified',label:'Firewall enforcement verified active',detail:'PF enabled · main ruleset references Armor · live Armor anchor rules present.'};
  if (complete) return {state:'verified-inactive',tone:'inactive',label:'Firewall verified inactive',detail:`PF ${firewall.pfEnabled?'enabled':'disabled'} · main reference ${firewall.mainRulesetReferencesAnchor?'present':'absent'} · live anchor rules ${firewall.liveAnchorRulesPresent?'present':'absent'}.`};
  return {state:'installed-unverified',tone:'unknown',label:'Firewall installed; enforcement unverified',detail:`PF ${firewall.pfEnabled==null?'unreadable':firewall.pfEnabled?'enabled':'disabled'} · main reference ${firewall.mainRulesetReferencesAnchor==null?'unreadable':firewall.mainRulesetReferencesAnchor?'present':'absent'} · live anchor rules ${firewall.liveAnchorRulesPresent==null?'unreadable':firewall.liveAnchorRulesPresent?'present':'absent'}.`};
}

export function buildProtectionBreakdown(snapshot = {}, {now = Date.now(), staleAfterMs = 90_000} = {}) {
  const device = snapshot.deviceScan || {};
  const protection = snapshot.protection || {};
  const samples = (Array.isArray(snapshot.deviceHistory) ? snapshot.deviceHistory : [])
    .filter(sample => sample && Number.isFinite(Date.parse(sample.at)))
    .map(sample => ({at:sample.at,checked:count(sample.checked),review:count(sample.awaitingReview ?? sample.findings)}));
  if (!samples.length && device.updatedAt) samples.push({at:device.updatedAt,checked:count(device.checked),review:count(device.findings)});
  const latestAt = samples.at(-1)?.at || device.updatedAt || snapshot.updatedAt || null;
  const stale = latestAt ? now - Date.parse(latestAt) > staleAfterMs : true;
  const total = knownCount(device.totalFiles ?? device.total);
  const checked = count(device.checked);
  const deferred = count(device.blocked ?? device.deferred);
  const remaining = total == null ? null : Math.max(0,total-checked-deferred);
  const corpus = [{key:'device',label:'Configured device scope',checked,deferred,remaining,findings:count(device.findings),total}];
  const repository = snapshot.repositoryReview || {};
  if (repository.id || knownCount(repository.totalFiles) != null) {
    const repositoryTotal = knownCount(repository.totalFiles);
    const repositoryChecked = count(repository.scanned), repositoryDeferred = count(repository.deferred);
    corpus.push({key:'repository',label:'Repository review',checked:repositoryChecked,deferred:repositoryDeferred,remaining:repositoryTotal==null?null:Math.max(0,repositoryTotal-repositoryChecked-repositoryDeferred),findings:count(repository.findings),total:repositoryTotal});
  }
  for (const section of Array.isArray(snapshot.corpusSections) ? snapshot.corpusSections : []) {
    const sectionTotal = knownCount(section.total);
    const sectionChecked = count(section.checked), sectionDeferred = count(section.deferred ?? section.inaccessible);
    corpus.push({key:String(section.key||section.label||'section'),label:String(section.label||section.key||'Corpus section'),checked:sectionChecked,deferred:sectionDeferred,remaining:sectionTotal==null?null:Math.max(0,sectionTotal-sectionChecked-sectionDeferred),findings:count(section.findings),total:sectionTotal});
  }
  // The daemon/routed badges answer to the PROTECTION poll's own
  // freshness (2026-11-27): they were slaved to the device-scan
  // sample clock, so the daemon read "Stale" whenever the file
  // inspection idled for 90 s — while the daemon itself was being
  // polled fresh every 10 s. Each badge now ages by its own lane.
  const protectionStale = snapshot.protectionAt ? now - Date.parse(snapshot.protectionAt) > staleAfterMs : stale;
  const daemonConnected = protection.state && !['checking','daemon_unavailable'].includes(protection.state);
  const routed = protection.state === 'routed_work_active';
  const whole = device.wholeDeviceCoverageVerified === true;
  const firewall = firewallPresentation(snapshot.firewall);
  return {
    latestAt,stale,mode:samples.length>1?'trend':'current',samples,
    current:{checked,awaitingReview:count(device.findings),deferred,remaining},corpus,
    badges:[
      {key:'daemon',label:'Daemon connection',tone:protectionStale?'unknown':daemonConnected?'verified':protection.state==='daemon_unavailable'?'inactive':'unknown',status:protectionStale?'Stale':daemonConnected?'Connected':protection.state==='daemon_unavailable'?'Disconnected':'Unverified'},
      {key:'routed',label:'Routed analysis',tone:protectionStale?'unknown':routed?'verified':protection.state==='waiting_for_routed_work'?'inactive':'unknown',status:protectionStale?'Stale':routed?'Active':protection.state==='waiting_for_routed_work'?'Waiting':'Unverified'},
      {key:'whole',label:'Whole-device coverage',tone:whole?'verified':'unknown',status:whole?'Verified':'Unverified'},
      {key:'firewall',label:'Firewall enforcement',tone:firewall.tone,status:firewall.label,detail:firewall.detail},
    ],
  };
}
// Browser view only: renders inert HTML/JavaScript. No Node filesystem, account
// transport, vault capability or evaluation exists here.
// CSP and the API allowlist confine fetches to loopback. It has no
// checkout or payment links.
//
// Home-surface redesign (2026-11-21): compact single screen; status, chart,
// real progress and the protection diagram above the fold; datasets (code
// terminal, findings, feed, sandbox review) behind a side menu; account and
// palette behind top views. Every color is a CSS variable; the palette is
// persisted by the daemon at /api/settings/palette. Tool names register in
// the code terminal in Uncial Antiqua — an OFL 1.1 uncial display face in the
// Celtic manuscript tradition (Astigmatic; full license text ships beside
// this file as ui/UNCIAL-ANTIQUA-OFL.txt) — loaded from the loopback asset /ui/uncial-antiqua.woff2
// (bytes in ui/uncial-antiqua.woff2, beside the OFL text). The surface
// stays offline and loads nothing external.
const TOOL_LABELS=Object.freeze([...TOOL_CATALOG]);
const TOOL_STATES=new Set(['started','completed','skipped','failed']);
export function toolActivityRows(feed=[],registry=TOOL_REGISTRY) {
 const tools=new Map(registry.tools.map(tool=>[tool.id,tool])),stages=new Set(registry.stages.map(stage=>stage.id));
 const activity=(Array.isArray(feed)?feed:[]).filter(e=>e&&e.type==='tool-activity'&&typeof e.scan==='string'&&tools.has(e.toolId)&&stages.has(e.stage)&&TOOL_STATES.has(e.state));
 if(!activity.length)return {scan:null,links:[],rows:[],reported:0,counts:{completed:0,skipped:0,failed:0,notObserved:registry.tools.length},stages:registry.stages};
 const latest=activity[0].scan,ordered=activity.filter(e=>e.scan===latest).reverse(),links=[],linkMap=new Map(),rows=[];
 for(const event of ordered){
  const link=String(event.link||'Local scan');
  if(!linkMap.has(link)){const group={link,label:String(event.linkLabel||link),rows:[]};linkMap.set(link,group);links.push(group);}
  const tool=tools.get(event.toolId),group=linkMap.get(link),key=link+'\0'+event.toolId;
  let row=rows.find(item=>item.key===key);
  if(!row){row={key,toolId:event.toolId,tool:tool.displayName,stage:event.stage,state:event.state,status:'',events:[]};rows.push(row);group.rows.push(row);}
  row.state=event.state;row.status=typeof event.status==='string'?event.status.slice(0,120):'';row.events.push({state:event.state,status:row.status});
 }
 const observed=new Set(rows.map(row=>row.toolId)),counts={completed:0,skipped:0,failed:0,notObserved:Math.max(0,registry.tools.length-observed.size)};
 for(const row of rows)if(row.state in counts)counts[row.state]++;
 return {scan:latest,links,rows,reported:observed.size,counts,stages:registry.stages};
}

export function paintLiveRoster(document, roster, activity) {
  roster.replaceChildren();
  if (!activity.rows.length) {
    const empty = document.createElement('div');
    empty.className = 'rempty';
    empty.textContent = 'Waiting for a run — each tool will appear here as it starts.';
    roster.append(empty);
    return;
  }
  // One row per tool in run order (first seen). State is the latest.
  const seen = new Map();
  for (const row of activity.rows) {
    if (!seen.has(row.toolId)) seen.set(row.toolId, row);
    else seen.set(row.toolId, row);
  }
  for (const row of seen.values()) {
    const line = document.createElement('div');
    line.className = 'rtool' + (row.state === 'started' ? ' running' : '');
    line.setAttribute('role', 'listitem');
    const name = document.createElement('span');
    name.className = 'tool-name';
    name.textContent = row.tool;
    const state = document.createElement('span');
    state.className = 'rstate';
    state.textContent = String(row.state || '').toUpperCase();
    line.append(name, state);
    roster.append(line);
  }
}

export function paintToolActivity(document,term,coverage,activity) {
 term.replaceChildren();
 if(!activity.rows.length){const empty=document.createElement('div');empty.className='tline dim';empty.textContent='No tool activity has been reported for a scan run yet.';term.append(empty);}
 for(const [linkIndex,group] of (activity.links||[]).entries()){
  const linkHead=document.createElement('div');linkHead.className='tline dim';linkHead.textContent='Link '+(linkIndex+1)+' of '+activity.links.length+' · '+group.label;term.append(linkHead);
  for(const stage of activity.stages||[]){const matching=group.rows.filter(row=>row.stage===stage.id);if(!matching.length)continue;const heading=document.createElement('div');heading.className='tline dim';heading.textContent=stage.displayName;term.append(heading);for(const item of matching){const line=document.createElement('div');line.className='tline';const name=document.createElement('span');name.className='tool-name';name.textContent=item.tool;const state=document.createElement('span');state.className='reg-note';state.textContent=item.state.toUpperCase()+(item.status?' · '+item.status:'');line.append(name,state);term.append(line);}}
 }
 coverage.textContent=activity.reported?(activity.reported+' tools reported activity this run · '+activity.counts.completed+' completed · '+activity.counts.skipped+' skipped · '+activity.counts.failed+' failed · '+activity.counts.notObserved+' not observed.'):'No tools reported activity this run.';
 term.scrollTop=term.scrollHeight;
}
export function renderArmorDashboard({ token, logo, reportLogo, emblemMasks, termsText, version }) {
const TERMS_TEXT = termsText;
const html = `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Scripture Armor</title><style>
@font-face{font-family:'Uncial Antiqua';src:url('/ui/uncial-antiqua.woff2') format('woff2');font-weight:400;font-style:normal;font-display:swap}
@font-face{font-family:'Armor Sealed Hand';src:url('/ui/sealed-hand.woff2') format('woff2');font-display:block}
.pane.hidden,.swap-off{display:none!important}
.swap{display:flex;gap:8px;flex-wrap:wrap;margin:0 0 14px}
.swap .swap-btn.swap-btn{margin:0;border:0;border-bottom:2px solid var(--line);background:none;color:var(--muted);padding:9px 12px;font:700 12px ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:.08em;cursor:pointer}
.swap .swap-btn.swap-btn[aria-pressed=true]{border-color:var(--gold);color:var(--text)}
.swap-btn:focus-visible{outline:2px solid var(--gold);outline-offset:2px}
:root{color-scheme:dark;--bg:#020303;--bg-glow:#111815;--panel:#080b0b;--panel-deep:#050807;--line:#292929;--line-soft:#17211c;--text:#f5f5f5;--muted:#a4a9b1;--gold:#efbd3f;--gold-text:#f7d878;--gold-deep:#725f28;--gold-wash:#171306;--mint:#b9f4cf;--green:#47db83;--green-deep:#357a55;--green-wash:#102d20;--green-text:#aaf5c8;--chip-line:#28533c;--chip-bg:#0a1710;--chip-text:#8ff0b5;--on-green:#03150a;--danger:#ff9a88;--danger-bright:#ff9b8b;--danger-deep:#8b3e31;--danger-wash:#29110d;--input-bg:#030404;--input-text:#ffffff;--term-bg:#020303;--term-text:#cfe6d4;--term-dim:#7d8b80;--term-accent:#efbd3f;--shield-a:#5ae897;--shield-b:#168348;--emblem-knot:#25b2e8;--emblem-network:#2fe35c;--emblem-crest:#dfe5ea;--logo-glow:rgba(255,255,255,.13);--shadow:rgba(0,0,0,.4)}
*{box-sizing:border-box}
body{margin:0;background:radial-gradient(circle at 50% -20%,var(--bg-glow) 0,var(--bg) 38%,var(--bg) 75%);color:var(--text);font-family:Inter,ui-sans-serif,system-ui,sans-serif;min-height:100vh}
.shell{max-width:960px;margin:auto;padding:20px 16px 40px}
.top{display:flex;justify-content:space-between;align-items:center}
.version,.label{font:600 12px ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:.16em;color:var(--muted)}
.brand{text-align:center;margin:10px 0 14px}
.brand img{width:84px;height:84px;object-fit:contain;filter:drop-shadow(0 0 14px var(--logo-glow))}
.brand h1{font:800 clamp(30px,5vw,44px) "Bodoni 72",Didot,Georgia,serif;letter-spacing:.14em;margin:4px 0 0}
.brand h2{font:700 14px "Bodoni 72",Didot,Georgia,serif;letter-spacing:.15em;color:var(--gold);margin:2px 0 0}
.brand p{font:12px ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--muted);margin:6px 0 0}
.views{display:flex;gap:8px;justify-content:center;margin:10px 0 4px;flex-wrap:wrap}
.view-btn,.pane-btn{border:1px solid var(--gold-deep);background:var(--gold-wash);color:var(--gold-text);padding:8px 14px;font:700 12px ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:.08em;cursor:pointer}
.view-btn.on,.pane-btn.on{border-color:var(--gold);color:var(--text)}
.panel{border:1px solid var(--line);background:var(--panel);padding:16px;margin-top:12px;box-shadow:0 14px 44px var(--shadow)}
.panel h2{margin:0 0 8px;font-size:17px;letter-spacing:.1em}
.panel h3{letter-spacing:.08em}
#feedback{color:var(--gold-text);line-height:1.5;min-height:1.2em}
#feedback.err{color:var(--danger-bright)}
.install{display:grid;grid-template-columns:1fr auto;gap:16px;align-items:center}
.install h3{font:600 15px ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:.12em;margin:0 0 8px}
.install p{color:var(--muted);margin:0;line-height:1.5}
.activate{border:1px solid var(--mint);background:var(--green);color:var(--on-green);padding:14px 22px;font:700 14px ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:.12em;cursor:pointer}
.activate:disabled{opacity:.45}
.checks{display:flex;gap:14px;flex-wrap:wrap;margin-top:12px;color:var(--muted);font-size:13px}
.member-fields{display:grid;grid-template-columns:1fr 180px;gap:8px;margin-top:12px}
.member-fields input{background:var(--input-bg);border:1px solid var(--line);color:var(--input-text);padding:10px}
.member-fields .seat{grid-column:1/-1}
.checkout{display:flex;gap:10px;flex-wrap:wrap;margin-top:12px;align-items:center}
.checkout a{border:1px solid var(--gold-deep);background:var(--gold-wash);color:var(--gold-text);padding:10px 14px;text-decoration:none;font:700 12px ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:.08em}
.checkout a:hover,.checkout a:focus-visible{border-color:var(--gold);color:var(--text);outline:none}
.checkout-note{margin-top:10px!important;font-size:12px;color:var(--muted);line-height:1.5}
.app-grid{display:grid;grid-template-columns:168px 1fr;gap:14px}
.datasets{display:flex;flex-direction:column;gap:6px;align-items:stretch}
.pane-btn{text-align:left}
.datasets-note{color:var(--muted);font-size:11px;line-height:1.5;margin:8px 0 0}
.security-grid{display:grid;grid-template-columns:220px 1fr;gap:12px;margin-bottom:14px}
.status-card,.crypto-card{border:1px solid var(--line);background:var(--panel-deep);padding:14px}
.shield{width:56px;height:66px;margin:0 auto 10px;display:grid;place-items:center;background:linear-gradient(145deg,var(--shield-a),var(--shield-b));clip-path:polygon(50% 0,92% 17%,84% 77%,50% 100%,16% 77%,8% 17%);font-size:30px;color:var(--input-text);text-shadow:0 2px 8px var(--on-green)}
.emblem{position:relative;width:176px;height:176px;margin:0 auto 10px}.emblem-layer{position:absolute;inset:0;-webkit-mask-repeat:no-repeat;mask-repeat:no-repeat;-webkit-mask-size:contain;mask-size:contain;-webkit-mask-position:center;mask-position:center}.emblem-knot{background:var(--emblem-knot)}.emblem-network{background:var(--emblem-network)}.emblem-crest{background:var(--emblem-crest)} .status-card{text-align:center}
.status-card b{display:block;color:var(--green);letter-spacing:.1em;font-size:13px}
.crypto-card h3{margin-top:0}
.crypto-row{display:flex;gap:8px;flex-wrap:wrap}
.crypto-row span{border:1px solid var(--chip-line);background:var(--chip-bg);color:var(--chip-text);padding:7px 10px;font:11px ui-monospace,SFMono-Regular,Menlo,monospace}
.chart{display:grid;gap:6px;margin:10px 0}
.crow{display:grid;grid-template-columns:180px 1fr 44px;gap:10px;align-items:center;font:12px ui-monospace,SFMono-Regular,Menlo,monospace}
.crow .clab{color:var(--muted)}
.crow .cbar{display:block;height:12px;background:var(--panel-deep);border:1px solid var(--line)}
.crow .cbar i{display:block;height:100%;background:linear-gradient(90deg,var(--gold-deep),var(--gold))}
.crow b{text-align:right;color:var(--text)}
.progress{height:14px;border:1px solid var(--line);background:var(--panel-deep);margin-top:8px}
.progress i{display:block;height:100%;width:0;background:linear-gradient(90deg,var(--green-deep),var(--green));transition:width .4s}
.progress i.indeterminate{animation:pulse 1.2s ease-in-out infinite alternate}
@keyframes pulse{from{opacity:.45}to{opacity:1}}
#progressLabel{color:var(--muted);font-size:12px;margin:6px 0 0}
.scan-progress{margin:0 0 14px}.scan-progress-meta{display:flex;justify-content:space-between;gap:12px;margin:6px 0 0;font-size:13px}.scan-progress-meta b{color:var(--green-text);font-variant-numeric:tabular-nums}#scanProgressEta{color:var(--muted);font-variant-numeric:tabular-nums}#scanProgressLabel{color:var(--muted);font-size:12px;margin:4px 0 0}
.progress i[data-state=failed]{background:var(--danger-deep)}.progress i[data-state=cancelled],.progress i[data-state=paused]{background:var(--gold-deep)}
.diagram{margin-top:12px}
#diagram{width:100%;height:auto;display:block}
.dnode{cursor:pointer}
.dnode rect{fill:var(--panel-deep);stroke:var(--line)}
.dnode text{fill:var(--text);font:600 10px ui-monospace,Menlo,monospace;text-anchor:middle;letter-spacing:.06em}
.dnode.on rect{stroke:var(--gold)}
.dnode .dtool{font-family:'Uncial Antiqua',serif;font-size:12px;fill:var(--gold-text)}
.darrow{stroke:var(--muted);stroke-width:1.4;fill:none;marker-end:url(#arrowhead)}
#diagramNote{color:var(--muted);font-size:12px;line-height:1.5;margin:6px 0 0}
/* RUN pane: fit the window — intake + progress + two boxes visible; only feeds scroll vertically inside boxes. */
.pane[data-pane="run"]{display:flex;flex-direction:column;gap:8px;max-height:calc(100vh - 210px);min-height:420px;overflow:hidden}
.pane[data-pane="run"] > .sandbox-intake{flex:0 0 auto;margin:0}
.pane[data-pane="run"] > .sandbox-intake > h3{margin:0 0 6px}
.pane[data-pane="run"] .sandbox-intake .armor-box,
.pane[data-pane="run"] .sandbox-intake #repositoryProgress,
.pane[data-pane="run"] .sandbox-intake #reviewResult,
.pane[data-pane="run"] .sandbox-intake #reviewError,
.pane[data-pane="run"] .sandbox-intake #reviewScope,
.pane[data-pane="run"] .sandbox-intake #findingReportPanel,
.pane[data-pane="run"] .sandbox-intake #compliancePanel,
.pane[data-pane="run"] .sandbox-intake #batchResults,
.pane[data-pane="run"] .sandbox-intake #retainPanel,
.pane[data-pane="run"] .sandbox-intake #purgePanel,
.pane[data-pane="run"] .sandbox-intake #reviewPreviewPanel,
.pane[data-pane="run"] .sandbox-intake > details,
.pane[data-pane="run"] .sandbox-intake #ejectOriginal{display:none !important}
.pane[data-pane="run"] .review-inputs{margin:0}
.pane[data-pane="run"] .review-drop-icon{font-size:14px}
.pane[data-pane="run"] #reviewDropzone{padding:6px 10px;min-height:0}
.pane[data-pane="run"] #reviewDropzone strong{font-size:13px}
.pane[data-pane="run"] #reviewDropzone small{display:none}
.pane[data-pane="run"] .review-link-hint{margin:2px 0;font-size:11px}
.pane[data-pane="run"] #fullTestHint{display:none !important}
.pane[data-pane="run"] #reviewFullTest{padding:6px 10px;font-size:12px;margin:4px 0}
body.run-focus #app{margin-top:0}
body.run-focus .pane[data-pane="run"]{max-height:calc(100vh - 130px);min-height:520px}
.pane[data-pane="run"] > .run-progress{flex:0 0 auto;margin:0}
.pane[data-pane="run"] > .run-split{flex:1 1 auto;min-height:0;margin:0;display:grid;grid-template-columns:minmax(200px,0.85fr) minmax(280px,1.55fr);gap:10px;align-items:stretch}
/* Hoid: RUN page is intake → progress → two boxes only. Hide Advanced/feed chrome here. */
.pane[data-pane="run"] > details,
.pane[data-pane="run"] > h3,
.pane[data-pane="run"] > #feed{display:none !important}
.pane[data-pane="run"] > .run-split{min-height:220px}
.run-box{border:1px solid var(--line);background:var(--panel-deep);padding:10px 12px;min-height:0;height:100%;display:flex;flex-direction:column;gap:6px;overflow:hidden}
.run-box .run-box-head{display:flex;align-items:center;justify-content:space-between;gap:8px;flex:0 0 auto}
.run-box .run-box-head h3{margin:0}
.run-box h3{margin:0;font:700 11px ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:.1em;color:var(--muted)}
.run-box .run-export{flex:0 0 auto;font:700 10px ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:.08em;padding:6px 10px;border:1px solid var(--line);background:var(--panel);color:var(--gold-text);cursor:pointer}
.run-box .run-export:disabled{opacity:.45;cursor:not-allowed}
/* Each box body is its own scroll container — scrolling one never moves the other or the page. */
.run-box .roster-live{flex:1 1 auto;min-height:0;overflow-x:hidden;overflow-y:auto;font:12.5px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace}
.run-box .roster-live .rtool{display:flex;justify-content:space-between;gap:8px;align-items:baseline;padding:5px 0;border-bottom:1px solid var(--line-soft)}
.run-box .roster-live .rtool .tool-name{font-family:'Uncial Antiqua',serif;font-size:15px;color:var(--gold-text)}
.run-box .roster-live .rtool.running .tool-name{color:var(--green-text)}
.run-box .roster-live .rtool .rstate{color:var(--muted);font:700 10px ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:.08em}
.run-box .roster-live .rempty{color:var(--muted);padding:6px 0}
.run-box .run-record{flex:1 1 auto;min-height:0;display:flex;flex-direction:column;gap:6px;overflow-x:hidden;overflow-y:auto}
.run-box #reviewTerminal,.run-box #terminal{flex:0 0 auto;min-height:0;height:auto;max-height:none;margin:0;overflow:visible}
.run-box #findings{flex:0 0 auto;max-height:none;min-height:0;overflow:visible}
.run-box .datasets-note{margin:0;font-size:11px}
@media (max-width:900px){.pane[data-pane="run"] > .run-split{grid-template-columns:1fr}}

.roster{display:flex;gap:10px;flex-wrap:wrap;align-items:baseline;border:1px solid var(--line);background:var(--panel-deep);padding:10px 12px;margin-bottom:10px}
.roster-lab{font:700 10px ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:.14em;color:var(--muted)}
.tool-name{font-family:'Uncial Antiqua',serif;font-size:19px;color:var(--gold-text);letter-spacing:.04em}
.terminal{background:var(--term-bg);border:1px solid var(--line);color:var(--term-text);font:12.5px/1.65 ui-monospace,SFMono-Regular,Menlo,monospace;padding:12px;height:340px;overflow:auto}
.tline{display:flex;gap:10px;align-items:baseline;padding:1px 0}
.tline .ttime{color:var(--term-dim);flex:0 0 auto}
.tline.reg{border-top:1px dashed var(--line);border-bottom:1px dashed var(--line);margin:6px 0;padding:4px 0}
.tline .reg-note{color:var(--term-dim);font-size:11px;letter-spacing:.1em}
.tline .tool-name{color:var(--term-accent)}
.tline.dim,.tline.live{color:var(--term-dim)}
.finding{border-top:1px solid var(--line-soft);padding:8px 0;font-size:13px}
.finding summary{cursor:pointer;line-height:1.5}
.finding summary b{color:var(--gold-text)}
.finding div{color:var(--muted);font:12px ui-monospace,SFMono-Regular,Menlo,monospace;padding:2px 0 2px 14px;overflow-wrap:anywhere}
.feed-head{display:flex;align-items:end;justify-content:space-between;gap:14px;flex-wrap:wrap}
.actions{display:flex;gap:8px;flex-wrap:wrap}
.actions a{display:inline-flex;align-items:center;padding:10px 14px;border:1px solid var(--gold-deep);background:var(--gold-wash);color:var(--gold);text-decoration:none;font-weight:700}
.actions label{align-self:center}
.actions input{min-width:260px;background:var(--input-bg);border:1px solid var(--line);color:var(--input-text);padding:11px}
.actions button{background:var(--green-wash);border:1px solid var(--green-deep);color:var(--green-text);padding:10px 14px;font-weight:700;cursor:pointer}
.actions .clean{background:var(--danger-wash);border-color:var(--danger-deep);color:var(--danger)}
.feed{margin-top:14px;display:grid;gap:6px}
.event{display:grid;grid-template-columns:170px 130px 1fr;gap:12px;padding:9px 0;border-top:1px solid var(--line-soft);font:12px ui-monospace,SFMono-Regular,Menlo,monospace}
.event span{color:var(--muted)}
.hidden{display:none}
.terms{white-space:pre-wrap;max-height:180px;overflow:auto;background:var(--panel-deep);border:1px solid var(--line);padding:12px;color:var(--muted);font-size:12px}
.account-fields{grid-template-columns:1fr 1fr}
.checkout button,#codePanel button{border:1px solid var(--gold-deep);background:var(--gold-wash);color:var(--gold-text);padding:10px 14px;font:700 12px ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:.06em;cursor:pointer}
.checkout button:focus-visible,#codePanel button:focus-visible{outline:2px solid var(--gold);outline-offset:3px}
.checkout button:disabled,#codePanel button:disabled{opacity:.45;cursor:wait}
#codePanel{border-top:1px solid var(--line);padding-top:14px;margin-top:14px}
#emailOtp{background:var(--input-bg);border:1px solid var(--line);color:var(--input-text);padding:10px;font:16px ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:.15em;max-width:260px;margin:0 8px 8px 0}
#authNotice{color:var(--gold);line-height:1.6}
#accountPanel h3{font:600 16px ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:.1em;margin-top:0}
#accountPanel p{line-height:1.6}
.palette-group{border-top:1px solid var(--line);padding:10px 0}
.palette-group h4{margin:4px 0 8px;letter-spacing:.12em;color:var(--gold-text);font-size:12px}
.palette-row{display:grid;grid-template-columns:1fr auto auto;gap:10px;align-items:center;padding:3px 0;font-size:13px}
.palette-row .hex{font:12px ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--muted);min-width:64px}
.palette-row input[type=color]{width:52px;height:28px;border:1px solid var(--line);background:var(--panel-deep);padding:2px;cursor:pointer}
.sandbox-intake button{border:1px solid var(--gold-deep);background:var(--gold-wash);color:var(--gold-text);padding:9px 12px;font:600 11px ui-monospace,SFMono-Regular,Menlo,monospace;cursor:pointer;margin:4px 4px 4px 0}
.sandbox-intake .review-inputs{max-width:780px}
#reviewDropzone{position:relative;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:6px;min-height:120px;padding:16px;border:1px dashed var(--gold-deep);border-radius:12px;background:linear-gradient(145deg,var(--panel),var(--panel-deep));color:var(--muted);text-align:center}
#reviewDropzone:focus-within,#reviewDropzone:focus-visible{border-color:var(--gold);outline:1px solid var(--gold-deep);outline-offset:3px}
.review-drop-icon{font-size:24px;line-height:1;color:var(--gold-text)}
#reviewDropzone strong{font-size:16px;font-weight:500;color:var(--text)}
#reviewDropzone small{font-size:12px;color:var(--muted)}
.review-drop-choice{font-size:13px;display:flex;gap:5px;align-items:center}
.review-choose{border:0!important;background:none!important;padding:0!important;color:var(--gold)!important;font:inherit!important;letter-spacing:normal!important;text-decoration:underline;cursor:pointer}
.review-choose[hidden]{display:none!important}
.review-file-input{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%);opacity:0}
.review-link-bar{display:flex;align-items:center;gap:10px;margin-top:12px;padding:6px 6px 6px 13px;border:1px solid var(--line);border-radius:9px;background:var(--panel-deep)}
.review-link-bar>span{color:var(--muted);font-size:18px}
#reviewLink{min-width:0;flex:1;width:auto;margin:0;padding:7px 0;border:0!important;border-radius:0;background:transparent!important;box-shadow:none;color:var(--text);font-size:14px}
#reviewLink::placeholder{color:var(--muted)}
#reviewOpenLink{flex:0 0 auto;padding:9px 20px;border:1px solid var(--gold);border-radius:6px;background:linear-gradient(var(--gold-text),var(--gold));color:var(--on-green);font:700 11px ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:.06em;cursor:pointer}
#reviewOpenLink:disabled{opacity:.5;cursor:wait}
.review-link-hint{margin:6px 2px 0!important;font-size:12px!important;color:var(--muted)!important}
.review-scan-actions{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-top:10px}
.review-scan-actions>#bulkDraft{flex:1 1 100%}
#reviewPreview{white-space:pre-wrap;overflow-wrap:anywhere;max-height:480px;overflow:auto;padding:16px;border:1px solid var(--line);background:var(--term-bg);color:var(--term-text)}
#reviewPreviewPanel[hidden]{display:none}
@media(max-width:760px){.install,.security-grid,.member-fields,.account-fields{grid-template-columns:1fr}.member-fields .seat{grid-column:auto}.activate{width:100%}.actions input{min-width:100%;width:100%}.event{grid-template-columns:1fr}.app-grid{grid-template-columns:1fr}.datasets{flex-direction:row;flex-wrap:wrap}.crow{grid-template-columns:120px 1fr 40px}}

/* FIT v2 — compact header, wide shell, long lists scroll inside their own
   boxes, and the page keeps its scroll as the safety net. Nothing is ever
   clipped out of reach. (The v1 hard-overflow chain bricked scrolling and
   was withdrawn the same night it shipped.) */
.shell{width:100%;max-width:1180px;padding:10px 14px 24px}
.brand{display:flex;align-items:center;gap:12px;text-align:left;margin:2px 0 4px}
.brand img{width:44px;height:44px}
.brand h1{font-size:21px;margin:0}
.brand h2{font-size:11px;margin:1px 0 0}
.brand p{display:none}
.views{margin:4px 0 2px}
#deviceFindings{max-height:46vh;overflow-y:auto}
#findings{max-height:60vh;overflow-y:auto}
.feed{max-height:62vh;overflow-y:auto}
#paletteGroups{max-height:66vh;overflow-y:auto}
.status-badges{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:8px;margin:8px 0 12px}.status-badge{border:1px solid var(--line);padding:9px;background:var(--panel-deep)}.status-badge b,.status-badge span{display:block}.status-badge span{color:var(--muted);margin-top:4px}.status-badge[data-tone="verified"]{border-color:var(--green-deep)}.status-badge[data-tone="inactive"]{border-color:var(--danger-deep)}.corpus-title{margin:14px 0 6px;color:var(--gold-text);font:600 11px ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:.08em}.count-note{color:var(--muted);font-size:11px;margin:3px 0 8px}
</style></head><body><main class="shell">
<div class="top"><span class="version">INSTALLER V${version || '0.0.0'}</span><span class="label">SCRIPTURE ARMOR</span></div>
<section class="brand">${logo ? `<img alt="Scripture Armor SA crest with Ronin Inc wordmark" src="data:image/png;base64,${logo}">` : ''}${reportLogo ? `<img id="reportCrest" alt="" src="data:image/png;base64,${reportLogo}" hidden>` : ''}<h1>SCRIPTURE ARMOR</h1><h2>by Ronin Inc</h2><p>Post-quantum containment, scanning, and a vault that answers only to you.</p></section>
<nav class="views" aria-label="Home surface views"><button type="button" class="view-btn on" data-view="home">HOME</button><button type="button" class="view-btn" data-view="live">LIVE</button><button type="button" class="view-btn" data-view="sealed">SEALED</button><button type="button" class="view-btn" data-view="phones">PHONES</button><button type="button" class="view-btn" data-view="permissions">PERMISSIONS</button><button type="button" class="view-btn" data-view="account">ACCOUNT</button><button type="button" class="view-btn" data-view="palette">PALETTE</button></nav>
<button type="button" id="updateReady" class="update-ready" hidden></button>
<p id="feedback" role="status" aria-live="polite"></p>
<div id="view-home">
<section class="panel" id="homeProtection"><h2>AUTOMATIC PROTECTION</h2><p id="protectionStatus" role="status">Checking the device daemon…</p><p id="firewallStatus" role="status">Firewall state has not been read yet.</p><div class="checkout"><button id="firewallInstall" class="hidden">INSTALL FIREWALL</button><button id="firewallRefresh">CHECK FIREWALL</button></div></section>
<section id="app" class="panel hidden"><div class="app-grid">
<nav class="datasets" aria-label="Datasets"><button type="button" class="pane-btn on" data-pane="overview">OVERVIEW</button><button type="button" class="pane-btn" data-pane="run">RUN</button><button type="button" class="pane-btn" data-pane="code">FIND FLAWS</button></nav>
<div class="panes">
<section class="pane" data-pane="overview" data-swaps>
<div class="security-grid" data-swap="STATUS"><div class="status-card">${emblemMasks&&emblemMasks.knot&&emblemMasks.network&&emblemMasks.crest?`<div class="emblem" role="img" aria-label="Scripture Armor vault emblem"><span class="emblem-layer emblem-knot" style="-webkit-mask-image:url('data:image/png;base64,${emblemMasks.knot}');mask-image:url('data:image/png;base64,${emblemMasks.knot}')"></span><span class="emblem-layer emblem-network" style="-webkit-mask-image:url('data:image/png;base64,${emblemMasks.network}');mask-image:url('data:image/png;base64,${emblemMasks.network}')"></span><span class="emblem-layer emblem-crest" style="-webkit-mask-image:url('data:image/png;base64,${emblemMasks.crest}');mask-image:url('data:image/png;base64,${emblemMasks.crest}')"></span></div>`: '<div class="shield">&#10003;</div>'}<b>POST-QUANTUM VAULT ACTIVE</b><p id="state"></p></div><div class="crypto-card"><h3>HYBRID PROTECTION</h3><p>Each imported secret is sealed to this installation and verified before its source is moved.</p><details><summary>Cryptographic implementation details</summary><p>These labels name algorithms. Private key material is not displayed here.</p><div class="crypto-row"><span>ML-KEM-768</span><span>ML-DSA-65</span><span>X25519</span><span>Ed25519</span><span>ChaCha20-Poly1305</span></div></details></div></div>
<div data-swap="NUMBERS"><h3>PROTECTION BREAKDOWN</h3><div id="protectionBadges" class="status-badges" aria-label="Protection evidence status"></div><p id="deviceHealthMeta" class="datasets-note"></p><div id="chart" class="chart" aria-label="Device health"></div><div id="corpusBreakdown" class="chart" aria-label="Management corpus coverage"></div></div>
<div data-swap="DEVICE">
<div class="progress"><i id="progressFill"></i></div><p id="progressLabel" role="status">Idle.</p></div>
<div data-swap="HOW IT WORKS"><p>You download Scripture Armor, it purges this device and protects it — the post-quantum protection is automatic with the install and it stays. Armor is free. You can also aim it at other products you are allowed to check, and there the result is the report — the dangerous files named, with the proof for each one. Ronin Inc charges only if you want us to set it up and configure it for you: ask under CONTACT SUPPORT. We don't deliver the fix. The owner fixes what the report names, or takes the purge we offer.</p><p>Automatic analysis applies to work routed through Armor. Whole-device coverage is not yet verified.</p><div class="diagram"><svg id="diagram" viewBox="0 0 640 104" role="group" aria-label="Protection flow diagram"><defs><marker id="arrowhead" markerWidth="7" markerHeight="7" refX="6" refY="3.5" orient="auto"><path d="M0,0 L7,3.5 L0,7" style="fill:none;stroke:var(--muted);stroke-width:1.2"></path></marker></defs>
<g class="dnode" data-note="Work routed through Armor — files, links and repositories handed to the daemon for inspection." tabindex="0"><rect x="2" y="30" width="86" height="44" rx="4"></rect><text x="45" y="56">WORK</text></g><path class="darrow" d="M90,52 L104,52"></path>
<g class="dnode" data-note="The airlock: content is held and inspected in isolation. Nothing routed through Armor is executed." tabindex="0"><rect x="106" y="30" width="86" height="44" rx="4"></rect><text x="149" y="56">AIRLOCK</text></g><path class="darrow" d="M194,52 L208,52"></path>
<g class="dnode" data-note="REA inspects code and binaries statically. Its verdict is recorded beside the Armor verdict on every scan." tabindex="0"><rect x="210" y="30" width="86" height="44" rx="4"></rect><text class="dtool" x="253" y="56">REA</text></g><path class="darrow" d="M298,52 L312,52"></path>
<g class="dnode" data-note="The Armor policy scan classifies the target and issues the Armor verdict recorded in the feed." tabindex="0"><rect x="314" y="30" width="98" height="44" rx="4"></rect><text class="dtool" x="363" y="56">Armor Scan</text></g><path class="darrow" d="M414,52 L428,52"></path>
<g class="dnode" data-note="Ghidra analyzes eligible binaries one at a time when binary content crosses the gate." tabindex="0"><rect x="430" y="30" width="86" height="44" rx="4"></rect><text class="dtool" x="473" y="56">Ghidra</text></g><path class="darrow" d="M518,52 L532,52"></path>
<g class="dnode" data-note="The vault: sealed to this installation with post-quantum hybrid cryptography. It answers only to its owner." tabindex="0"><rect x="534" y="30" width="100" height="44" rx="4"></rect><text x="584" y="56">VAULT</text></g></svg><p id="diagramNote">Select a stage to see what it does.</p></div></div>
<section data-swap="DEVICE" aria-label="Automatic device protection"><h3>AUTOMATIC DEVICE PROTECTION</h3><p id="deviceScanStatus" role="status">Device checks start at installation and verified login. No filename is required.</p><div id="deviceFindings"></div><div class="checkout"><button id="scanDevice">SCAN DEVICE</button></div><p>REA and Armor inspect discovered code; Ghidra analyzes eligible binaries one at a time. Inaccessible and deferred items are reported. System changes and file quarantine require approval.</p></section>
</section>
<section class="pane hidden" data-pane="code">
${CODE_SCAN_MARKUP}
</section>
<section class="pane hidden" data-pane="run">
${REVIEW_INTAKE_MARKUP}
<div class="scan-progress run-progress" aria-label="Scan progress"><div id="scanProgressBar" class="progress" role="progressbar" aria-label="Scan completion" aria-valuemin="0" aria-valuemax="100"><i id="scanProgressFill"></i></div><p class="scan-progress-meta"><b id="scanProgressPercent"></b><span id="scanProgressEta"></span></p><p id="scanProgressLabel" role="status">No scan is running.</p></div>
<div class="run-split" aria-label="Live run: tools and record">
<div class="run-box" aria-label="Live tool roster"><div class="run-box-head"><h3>TOOLS</h3></div><div id="toolRosterLive" class="roster-live" role="list" aria-label="Tools as they run"><div class="rempty">Waiting for a run — each tool will appear here as it starts.</div></div><p class="datasets-note">Live roster: a tool lands here only when it actually runs. Catalog names alone never appear. Each box scrolls on its own.</p></div>
<div class="run-box" aria-label="Run record"><div class="run-box-head"><h3>RUN RECORD</h3><button type="button" id="runExportReport" class="run-export" disabled title="Save the finished report as a file to a folder you choose (Desktop by default)">DOWNLOAD REPORT</button></div><div class="run-record"><div id="reviewTerminal" class="review-terminal" role="log" aria-label="Sandbox review run terminal"><div class="rt-dim">No run yet — drop a file or paste a link above.</div></div><div id="terminal" class="terminal" role="log" aria-label="Scan terminal"></div><p id="terminalCoverage" class="datasets-note">No tools reported activity this run.</p><h3>COMPLETED TESTS</h3><div id="findings"></div><p class="datasets-note">Live stream only — the deliverable report is the DOWNLOAD REPORT file you save to a chosen folder (Desktop by default).</p></div></div>
</div>
<details><summary>Advanced: manual file analysis</summary><div class="feed-head"><div><h3>PROTECTION FEED</h3><p>REA + Armor policy scan + Ghidra binary analysis</p></div><div class="actions"><a id="file-picker" href="scripture-armor://choose-file">CHOOSE A FILE</a><label for="target">File for analysis</label><input id="target" aria-label="File for analysis" placeholder="Choose a file, or enter its full path"><button id="scan">ANALYZE FILE</button><button id="clean" class="clean">QUARANTINE FILE</button></div><p>Ghidra analyzes an individual program or binary. Device protection and health are shown separately above. Selecting a file does not start analysis or quarantine it.</p></div></details><h3>PROTECTION FEED</h3><div id="feed" class="feed"></div>

</section>
</div></div></section>
</div>
<div id="view-live" class="hidden">${LIVE_MARKUP}</div>
<div id="view-sealed" class="hidden">${SEALED_MARKUP}</div>
<div id="view-phones" class="hidden">${PHONES_MARKUP}</div>
<div id="view-permissions" class="hidden">${PERMISSIONS_MARKUP}</div>
<div id="view-account" class="hidden" data-swaps>
<section id="accountPanel" class="panel" data-swap="ACCOUNT"><h3>SIGN IN TO SCRIPTURE ARMOR</h3><p>Use your account password, then verify the eight-digit code sent to your registered email. Armor is free; your email is your account.</p><div class="member-fields account-fields"><input id="accountName" autocomplete="name" placeholder="Name (for a new account)" aria-label="Account name"><input id="accountEmail" type="email" autocomplete="email" placeholder="Account email" aria-label="Account email"><input id="accountPassword" class="seat" type="password" autocomplete="current-password" placeholder="Account password · re-enter to resend code" aria-label="Account password"></div><div class="checkout"><button id="accountLogin">SIGN IN</button><button id="accountRegister">Sign up (make an account to activate)</button><button id="accountReset">FORGOT PASSWORD</button></div><div id="codePanel" class="hidden"><p id="codeEmail"></p><input id="emailOtp" inputmode="numeric" autocomplete="one-time-code" maxlength="8" pattern="[0-9]{8}" placeholder="Eight-digit email code" aria-label="Email verification code"><button id="accountVerify">VERIFY EMAIL</button><button id="accountResend">RESEND CODE</button></div><div id="resetPanel" class="hidden"><p>We email an eight-digit reset code to your account email. Enter it here with a new password — setting the password signs you in. The old password is not needed.</p><input id="resetOtp" inputmode="numeric" autocomplete="one-time-code" maxlength="8" pattern="[0-9]{8}" placeholder="Eight-digit reset code" aria-label="Password reset code"><input id="resetPassword" class="seat" type="password" autocomplete="new-password" placeholder="New password (8–256 characters)" aria-label="New password"><button id="resetVerify">SET PASSWORD AND SIGN IN</button><button id="resetCancel">BACK TO SIGN IN</button></div><p id="authNotice" role="status" aria-live="polite">Sign in to continue. Returning from a hosted page does not authenticate this application.</p></section>
<div class="checkout" data-swap="ACCOUNT"><button id="accountLogout" class="hidden">SIGN OUT</button><button id="installationRevoke">REVOKE THIS INSTALLATION</button><button id="installationResume">RESUME THIS INSTALLATION</button><p>Installation IDs link this device to your account; they do not prove which physical device it is. Revoking blocks new scans and cleaning here; existing vault data remains yours.</p></div>
<section id="requestPanel" class="panel" data-swap="SUPPORT"><h3>CONTACT SUPPORT</h3><p>Submit a request to Ronin Inc — a brain, a method, a tool, or anything else. It is filed under your signed-in account and recorded as PENDING OWNER GATE. Filing a request never admits anything into any library.</p><div class="member-fields account-fields"><select id="requestType" aria-label="Request type"><option value="brain">Brain</option><option value="method">Method</option><option value="tool">Tool</option><option value="other">Other</option></select><input id="requestName" placeholder="Name of the thing" aria-label="Name of the thing"><input id="requestSource" placeholder="Source (repo URL or origin)" aria-label="Source (repo URL or origin)"><input id="requestLicense" placeholder="License, if known" aria-label="License, if known"></div><div class="member-fields"><input id="requestDescription" placeholder="What it does" aria-label="What it does"><input id="requestNotes" placeholder="Notes" aria-label="Notes"></div><div class="checkout"><button id="requestSubmit">SUBMIT A REQUEST TO RONIN INC</button></div><p id="requestNotice" role="status" aria-live="polite"></p></section><section id="installer" class="panel" data-swap="ACCOUNT"><div class="install"><div><h3>ONE INSTALL · THIS DEVICE</h3><p id="migrationText">Preparing the governed vault migration…</p><p class="checkout-note">Armor is free. Activation needs your verified email account and nothing else. Want Ronin Inc to install and configure it for you? Ask under CONTACT SUPPORT.</p><div class="checks"><label><input id="terms" type="checkbox"> I accept the activation terms</label><label><input id="migration" type="checkbox"> Import the listed credentials; preserve original files</label><label><input id="plaintextBackup" type="checkbox"> If the manifest requests moving originals, I consent to private plaintext rollback backups. Backups remain on this Mac until I remove them.</label></div></div><button id="activate" class="activate">VERIFY &amp; ACTIVATE</button></div><details><summary>Activation terms</summary><div class="terms">${TERMS_TEXT.replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;')}</div></details></section>
<section id="gatePanel" class="panel" data-swap="LINKS"><h3>GATE SCANNERS</h3><p>On by default. While Scripture Armor is activated, a link that reaches your clipboard or this app is reviewed on contact — retrieved through the guarded intake and read, never run — and a condemning verdict feeds the firewall blocklist. Links clicked inside a browser are not seen. Turn it off and contact links are not scanned; manual link review still works.</p><div class="checks"><label><input id="gateToggle" type="checkbox"> Scan contact links automatically</label></div><p id="gateNote" role="status" aria-live="polite"></p></section>
<div data-swap="BRAIN">${BRAIN_PICKER_MARKUP}</div>
<section id="updatePanel" class="panel" data-swap="UPDATES"><h3>UPDATES</h3><p id="updateStatus" role="status" aria-live="polite">Update state has not been checked yet.</p><div class="checkout"><button id="updateCheck">CHECK FOR UPDATES</button><button id="updateInstall" class="hidden">INSTALL UPDATE</button></div></section>
</div>
<div id="view-palette" class="hidden"><section class="panel"><h3>PALETTE</h3><p>Every color on this surface is a variable. Change any of them; the daemon saves your palette on this device and it applies on every load. The crest and layout do not change — colors only.</p><div id="paletteGroups"></div><div class="checkout"><button id="paletteDefault" type="button">RONIN GOLD (DEFAULT)</button><button id="paletteReset" type="button">RESET PALETTE</button></div><p id="paletteNote" role="status" aria-live="polite"></p></section></div>
</main><style>${GLASS_STYLE}</style><script>
const TOKEN=${JSON.stringify(token)};
const headers={'content-type':'application/json','x-scripture-armor-token':TOKEN};
const TOOL_LABELS=${JSON.stringify(TOOL_LABELS)};
const TOOL_REGISTRY=${JSON.stringify(TOOL_REGISTRY)};
const TOOL_STATES=new Set(['started','completed','skipped','failed']);
const count=${count.toString()};
const knownCount=${knownCount.toString()};
const firewallPresentation=${firewallPresentation.toString()};
const buildProtectionBreakdown=${buildProtectionBreakdown.toString()};
const q=s=>document.querySelector(s);
const qa=s=>[...document.querySelectorAll(s)];
function feedback(message,error=false){const el=q('#feedback');el.textContent=String(message||'');el.classList.toggle('err',!!error);if(message)el.scrollIntoView?.({block:'nearest'});}
const esc=s=>String(s).replace(/[&<>]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]));
const selection=new URLSearchParams(location.search);
if(selection.get('selectedFile')){q('#target').value=selection.get('selectedFile');q('#target').closest('details').open=true;}
q('#file-picker').hidden=selection.get('native')!=='1';
const API_PATHS=new Set(['/api/status','/api/account/register','/api/account/login','/api/account/verify','/api/account/resend','/api/account/logout','/api/account/reset-request','/api/account/reset-verify','/api/installation/revoke','/api/installation/resume','/api/activate','/api/device/scan','/api/review/upload','/api/review/link','/api/review/repository-control','/api/request/submit','/api/scan','/api/clean','/api/settings/palette','/api/settings/gate-scanners','/api/update/check','/api/update/stage','/api/brain/choices','/api/brain/select','/api/code-scan','/api/sealed','/api/phones','/api/live','/api/permissions','/api/permissions/icon']);
async function call(url,opts={}){if(!API_PATHS.has(url))throw new Error('Unsupported local API path');const r=await fetch(url,{...opts,headers:{...headers,...opts.headers,'x-scripture-armor-token':TOKEN},mode:'same-origin',credentials:'omit',redirect:'error'});const j=await r.json();if(!r.ok)throw new Error(j.error||'request failed');return j}
let latestFirewall=null;const live=(${attachLive.toString()})({q,call,document,firewallPresentation,getFirewall:()=>latestFirewall});
const sealed=(${attachSealed.toString()})({q,call,document});const phones=(${attachPhones.toString()})({q,call,document});const permissions=(${attachPermissions.toString()})({q,call,document});
// Swap buttons: every [data-swaps] box shows one [data-swap] group at a time.
for(const box of qa('[data-swaps]')){const parts=[...box.children].filter(e=>e.dataset.swap),bar=document.createElement('nav');bar.className='swap';bar.setAttribute('aria-label','Page sections');
 for(const name of new Set(parts.map(e=>e.dataset.swap))){const b=document.createElement('button');b.type='button';b.className='swap-btn';b.textContent=name;b.onclick=()=>{for(const e of parts)e.classList.toggle('swap-off',e.dataset.swap!==name);for(const x of bar.children)x.setAttribute('aria-pressed',String(x===b));if(name==='ALERTS')sealed.alerts();};bar.append(b);}
 box.prepend(bar);for(const e of parts)e.classList.toggle('swap-off',e.dataset.swap!==parts[0].dataset.swap);[...bar.children].forEach((x,i)=>x.setAttribute('aria-pressed',String(i===0)));}
for(const b of qa('.view-btn'))b.onclick=()=>{for(const x of qa('.view-btn'))x.classList.toggle('on',x===b);for(const v of ['home','live','sealed','phones','permissions','account','palette'])q('#view-'+v).classList.toggle('hidden',v!==b.dataset.view);live.show(b.dataset.view==='live');phones.show(b.dataset.view==='phones');permissions.show(b.dataset.view==='permissions');if(b.dataset.view==='sealed')sealed.open();};
for(const b of qa('.pane-btn'))b.onclick=()=>{for(const x of qa('.pane-btn'))x.classList.toggle('on',x===b);for(const p of qa('.pane'))p.classList.toggle('hidden',p.dataset.pane!==b.dataset.pane);const run=b.dataset.pane!=='overview';document.body.classList.toggle('run-focus',run);const hp=q('#homeProtection');if(hp)hp.classList.toggle('hidden',run);};
for(const n of qa('.dnode')){const pick=()=>{for(const x of qa('.dnode'))x.classList.toggle('on',x===n);q('#diagramNote').textContent=n.dataset.note;};n.addEventListener('click',pick);n.addEventListener('keydown',e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();pick();}});}
const scanProgressView=${scanProgressView.toString()};
const paintScanProgress=${paintScanProgress.toString()};
function renderScanProgress(web,repo){paintScanProgress(q,scanProgressView,web,repo);}
let termKey='';
function renderTerminal(feed,d){
 const activity=(${toolActivityRows.toString()})(feed,TOOL_REGISTRY);
 const key=activity.scan+'|'+activity.rows.length+'|'+activity.rows.map(r=>r.tool+':'+r.state+':'+r.status).join('|');
 if(key===termKey)return;termKey=key;
 (${paintToolActivity.toString()})(document,q('#terminal'),q('#terminalCoverage'),activity);
 const roster=q('#toolRosterLive');
 if(roster)(${paintLiveRoster.toString()})(document,roster,activity);
}
function renderFindings(feed){
 const done=feed.filter(e=>e.type==='web-test'
  ? e.status==='complete' && Boolean(e.verdict)
  : ['scan','clean','file-review','link-review','native-file-review','device-finding'].includes(e.type)).slice(-50).reverse();
 q('#findings').innerHTML=done.map(e=>{
  let det='';
  if(e.path)det+='<div>Path: '+esc(e.path)+'</div>';
  if(e.verdict)det+='<div>Armor verdict: '+esc(e.verdict)+'</div>';
  if(e.rea)det+='<div>REA verdict: '+esc(e.rea)+'</div>';
  if(e.class)det+='<div>Class: '+esc(e.class)+'</div>';
  if(e.quarantine)det+='<div>Quarantine: '+esc(e.quarantine)+'</div>';
  return '<details class="finding"><summary><span>'+esc(new Date(e.at).toLocaleString())+'</span> <b>'+esc(String(e.type).toUpperCase())+'</b> '+esc(e.message)+'</summary>'+(det||'<div>No further detail recorded.</div>')+'</details>';
 }).join('')||'<p>No completed tests yet.</p>';
}
function renderChart(s){
 const d=s.deviceScan||{},r=s.repositoryReview||{},breakdown=buildProtectionBreakdown(s);
 const badges=q('#protectionBadges');badges.replaceChildren();
 for(const item of breakdown.badges){const badge=document.createElement('div');badge.className='status-badge';badge.dataset.tone=item.tone;const name=document.createElement('b');name.textContent=item.label;const status=document.createElement('span');status.textContent=item.status+(item.detail?' · '+item.detail:'');badge.append(name,status);badges.append(badge);}
 q('#deviceHealthMeta').textContent=breakdown.mode==='trend'?'Trend · '+breakdown.samples.length+' samples · '+breakdown.samples[0].at+' to '+breakdown.latestAt+(breakdown.stale?' · stale':''):'Current values'+(breakdown.latestAt?' · updated '+breakdown.latestAt:' · update time unavailable')+(breakdown.stale?' · stale or missing':'');
 const mitigation=d.permissionMitigation;
 if(mitigation?.schema==='scripture-armor.device-mitigation/1'&&mitigation.control==='armor-audit-directory-permissions'&&mitigation.after===0o700&&Number.isInteger(mitigation.before)&&Number.isFinite(Date.parse(mitigation.observedAt))){
  q('#deviceHealthMeta').textContent+=' · Armor audit folder: permissions verified as private at '+new Date(mitigation.observedAt).toLocaleString();
 }

 const chart=q('#chart');chart.replaceChildren();
 const healthRows=breakdown.mode==='trend'?breakdown.samples.flatMap((sample,index)=>[['Files checked · sample '+(index+1),sample.checked],['Awaiting review · sample '+(index+1),sample.review]]):[['Files checked',breakdown.current.checked],['Items awaiting review',breakdown.current.awaitingReview],['Deferred / inaccessible',breakdown.current.deferred]];
 const healthMax=Math.max(1,...healthRows.map(row=>row[1]));
 for(const [label,value] of healthRows){const row=document.createElement('div');row.className='crow';const lab=document.createElement('span');lab.className='clab';lab.textContent=label;const bar=document.createElement('span');bar.className='cbar';const fill=document.createElement('i');fill.style.width=Math.round(100*value/healthMax)+'%';bar.append(fill);const val=document.createElement('b');val.textContent=String(value);row.append(lab,bar,val);chart.append(row);}
 const corpus=q('#corpusBreakdown');corpus.replaceChildren();
 for(const section of breakdown.corpus){const title=document.createElement('p');title.className='corpus-title';title.textContent=section.label;corpus.append(title);const values=[['Checked',section.checked],['Deferred / inaccessible',section.deferred],['Remaining',section.remaining],['Findings / review',section.findings]];for(const [label,value] of values){if(value==null)continue;const row=document.createElement('div');row.className='crow';const lab=document.createElement('span');lab.className='clab';lab.textContent=label;const bar=document.createElement('span');bar.className='cbar';if(section.total!=null){const fill=document.createElement('i');fill.style.width=Math.round(100*value/Math.max(1,section.total))+'%';bar.append(fill);}const val=document.createElement('b');val.textContent=String(value);row.append(lab,bar,val);corpus.append(row);}const note=document.createElement('p');note.className='count-note';note.textContent=section.total==null?'Counts only — no verified denominator. Findings may overlap checked files.':'Verified total '+section.total+' · findings may overlap checked files.';corpus.append(note);}
 let pct=null,label='Idle — no review or device inspection is running.';
 if(r.totalFiles>0){pct=Math.round(100*(r.scanned||0)/r.totalFiles);label='Repository review — '+(r.scanned||0)+' / '+r.totalFiles+' files inspected · '+pct+'%';}
 else if(d.state==='completed_scoped_scan'){pct=100;label='Device inspection — configured scope fully inspected · 100%';}
 else if(d.state==='scanning'){label='Device inspection running — '+(d.checked||0)+' files checked.';}
 const fill=q('#progressFill');
 fill.classList.toggle('indeterminate',pct===null&&d.state==='scanning');
 fill.style.width=pct===null?(d.state==='scanning'?'35%':'0%'):pct+'%';
 q('#progressLabel').textContent=label;
}
function render(s){q('#updateReady').hidden=!s.updateReady;if(s.updateReady)q('#updateReady').textContent='SCRIPTURE ARMOR '+s.updateReady+' IS READY. SEE THE UPDATE';codeScan.paint(s.codeScan);window.showRepositoryProgress?.(s.repositoryReview);renderScanProgress(s.scanProgress,s.repositoryReview);
const d=s.deviceScan||{};
q('#deviceScanStatus').textContent=({not_enabled:'Automatic device scanning is unavailable in this runtime.',not_started:'Device inspection is preparing…',queued:'Device inspection is queued.',waiting_for_login:'Sign in and activate to begin device analysis.',paused_for_resources:'Device inspection is waiting for resources or the active review to finish.',scanning:'Device inspection is running one file at a time.',completed_scoped_scan:'The configured device scope has been inspected.',inspection_incomplete:'Some checks could not complete; the device is not marked clean.',unsafe_audit_storage:'Audit storage needs attention before checks can run.',stopped:'Device inspection is stopped.'}[d.state]||'Device inspection status is unavailable.')+' '+(d.checked||0)+' code files checked · '+(d.findings||0)+' findings · '+(d.blocked||0)+' deferred or inaccessible. Coverage is limited to the configured accessible folders.';
window.renderDeviceFindings?.(d.findingItems||[]);
const p=s.protection||{};const v=s.verdict||{};
q('#protectionStatus').textContent=(v.headline?v.headline+' ':'')+({checking:'Checking the device daemon…',daemon_unavailable:'Automatic protection is not connected to this installation’s daemon.',owner_setup_required:'The daemon is connected; owner setup is still required.',waiting_for_routed_work:'Daemon connected. Waiting for work routed through Armor; no active analysis is reported.',routed_work_active:'Armor reports '+(p.activeAirlocks||0)+' active airlock(s) and '+(p.runningActivations||0)+' running activation(s). Ghidra runs when eligible binary content crosses the gate.'})[p.state]||'Automatic protection status is unavailable.';
latestFirewall=s.firewall;renderFirewall(s.firewall);
q('#accountPanel').classList.toggle('hidden',s.account.authenticated);
q('#accountLogout').classList.toggle('hidden',!s.account.authenticated);if(s.account.authenticated){const fb=q('#feedback');if(fb.textContent.includes('Access remains locked'))fb.textContent='';const an=q('#authNotice');if(an.textContent.includes('Access remains locked'))an.textContent='Email verified. You can activate now.';}
q('#codePanel').classList.toggle('hidden',!s.account.challengePending);
q('#codeEmail').textContent=s.account.challengePending?'Enter the code sent to '+s.account.email:'';
q('#installer').classList.toggle('hidden',s.activated||!s.account.authenticated);
q('#app').classList.toggle('hidden',!s.activated);
q('#migrationText').textContent=s.migration.error?s.migration.error:(s.migration.count?String(s.migration.count)+' credential item(s) are ready for verified import into the local Armor vault.':'No credential migration manifest was supplied. Activation will create the protected vault without moving unrelated credentials.');
q('#state').textContent=s.activated?'ACTIVE · '+(s.label||'this device'):'INACTIVE';
q('#feed').innerHTML=(s.feed||[]).map(e=>'<div class="event"><span>'+new Date(e.at).toLocaleString()+'</span><b>'+esc(String(e.type).toUpperCase())+'</b><div>'+esc(e.message)+'</div></div>').join('')||'<p>No events yet.</p>';
renderChart(s);renderTerminal(s.feed||[],d);renderFindings(s.feed||[]);
// The sandbox review run terminal renders from the same feed of
// record (review-controls registers window.renderRunTerminal when
// the review pane is built), so run lines stream on this refresh
// and are never wiped by it.
window.renderRunTerminal?.(s.feed||[]);}
async function refresh(){render(await call('/api/status'))}
let accountBusy=false;
async function accountAction(action){if(accountBusy)return;accountBusy=true;const password=q('#accountPassword').value;const code=q('#emailOtp').value;q('#accountPassword').value='';q('#emailOtp').value='';const controls=[...document.querySelectorAll('#accountPanel button,#accountLogout')];controls.forEach(b=>b.disabled=true);try{const payload=action==='verify'?{code}:action==='logout'?{}:action==='resend'?{password}:{name:q('#accountName').value,email:q('#accountEmail').value,password};const result=await call('/api/account/'+action,{method:'POST',body:JSON.stringify(payload)});q('#authNotice').textContent=result.authenticated?'Email verified. You can activate now.':'Check your registered email for the eight-digit verification code.';await refresh()}catch(e){q('#authNotice').textContent=e.message;await refresh()}finally{accountBusy=false;controls.forEach(b=>b.disabled=false)}}
function renderFirewall(fw){const el=q('#firewallStatus');if(!el)return;const btn=q('#firewallInstall'),view=firewallPresentation(fw);el.dataset.read='1';let text=view.label+'. '+view.detail;if(fw&&typeof fw.rulesCount==='number')text+=' Live anchor rule count: '+fw.rulesCount+'.';if(fw&&fw.blocklist&&typeof fw.blocklist.count==='number')text+=' Feed entries: '+fw.blocklist.count+'; feed size alone is not enforcement evidence.';if(fw&&fw.observedAt)text+=' Observed '+fw.observedAt+'.';el.textContent=text;if(btn)btn.classList.toggle('hidden',!['not-installed','install-failed'].includes(view.state));}
let firewallPolls=0;
window.showFirewallStatus=function(payload){if(!payload)return;if(payload.ok===false){const el=q('#firewallStatus');el.dataset.read='1';el.textContent='Firewall: state unknown — '+(payload.error||'the status read failed.');return;}if(payload.firewall&&!(payload.firewall.install&&payload.firewall.install.running))firewallPolls=999;renderFirewall(payload.firewall);};
window.showFirewallInstall=function(payload){const el=q('#firewallStatus');if(!payload||payload.ok===false){el.textContent='Firewall: install did not start — '+((payload&&payload.error)||'unknown error');return;}el.textContent=payload.alreadyRunning?'Firewall: install already running…':'Firewall: install started — the one-time admin prompt belongs to the installer. Checking status…';firewallPolls=0;const poll=()=>{if(firewallPolls>=40)return;window.webkit?.messageHandlers?.armorFirewallStatus?.postMessage({});firewallPolls++;if(firewallPolls<40)setTimeout(poll,3000);};setTimeout(poll,3000);};
q('#firewallRefresh').onclick=()=>{window.webkit?.messageHandlers?.armorFirewallStatus?.postMessage({});};
q('#firewallInstall').onclick=()=>{window.webkit?.messageHandlers?.armorFirewallInstall?.postMessage({});};
let stagedUpdate=null;
q('#updateReady').onclick=()=>{q('.view-btn[data-view=account]').click();[...qa('#view-account .swap-btn')].find(b=>b.textContent==='UPDATES')?.click();q('#updateCheck').click();};
q('#updateCheck').onclick=async()=>{stagedUpdate=null;q('#updateInstall').classList.add('hidden');q('#updateStatus').textContent='Checking for updates…';
  try{const r=await call('/api/update/check',{method:'POST',body:'{}'});
    if(r.status==='issuer-key-not-provisioned')q('#updateStatus').textContent='issuer-key-not-provisioned';
    else if(r.status==='up-to-date')q('#updateStatus').textContent='Scripture Armor is up to date ('+r.latest.version+').';
    else if(r.status==='update-available'){stagedUpdate=r.latest;q('#updateStatus').textContent='Update available: Scripture Armor '+r.latest.version+'. Download and verify it, then install.';q('#updateInstall').classList.remove('hidden');}
    else if(r.status==='signature-invalid')q('#updateStatus').textContent='The update record did not verify. Nothing was downloaded.';
    else q('#updateStatus').textContent='The update check could not finish: '+(r.error||r.status);
  }catch(e){q('#updateStatus').textContent='The update check could not finish: '+e.message;}};
q('#updateInstall').onclick=async()=>{if(!stagedUpdate)return;q('#updateInstall').classList.add('hidden');q('#updateStatus').textContent='Downloading and verifying Scripture Armor '+stagedUpdate.version+'…';
  try{const r=await call('/api/update/stage',{method:'POST',body:JSON.stringify({version:stagedUpdate.version})});
    q('#updateStatus').textContent='Update '+r.staged.version+' is downloaded and verified. Installing needs the app to restart.';
    window.webkit?.messageHandlers?.armorUpdateInstall?.postMessage({version:r.staged.version,path:r.staged.path,sha256:r.staged.sha256});
  }catch(e){q('#updateStatus').textContent='The update could not be staged: '+e.message;}};
async function resetAction(mode){if(accountBusy)return;accountBusy=true;const controls=[...document.querySelectorAll('#accountPanel button,#accountLogout')];controls.forEach(b=>b.disabled=true);try{if(mode==='request'){const em=q('#accountEmail').value.trim();if(!em){q('#authNotice').textContent='Enter your account email above first, then tap FORGOT PASSWORD again.';return;}await call('/api/account/reset-request',{method:'POST',body:JSON.stringify({email:em})});q('#resetPanel').classList.remove('hidden');q('#authNotice').textContent='If an account matches that email, a reset code is on its way. Enter it below with your new password.';}else{const result=await call('/api/account/reset-verify',{method:'POST',body:JSON.stringify({email:q('#accountEmail').value,code:q('#resetOtp').value,newPassword:q('#resetPassword').value})});q('#resetOtp').value='';q('#resetPassword').value='';q('#resetPanel').classList.add('hidden');q('#authNotice').textContent=result.authenticated?'Password set. You are signed in. You can activate now.':'Password was reset. Sign in to continue.';await refresh();}}catch(e){q('#authNotice').textContent=e.message;}finally{accountBusy=false;controls.forEach(b=>b.disabled=false)}}
q('#accountPassword').onkeydown=e=>{if(e.key==='Enter'){e.preventDefault();accountAction('login')}};
q('#emailOtp').onkeydown=e=>{if(e.key==='Enter'){e.preventDefault();accountAction('verify')}};
q('#accountLogin').onclick=()=>accountAction('login');
q('#accountRegister').onclick=()=>accountAction('register');
q('#accountVerify').onclick=()=>accountAction('verify');
q('#accountResend').onclick=()=>accountAction('resend');
q('#accountLogout').onclick=()=>accountAction('logout');
q('#accountReset').onclick=()=>resetAction('request');
q('#resetVerify').onclick=()=>resetAction('verify');
q('#resetCancel').onclick=()=>{q('#resetPanel').classList.add('hidden');q('#authNotice').textContent='Sign in to continue.';};
q('#resetOtp').onkeydown=e=>{if(e.key==='Enter'){e.preventDefault();resetAction('verify')}};
for(const action of ['revoke','resume'])q('#installation'+(action==='revoke'?'Revoke':'Resume')).onclick=async()=>{if(!confirm(action==='revoke'?'Block new licensed scans and cleaning on this installation? Existing vault access is preserved.':'Resume this installation using available license capacity?'))return;try{await call('/api/installation/'+action,{method:'POST',body:'{}'});alert(action==='revoke'?'Installation revoked. New scans and cleaning are blocked.':'Installation resumed.');await refresh()}catch(e){feedback(e.message,true)}};
q('#activate').onclick=async()=>{q('#activate').disabled=true;try{await call('/api/activate',{method:'POST',body:JSON.stringify({acceptTerms:q('#terms').checked,confirmMigration:q('#migration').checked,allowPlaintextBackup:q('#plaintextBackup').checked})});await refresh()}catch(e){feedback(e.message,true)}finally{q('#activate').disabled=false}};
${REVIEW_INTAKE_SCRIPT};
${CODE_SCAN_SCRIPT};
${BRAIN_PICKER_SCRIPT};
q('#requestSubmit').onclick=async()=>{q('#requestSubmit').disabled=true;try{const result=await call('/api/request/submit',{method:'POST',body:JSON.stringify({type:q('#requestType').value,name:q('#requestName').value,source:q('#requestSource').value,description:q('#requestDescription').value,license:q('#requestLicense').value,notes:q('#requestNotes').value})});q('#requestNotice').textContent=result.confirmation+(result.delivery==='sent-to-crm-intake'?' Delivered to the Ronin Inc CRM intake.':' The intake did not answer; the request is queued on this device and will be delivered when it does.');}catch(e){q('#requestNotice').textContent=e.message}finally{q('#requestSubmit').disabled=false}};q('#scanDevice').onclick=async()=>{q('#scanDevice').disabled=true;try{await call('/api/device/scan',{method:'POST',body:'{}'});await refresh()}catch(e){feedback(e.message,true)}finally{q('#scanDevice').disabled=false}};
q('#scan').onclick=async()=>{q('#scan').disabled=true;feedback('Analyzing the selected file with REA, Armor and Ghidra…');try{await call('/api/scan',{method:'POST',body:JSON.stringify({path:q('#target').value})});await refresh();feedback('Analysis completed. The result is recorded in the protection feed.')}catch(e){feedback(e.message,true)}finally{q('#scan').disabled=false}};
q('#clean').onclick=async()=>{if(!confirm('Quarantine this file after a fresh scan? It will not be deleted.'))return;try{await call('/api/clean',{method:'POST',body:JSON.stringify({path:q('#target').value,confirm:'QUARANTINE'})});await refresh()}catch(e){feedback(e.message,true)}};
const PALETTE_SPEC=[['bg','Background','#020303','Base'],['bgGlow','Background glow','#111815','Base'],['panel','Panel','#080b0b','Base'],['panelDeep','Panel — deep','#050807','Base'],['line','Lines','#292929','Base'],['lineSoft','Lines — soft','#17211c','Base'],['text','Text','#f5f5f5','Base'],['muted','Muted text','#a4a9b1','Base'],['inputBg','Input background','#030404','Base'],['inputText','Input text','#ffffff','Base'],['gold','Accent — gold','#efbd3f','Gold accent'],['goldText','Accent — soft gold','#f7d878','Gold accent'],['goldDeep','Accent — deep gold','#725f28','Gold accent'],['goldWash','Accent — gold wash','#171306','Gold accent'],['mint','Mint highlight','#b9f4cf','Green'],['green','Protection green','#47db83','Green'],['greenDeep','Green — deep','#357a55','Green'],['greenWash','Green — wash','#102d20','Green'],['greenText','Green — text','#aaf5c8','Green'],['chipLine','Chip lines','#28533c','Green'],['chipBg','Chip background','#0a1710','Green'],['chipText','Chip text','#8ff0b5','Green'],['onGreen','Text on green','#03150a','Green'],['shieldA','Shield — light','#5ae897','Green'],['shieldB','Shield — deep','#168348','Green'],['emblemKnot','Emblem — Celtic knotwork','#25b2e8','Vault emblem'],['emblemNetwork','Emblem — network','#2fe35c','Vault emblem'],['emblemCrest','Emblem — crest & wordmark','#dfe5ea','Vault emblem'],['danger','Danger','#ff9a88','Danger'],['dangerBright','Danger — bright','#ff9b8b','Danger'],['dangerDeep','Danger — deep','#8b3e31','Danger'],['dangerWash','Danger — wash','#29110d','Danger'],['termBg','Terminal background','#020303','Terminal'],['termText','Terminal text','#cfe6d4','Terminal'],['termDim','Terminal — dim','#7d8b80','Terminal'],['termAccent','Terminal accent','#efbd3f','Terminal']];
const paletteVar=k=>'--'+k.replace(/[A-Z]/g,c=>'-'+c.toLowerCase());
let paletteState={},paletteSaveTimer=null;
function syncPaletteInputs(){for(const [key,,def] of PALETTE_SPEC){const input=q('#pal-'+key);if(!input)continue;const val=paletteState[key]||def;input.value=val;const hex=q('#palhex-'+key);if(hex)hex.textContent=val.toUpperCase();}}
function applyPalette(p){paletteState={};for(const [key] of PALETTE_SPEC){const v=p?p[key]:null;if(typeof v==='string'&&/^#[0-9a-f]{6}$/i.test(v)){document.documentElement.style.setProperty(paletteVar(key),v);paletteState[key]=v.toLowerCase();}else{document.documentElement.style.removeProperty(paletteVar(key));paletteState[key]=null;}}syncPaletteInputs();}
function currentPalette(){const out={};for(const key of Object.keys(paletteState))if(paletteState[key])out[key]=paletteState[key];return out;}
async function savePalette(){try{await call('/api/settings/palette',{method:'POST',body:JSON.stringify({palette:currentPalette()})});q('#paletteNote').textContent='Palette saved on this device.';}catch(e){q('#paletteNote').textContent='Palette could not be saved: '+e.message;}}
function queueSave(){clearTimeout(paletteSaveTimer);paletteSaveTimer=setTimeout(savePalette,400);}
function buildPalette(){const host=q('#paletteGroups');const groups={};for(const [key,label,def,group] of PALETTE_SPEC){if(!groups[group]){const wrap=document.createElement('div');wrap.className='palette-group';const h=document.createElement('h4');h.textContent=group.toUpperCase();wrap.append(h);host.append(wrap);groups[group]=wrap;}const row=document.createElement('div');row.className='palette-row';const lab=document.createElement('label');lab.textContent=label;lab.htmlFor='pal-'+key;const input=document.createElement('input');input.type='color';input.id='pal-'+key;input.value=def;const hex=document.createElement('span');hex.className='hex';hex.id='palhex-'+key;hex.textContent=def.toUpperCase();input.addEventListener('input',()=>{document.documentElement.style.setProperty(paletteVar(key),input.value);paletteState[key]=input.value;hex.textContent=input.value.toUpperCase();queueSave();});row.append(lab,input,hex);groups[group].append(row);}}
q('#paletteDefault').onclick=()=>{const all={};for(const [key,,def] of PALETTE_SPEC)all[key]=def;applyPalette(all);queueSave();q('#paletteNote').textContent='Ronin Gold default applied.';};
q('#paletteReset').onclick=async()=>{applyPalette({});try{await call('/api/settings/palette',{method:'POST',body:JSON.stringify({palette:{}})});q('#paletteNote').textContent='Palette reset. The built-in defaults now stand.';}catch(e){q('#paletteNote').textContent='Palette reset locally; save failed: '+e.message;}};
async function loadPalette(){try{const r=await call('/api/settings/palette');applyPalette(r.palette||{});}catch{applyPalette({});}}
async function loadGate(){try{const r=await call('/api/settings/gate-scanners');q('#gateToggle').checked=r.gateScanners.enabled!==false;const s=r.gateScanners.state||{};q('#gateNote').textContent='Seen '+String(s.seen||0)+' · scanned '+String(s.scanned||0)+' · refused '+String(s.refused||0)+' · dropped '+String(s.dropped||0)+'.';}catch{q('#gateToggle').checked=true;q('#gateNote').textContent='Gate scanner state could not be read; the default is on.';}}
q('#gateToggle').addEventListener('change',async()=>{const enabled=q('#gateToggle').checked;try{await call('/api/settings/gate-scanners',{method:'POST',body:JSON.stringify({enabled})});q('#gateNote').textContent=enabled?'Gate scanners on. Contact links are reviewed as they arrive.':'Gate scanners off. Contact links are not scanned.';}catch(e){q('#gateNote').textContent='Gate setting could not be saved: '+e.message;}});
buildPalette();
loadPalette();
loadGate();
refresh();
setInterval(refresh,3000);
</script></body></html>`;
return html;
}
