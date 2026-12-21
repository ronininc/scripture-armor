// Original browser-only controls. All untrusted content is assigned with textContent.
export const REVIEW_INTAKE_MARKUP = `<section class="sandbox-intake" aria-label="Isolated sandbox review"><h3>SCAN IN SANDBOX</h3><style>.sandbox-intake .armor-box{border:1px solid #33512f;border-radius:10px;padding:12px 14px;margin:12px 0}.sandbox-intake .verdict-box{line-height:1.45}.sandbox-intake #findingList{display:flex;flex-direction:column;gap:10px;margin:10px 0}.sandbox-intake #batchList{display:flex;flex-direction:column;gap:10px;margin:10px 0}.sandbox-intake .finding-box{border:1px solid #33512f;border-left:6px solid #8a8a8a;border-radius:8px;padding:10px 12px}.sandbox-intake .finding-box.sev-critical{border-left-color:#ff5a4e}.sandbox-intake .finding-box.sev-high{border-left-color:#ff9b8b}.sandbox-intake .finding-box.sev-moderate{border-left-color:#f7d878}.sandbox-intake .finding-box.sev-info{border-left-color:#8a8a8a}.sandbox-intake .finding-head{display:flex;gap:10px;align-items:baseline;flex-wrap:wrap}.sandbox-intake .sev-chip{font-weight:700;letter-spacing:.05em}.sandbox-intake .sev-critical .sev-chip{color:#ff5a4e}.sandbox-intake .sev-high .sev-chip{color:#ff9b8b}.sandbox-intake .sev-moderate .sev-chip{color:#f7d878}.sandbox-intake .sev-info .sev-chip{color:#9a9a9a}.sandbox-intake .finding-title{font-weight:700}.sandbox-intake .finding-loc{font-family:monospace;font-size:.85em;word-break:break-all;opacity:.85;margin-top:2px}.sandbox-intake .finding-detail{margin:6px 0 0;line-height:1.45}.sandbox-intake .finding-knows{margin:6px 0 0;font-size:.9em;opacity:.8;line-height:1.4}.sandbox-intake .area-row{border-top:1px solid #2a3d2a;padding:8px 0}.sandbox-intake .area-row:first-child{border-top:none}.sandbox-intake .area-head{display:flex;gap:10px;align-items:baseline;flex-wrap:wrap}.sandbox-intake .area-status{font-weight:700}.sandbox-intake .area-status.st-fail{color:#ff5a4e}.sandbox-intake .area-status.st-attn{color:#f7d878}.sandbox-intake .area-status.st-ok{color:#8fce6e}.sandbox-intake .area-text{margin:4px 0 0;line-height:1.45}.sandbox-intake .box-note{font-size:.9em;opacity:.8;line-height:1.4}.sandbox-intake .scroll-box{max-height:260px;overflow:auto}.sandbox-intake .review-error{border:1px solid #8b3e31;border-left:6px solid #ff5a4e;background:#29110d;color:#ffb4a6;border-radius:8px;padding:10px 12px;line-height:1.45;font-weight:600}.sandbox-intake .review-terminal{background:var(--term-bg,#020303);border:1px solid var(--line,#292929);color:var(--term-text,#cfe6d4);font:12.5px/1.65 ui-monospace,SFMono-Regular,Menlo,monospace;padding:12px;height:220px;overflow:auto;margin:12px 0;white-space:pre-wrap;word-break:break-word}.sandbox-intake .review-terminal .rt-dim{color:var(--term-dim,#7d8b80)}.sandbox-intake .review-terminal .rt-fail{color:#ff9b8b}</style><div class="review-inputs"><div id="reviewDropzone" tabindex="0" role="group" aria-label="Drop a file or public link for review"><span class="review-drop-icon" aria-hidden="true">↥</span><strong>Drag and drop a file here</strong><span class="review-drop-choice">or <button id="reviewUpload" class="review-choose" type="button">Choose a file</button><a id="nativeReviewFile" class="review-choose" href="scripture-armor://review-file" hidden>Choose a file</a></span><small>One file at a time · Up to 16 MiB · Reviewed in isolation</small><input id="reviewFile" class="review-file-input" type="file" aria-label="File for sandbox review"></div><details id="coliseumFileReview"><summary>Coliseum file scan (read-only)</summary><label>Defensive profile <select id="coliseumProfile"><option value="">Choose a profile</option></select></label><label>Local file <input id="coliseumFile" type="file"></label><button id="coliseumScan" type="button">Scan dropped file</button><pre id="coliseumScanResult" aria-live="polite"></pre></details><div class="review-link-bar"><span aria-hidden="true">↗</span><input id="reviewLink" type="url" aria-label="Link for sandbox review" placeholder="Paste links here" autocomplete="off" spellcheck="false"></div><p class="review-link-hint">Webpage or repository link</p><details class="run-program-controls"><summary>Authorized program controls (optional)</summary><p class="review-link-hint">Headers, User-Agent, and a requests-per-second cap apply only to this run. Custom headers are sent only to in-scope same-origin destinations and are never written to the run log.</p><label>Custom headers<textarea id="reviewHeaders" rows="3" aria-label="Custom HTTP headers" placeholder="X-Intigriti-Username: your-handle" spellcheck="false"></textarea></label><label>User-Agent<input id="reviewUserAgent" type="text" aria-label="Custom User-Agent" maxlength="256" placeholder="Optional User-Agent override" autocomplete="off" spellcheck="false"></label><label>Requests per second<input id="reviewRps" type="number" aria-label="Requests per second cap" min="0.1" max="20" step="0.1" placeholder="Optional RPS cap"></label><label>Extra in-scope hosts<input id="reviewScopeHosts" type="text" aria-label="Extra in-scope hosts" placeholder="Optional comma-separated hosts" autocomplete="off" spellcheck="false"></label></details><div class="review-scan-actions"><button id="reviewOpenLink" type="button">SCAN</button><button id="reviewFullTest" type="button" hidden>FULL WEB TEST — RUN THE PAGE AND WATCH IT</button></div><p class="review-link-hint">SCAN reads the page or repository source. FULL WEB TEST loads the page live and watches it run.</p><p class="review-link-hint" id="fullTestHint" hidden>Runs the page and every script it loads inside a sealed cell and watches what they do. Takes up to half a minute.</p><p class="review-link-hint">Paste several links, or drop a text file listing one link per line, and the FULL WEB TEST runs on each link in turn.</p></div><section id="repositoryProgress" hidden><h4 id="repositoryTitle"></h4><p id="repositoryStatus" role="status"></p><p id="repositoryCurrent"></p><button id="repositoryPause">PAUSE</button><button id="repositoryResume">RESUME</button><button id="repositoryReport">DOWNLOAD NAMED REPORT</button><ol id="repositoryFindings"></ol></section><p id="reviewResult" class="armor-box verdict-box" role="status" aria-live="assertive"></p><p id="reviewError" class="review-error" role="alert" hidden></p><!-- run terminal relocated into RUN pane right box (#reviewTerminal) --><p id="reviewScope"></p><section id="findingReportPanel" hidden><h4 id="findingReportTitle"></h4><div id="findingList"></div><button id="downloadFindingReport">DOWNLOAD FINDINGS REPORT</button></section><section id="compliancePanel" class="armor-box" hidden><h4 id="complianceTitle"></h4><p id="complianceOverall"></p><div id="complianceAreas"></div><h5 id="complianceFixTitle" hidden>FIXES, IN THE ORDER TO DO THEM</h5><ol id="complianceFixes"></ol><p id="complianceNote" class="box-note"></p></section><section id="batchResults" hidden><h4>BATCH WEB TEST — ONE RESULT PER LINK</h4><div id="batchList"></div></section><section id="retainPanel" hidden><h4>KEEP USEFUL TEXT?</h4><p id="retainNotice"></p><textarea id="retainText" aria-label="Useful portions to retain" rows="6" style="width:100%"></textarea><button id="retainSelected" type="button">SCAN & SAVE SELECTED TEXT</button><p id="retainScope"></p></section><button id="ejectOriginal" hidden>PERMANENTLY REMOVE REVIEWED ORIGINAL</button><section id="purgePanel" hidden><h4>PURGE THE FLAGGED ORIGINAL</h4><p id="purgeNotice">A dry run shows exactly what a purge would do. Nothing is touched until a live run is confirmed here, and a live run acts only on the exact file this review flagged, only if its bytes still match the review.</p><button id="purgeDryRun" type="button">DRY RUN — SHOW THE PURGE RECEIPT</button><button id="purgeLive" type="button" hidden>PURGE NOW — QUARANTINE THE FLAGGED ORIGINAL</button><pre id="purgeReceipt" class="scroll-box"></pre></section><section id="reviewPreviewPanel" hidden><h4>INERT PREVIEW</h4><p id="reviewPreviewNotice"></p><pre id="reviewPreview" class="scroll-box"></pre></section><details><summary>Review limits and technical details</summary><p>Preview is inert text. Public HTTPS links are fetched without browser cookies or account credentials. Linked responses use an adaptive byte budget with a hard safety ceiling; oversized text pages receive an explicitly partial review. In-scope pages beyond the landing page are discovered automatically. Private pages, unsupported formats and incomplete repository coverage are reported. Ejection destroys the review workspace. Removing the original requires native review and confirmation.</p><pre id="reviewDetails" class="scroll-box"></pre></details></section>`;

export function attachReviewControls({q,call,feedback,refresh,document,window,location}) {

let reviewBusy=false,originalEjectionId=null,findingReport=null,batchDraft=[];
// Draft-only bulk intake. Imported fields are rendered with textContent and
// cannot contact a target until the explicit confirmation button is pressed.
let bulkDraft=null,bulkSummary=null,bulkList=null,bulkConfirm=null;
if(typeof document.createElement==='function'){bulkDraft=document.createElement('section');bulkDraft.id='bulkDraft';bulkDraft.className='armor-box';bulkDraft.hidden=true;const bulkTitle=document.createElement('h4');bulkTitle.textContent='DRAFT QUEUE — REVIEW BEFORE SUBMITTING';bulkSummary=document.createElement('p');bulkSummary.id='bulkDraftSummary';bulkList=document.createElement('div');bulkList.id='bulkDraftList';bulkConfirm=document.createElement('button');bulkConfirm.id='bulkConfirm';bulkConfirm.type='button';bulkConfirm.textContent='CONFIRM AND RUN READ-ONLY CHECKS';bulkDraft.append(bulkTitle,bulkSummary,bulkList,bulkConfirm);q('#reviewFullTest').after?.(bulkDraft);}
function paintBatchDraft(payload){batchDraft=Array.isArray(payload.jobs)?payload.jobs:[];if(!bulkDraft)return;bulkDraft.hidden=false;bulkList.replaceChildren();for(const job of batchDraft){const row=document.createElement('p'),remove=document.createElement('button');row.textContent='VALID · '+(job.label?job.label+' — ':'')+job.url+' ';remove.type='button';remove.textContent='REMOVE';remove.onclick=()=>{batchDraft=batchDraft.filter(item=>item.jobId!==job.jobId);paintBatchDraft({jobs:batchDraft,duplicateRows:payload.duplicateRows,rejectedRows:payload.rejectedRows});};row.append(remove);bulkList.append(row);}for(const item of payload.duplicateRows||[]){const row=document.createElement('p');row.textContent='DUPLICATE · '+item.url+' — '+item.reason;bulkList.append(row);}for(const item of payload.rejectedRows||[]){const row=document.createElement('p');row.textContent='REJECTED · '+(item.url||'(empty)')+' — '+item.reason;bulkList.append(row);}bulkSummary.textContent=batchDraft.length+' valid · '+Number(payload.duplicates??payload.duplicateRows?.length??0)+' duplicates · '+Number(payload.rejected??payload.rejectedRows?.length??payload.rejectedLines??0)+' rejected. Import made no target requests.';bulkConfirm.disabled=!batchDraft.length;}
// Loud failure surface (owner defect report, 2026-11-23): a refused
// or failed run used to surface as one muted status line — or, via
// the native chain's showEjection fallback, where it read as an
// ejection note. Failures now render in this section's own alert
// box, and the box is cleared only when the user starts a new run —
// the dashboard's 3-second refresh never touches it.
function showReviewError(message){const el=q('#reviewError');if(!el)return;el.textContent='REVIEW FAILED — '+message;el.hidden=false;el.dataset.read='1';}
function clearReviewError(){const el=q('#reviewError');if(!el)return;el.hidden=true;el.textContent='';}
window.showReviewError=showReviewError;
// Run terminal (owner requirement, 2026-11-23): the dashboard
// appends one feed line per real stage of a web-test run (type
// 'run-terminal', scoped by run id). Lines are re-rendered from the
// feed of record — the view's refresh passes every state through
// window.renderRunTerminal — so the pane streams while a run is
// live, survives refreshes, and still shows the last run when the
// section is revisited. While a page-started run is live, a faster
// local poll keeps the stream tight.
let termWatch=null;
function renderRunTerminal(feed){
 const el=q('#reviewTerminal');if(!el)return;
 const entries=(feed||[]).filter(e=>e&&e.type==='run-terminal'&&typeof e.message==='string');
 if(!entries.length)return;
 const run=entries[0].run,lines=entries.filter(e=>e.run===run).reverse();
 el.dataset.read='1';
 if(el.replaceChildren){el.replaceChildren();const stamps=entries.filter(e=>e.run===run).map(e=>Date.parse(e.at)).filter(n=>Number.isFinite(n));if(stamps.length){const done=lines.some(l=>/\[verdict\]|FAILED/.test(l.message));const latest=Math.max(...stamps);const head=document.createElement('div');head.className='rt-dim';head.textContent=done?('LAST RUN — COMPLETED '+new Date(latest).toLocaleTimeString()+(Date.now()-latest>60000?' — NOT A LIVE RUN':'')):'RUN IN PROGRESS';el.append(head);}for(const e of lines){const row=document.createElement('div');if(/FAILED/.test(e.message))row.className='rt-fail';row.textContent=e.message;el.append(row);}el.scrollTop=el.scrollHeight;}
}
window.renderRunTerminal=renderRunTerminal;
function pollTerm(){call('/api/status').then(s=>renderRunTerminal(s.feed||[])).catch(()=>{});}
function startTermWatch(){if(termWatch)return;pollTerm();termWatch=setInterval(pollTerm,1500);}
function stopTermWatch(){if(termWatch){clearInterval(termWatch);termWatch=null;}pollTerm();}
// Batch web test (flagship Part 7): the pasted text or a dropped
// file's text goes to the native armorBatchIntake handler; the shell
// parses it server-side (dashboard's /api/review/native-batch route,
// batch-intake.mjs) and hands the job list back through
// window.showBatchJobs. Each job then runs through the SAME native
// chain as the single FULL WEB TEST — armorWebTest posts the link,
// the shell runs the probe and the native web test, and the result
// arrives through window.showReview, which resolves the waiting job.
// Everything the pane calls lives inside this function: only this
// function's own source reaches the page.
let batchBusy=false,batchJobsResolve=null,batchJobResolve=null;
window.showBatchJobs=payload=>{if(batchJobsResolve)batchJobsResolve(payload);};
function requestBatchJobs(message){
 return new Promise((resolve,reject)=>{
  const timer=setTimeout(()=>{if(batchJobsResolve){batchJobsResolve=null;reject(new Error('The app did not answer the batch request in time.'));}},30000);
  batchJobsResolve=payload=>{clearTimeout(timer);batchJobsResolve=null;resolve(payload);};
  window.webkit.messageHandlers.armorBatchIntake.postMessage(message);
 });
}
function runWebTestJob(job){
 return new Promise((resolve,reject)=>{
  const timer=setTimeout(()=>{if(batchJobResolve){batchJobResolve=null;reject(new Error('The web test did not finish in time.'));}},150000);
  batchJobResolve=result=>{clearTimeout(timer);batchJobResolve=null;resolve(result);};
  window.webkit.messageHandlers.armorWebTest.postMessage(runPayload(job.url));
 });
}
async function runBatchJobs(jobs){
 reviewBusy=true;q('#reviewUpload').disabled=true;q('#reviewOpenLink').disabled=true;q('#reviewFullTest').disabled=true;clearReviewError();startTermWatch();
 const panel=q('#batchResults'),list=q('#batchList');panel.hidden=false;if(list.replaceChildren)list.replaceChildren();
 let completed=0,failed=0;
 for(const job of jobs){
  const ordinal=completed+failed+1,terminal=q('#reviewTerminal');if(terminal){const marker=document.createElement('div');marker.className='rt-dim';marker.textContent='Link '+ordinal+' of '+jobs.length+' · '+(job.label||job.url);terminal.append(marker);}
  const box=document.createElement('article');box.className='finding-box';
  const head=document.createElement('div');head.className='finding-head';
  const title=document.createElement('span');title.className='finding-title';title.textContent=job.url;head.append(title);box.append(head);
  const line=document.createElement('p');line.className='finding-detail';line.textContent='RUNNING — the page is being loaded and watched inside the sealed cell…';box.append(line);list.append(box);
  try{
   const result=await runWebTestJob(job);
   if(!result||result.ok===false)throw new Error((result&&result.error)||'The web test was refused.');
   completed++;
   const r=result.review||{};const count=(r.webTest?.findings||[]).length;
   line.textContent='DONE — danger '+String(r.risk?.level||'unknown').toUpperCase()+' · '+count+' behavior finding'+(count===1?'':'s')+'. Its full findings are in the panels above.';
  }catch(error){failed++;line.textContent='FAILED — '+error.message+' The rest of the batch continues.';}
 }
 q('#reviewResult').textContent='Batch web test finished: '+completed+' of '+jobs.length+' links completed'+(failed?', '+failed+' failed':'')+'.';
 reviewBusy=false;q('#reviewUpload').disabled=false;q('#reviewOpenLink').disabled=false;q('#reviewFullTest').disabled=false;
 stopTermWatch();
 await refresh();
}
async function startBatch(message,fallbackFile){
 if(reviewBusy||batchBusy){feedback('One review is already running. Please wait.',true);return;}
 if(!native||!window.webkit?.messageHandlers?.armorBatchIntake){feedback('Batch scanning runs inside the Scripture Armor app.',true);return;}
 batchBusy=true;
 try{
  let payload=await requestBatchJobs(message);
  if(!payload||payload.ok!==true)throw new Error('The batch request was not accepted.');
  if(payload.needsColumns){const choices=(payload.columns||[]).join(', '),urlColumn=window.prompt('Choose the URL column: '+choices,''),labelColumn=window.prompt('Choose the business-name column (optional): '+choices,'');if(!urlColumn)throw new Error('Choose a URL column before importing.');payload=await requestBatchJobs({...message,urlColumn,labelColumn:labelColumn||null});}
  if(fallbackFile&&payload.isLinkList!==true){batchBusy=false;return reviewIntake(fallbackFile);}
  const jobs=Array.isArray(payload.jobs)?payload.jobs:[];
  if(!jobs.length){feedback('No public links were found in that text.',true);return;}
  paintBatchDraft(payload);feedback('Draft imported. Review or remove links, then confirm. No target was contacted.');
 }catch(error){feedback(error.message,true);}
 finally{batchBusy=false;}
}
if(bulkConfirm)bulkConfirm.onclick=async()=>{if(batchBusy||reviewBusy||!batchDraft.length)return;batchBusy=true;bulkConfirm.disabled=true;try{await runBatchJobs([...batchDraft]);bulkDraft.hidden=true;batchDraft=[];}finally{batchBusy=false;bulkConfirm.disabled=false;}};
// The human download: the findings report as plain English text.
// (Owner ruling, 2026-11-23: "Nobody wants to read JSON. I want to read
// English — that's why it exists.") Composed entirely from the report's
// own words: the announcement, each finding's detail and its composed
// explanation text, and the compliance view's plain-English verdicts.
function findingsReportText(report) {
  const r = (report && report.review) || {};
  const lines = [];
  const push = (value = '') => lines.push(value);
  push(report.title || 'Security Findings Report'); push('');
  const targetLine = (r.complianceReport && r.complianceReport.target) || (report.source && (report.source.repository || report.source.host)) || null;
  if (targetLine) push('Target: ' + targetLine);
  if (r.announcement) { push(r.announcement); push(''); }
  if (report.source && report.source.scope) { push(report.source.scope); push(''); }
  if (report.basis) { push(report.basis); push(''); }
  const renderFinding = (f) => {
    push(String(f.severity || 'info').toUpperCase() + ' \u2014 ' + (f.title || f.rule || 'Finding'));
    if (f.location) push(f.location);
    if (f.detail) push(f.detail);
    if (f.explanation && f.explanation.text) push(f.explanation.text);
    else if (f.explanation && f.explanation.certainty) push(f.explanation.certainty);
    push('');
  };
  const web = (r.webTest && r.webTest.findings) || [];
  if (web.length) { push('WHAT THE PAGE DID \u2014 watched while it ran inside the sealed test cell'); push(''); web.forEach(renderFinding); }
  const stat = r.findings || [];
  if (stat.length) { push('WHAT THE PAGE SOURCE SHOWS \u2014 read as text, not run'); push(''); stat.forEach(renderFinding); }
  if (!web.length && !stat.length) { push('No findings.'); push(''); }
  const c = r.complianceReport;
  if (c) {
    push('COMPLIANCE VIEW \u2014 HIGHEST-LEVEL BASELINE ' + ((c.baseline && c.baseline.version) || '')); push('');
    if (c.baseline && c.baseline.frameworks && c.baseline.frameworks.length) { push('Standards mapped: ' + c.baseline.frameworks.join('; ') + '.'); push(''); }
    if (c.overall && c.overall.plainEnglish) { push(c.overall.plainEnglish); push(''); }
    for (const section of c.sections || []) {
      push(section.title || section.area || '');
      push(section.status === 'fails-baseline' ? 'FAILS THE BASELINE' : section.status === 'needs-attention' ? 'NEEDS ATTENTION' : 'NO ISSUE SEEN IN THIS RUN');
      if (section.plainEnglish) push(section.plainEnglish);
      if (section.controls && section.controls.length) push('Mapped controls: ' + section.controls.join('; ') + '.');
      push('');
    }
    if ((c.remediation || []).length) {
      push('FIXES, IN THE ORDER TO DO THEM'); push('');
      for (const fix of c.remediation) push((fix.title || fix.area || '') + ' \u2014 ' + (fix.fix || ''));
      push('');
    }
    if (c.notCertification) { push(c.notCertification); push(''); }
    push('FORMAL STATEMENT'); push('');
    push('This report records the results of an automated security assessment performed by Scripture Armor on the date stated in this report, against the target identified above.');
    if (c.scope) push('Scope. ' + c.scope);
    push('Method and evidence. Findings described as observed were recorded while the subject executed inside a sealed, network-restricted test cell. Findings described as shielded record attempts that the cell\u2019s controls stopped before completion; the attempt and the stop are both matters of record, and the destination was not reached. Findings from the static lane rest on a reading of the subject\u2019s source text; the subject was not executed for those findings.');
    if (c.coverage) push('Coverage. The watched run lasted ' + (Math.round((c.coverage.durationMs || 0) / 100) / 10) + ' seconds. The run ' + (c.coverage.timedOut ? 'reached its time limit before the page settled.' : 'completed within its time limit.') + (c.coverage.requestCapHit ? ' The run also reached its request limit; behavior beyond that limit was not recorded.' : ''));
    push('Reliance. This report speaks only to the target, the run, and the date stated. It is furnished for the internal use of the party that commissioned the assessment. It does not constitute a certification, an audit opinion, a warranty of security, or legal advice, and no statement in it shall be read as a representation that the target is free of vulnerabilities beyond the scope and limits stated in this report.');
    push('');
  }
  const limits = [...(r.limitations || []), ...((r.webTest && r.webTest.limitations) || [])];
  if (limits.length) { push('REVIEW LIMITS'); push(''); for (const limit of limits) push('- ' + limit); push(''); }
  push('This report is the complete deliverable of this assessment. Scripture Armor does not deliver a fix: the dangerous files are named above, with the proof for each, and the correction of those files rests with the party that owns them, unless that party takes the internal purge offered with these findings. Protection placed by Scripture Armor on a device is automatic with installation and permanent; a membership governs the use of Scripture Armor against further products, never the survival of protection already placed.'); push('');
  push('Report written ' + (report.createdAt || '') + ' by Scripture Armor.');
  return lines.join('\n');
}


const native=new URLSearchParams(location.search).get('native')==='1';q('#nativeReviewFile').hidden=!native;q('#reviewUpload').hidden=native;q('#reviewFullTest').hidden=!native;q('#fullTestHint').hidden=!native;
// Only drop-box geometry crosses this channel; paths and commands never do.
if(native&&window.webkit?.messageHandlers?.armorDropGeometry&&q('#reviewDropzone').getBoundingClientRect){
 let pending=false;
 const geometry=()=>{if(pending)return;pending=true;window.requestAnimationFrame(()=>{pending=false;const r=q('#reviewDropzone').getBoundingClientRect();window.webkit.messageHandlers.armorDropGeometry.postMessage({x:r.x,y:r.y,width:r.width,height:r.height});});};
 window.addEventListener('resize',geometry);document.addEventListener('scroll',geometry,true);
 if(window.ResizeObserver)new window.ResizeObserver(geometry).observe(document.body);
 geometry();
}
let repositoryId=null;
window.showRepositoryProgress=job=>{
 q('#repositoryProgress').hidden=!job;if(!job)return;repositoryId=job.id;
 q('#repositoryTitle').textContent=job.title;
 q('#repositoryStatus').textContent=job.state+' · '+job.scanned+' / '+job.totalFiles+' files · '+job.codeLines+' code lines inspected · '+job.findings+' findings · '+job.deferred+' coverage gaps · '+(job.estimateSeconds===null?'Time estimate calculating during inventory.':'Estimated '+job.estimateSeconds+' seconds remaining.');
 q('#repositoryCurrent').textContent=job.currentFile||'Pinning revision and enumerating files…';
 const root=q('#repositoryFindings');if(root.replaceChildren){root.replaceChildren();for(const f of job.recentFindings){const row=document.createElement('li');row.textContent=f.severity.toUpperCase()+' — '+(f.title||f.rule)+' — '+f.file+' — '+(f.detail||'Static risk pattern; not proof of a breach.');root.append(row);}}
};
q('#repositoryPause').onclick=()=>call('/api/review/repository-control',{method:'POST',body:JSON.stringify({action:'pause'})});
q('#repositoryResume').onclick=()=>call('/api/review/repository-control',{method:'POST',body:JSON.stringify({action:'resume'})});
q('#repositoryReport').onclick=()=>{if(repositoryId)window.webkit?.messageHandlers?.armorSaveReport?.postMessage({id:repositoryId,title:q('#repositoryTitle').textContent});};
window.renderDeviceFindings=items=>{
 const root=q('#deviceFindings');if(!root?.replaceChildren)return;root.replaceChildren();
 for(const item of items.slice(0,256)){
  const row=document.createElement('p'),label=document.createElement('span'),button=document.createElement('button');
  label.textContent=item.name+' — review required. ';button.textContent='REVIEW & REMOVE';
  button.disabled=!native;button.onclick=()=>window.webkit?.messageHandlers?.armorDeviceReview?.postMessage({id:item.id});
  row.append(label,button);root.append(row);
 }
};
q('#ejectOriginal').onclick=()=>{if(originalEjectionId&&window.webkit?.messageHandlers?.armorFileEjection)window.webkit.messageHandlers.armorFileEjection.postMessage({id:originalEjectionId});};
// Purge (flagship Part 4): the control runs a dry run first and
// shows purge.mjs's receipt; the live run unlocks only while a
// dry-run receipt exists for this same finding set (same source id
// + findings the showReview below recorded). The live body carries
// purge.mjs's own confirm token. The receipt arrives through
// window.showPurgeReceipt from the shell's armorPurge handler.
let purgeSource=null,purgeDryReceipt=null,purgeResolve=null;
window.showPurgeReceipt=payload=>{if(purgeResolve)purgeResolve(payload);};
function requestPurge(body){
 return new Promise((resolve,reject)=>{
  const timer=setTimeout(()=>{if(purgeResolve){purgeResolve=null;reject(new Error('The app did not answer the purge request in time.'));}},60000);
  purgeResolve=payload=>{clearTimeout(timer);purgeResolve=null;resolve(payload);};
  window.webkit.messageHandlers.armorPurge.postMessage(body);
 });
}
function purgeReceiptText(m){
 if(!m)return 'No purge receipt was returned.';
 const lines=[(m.dryRun?'DRY RUN':'LIVE RUN')+' · action '+m.action+' · '+m.summary.total+' target(s): '+m.summary.purged+' purged · '+m.summary.wouldPurge+' would purge · '+m.summary.refused+' refused · '+m.summary.absent+' already absent'];
 for(const e of m.entries||[])lines.push(e.path+' — '+e.result+(e.reason?' — '+e.reason:''));
 return lines.join('\n');
}
async function runPurge(live){
 if(!purgeSource)return;
 if(reviewBusy||batchBusy){feedback('One review is already running. Please wait.',true);return;}
 if(!native||!window.webkit?.messageHandlers?.armorPurge){feedback('Purging runs inside the Scripture Armor app.',true);return;}
 if(live&&!purgeDryReceipt){feedback('Run the dry run first; the live purge unlocks only for the finding set the dry run receipt covers.',true);return;}
 try{
  const payload=await requestPurge(live?{id:purgeSource.id,findings:purgeSource.findings,dryRun:false,confirm:'PURGE_FLAGGED_FILES',action:'quarantine'}:{id:purgeSource.id,findings:purgeSource.findings,dryRun:true});
  if(!payload||payload.ok!==true)throw new Error((payload&&payload.error)||'The purge request was not accepted.');
  q('#purgeReceipt').textContent=purgeReceiptText(payload.purge);
  if(!live){purgeDryReceipt=payload.purge;q('#purgeLive').hidden=false;}
  // A live receipt is the proof that the requested action actually
  // completed. Keep the panel and receipt visible after success; only
  // retire the one-shot source and live button so the same reviewed
  // object cannot be purged twice from stale UI state.
  else{purgeDryReceipt=null;purgeSource=null;q('#purgeLive').hidden=true;q('#purgePanel').hidden=false;}
 }catch(error){feedback(error.message,true);}
}
q('#purgeDryRun').onclick=()=>runPurge(false);
q('#purgeLive').onclick=()=>runPurge(true);
function showEjection(result){
 stopTermWatch();
 // A refused or failed native run arrives here too — the shell
 // delivers any payload without a review to this function. That is
 // a review failure, not an ejection: resolve any waiting batch
 // job with the payload and put the error in the section's alert
 // box, where it stays until the next run starts.
 if(result&&result.ok===false&&!result.ejection){if(batchJobResolve)batchJobResolve(result);showReviewError(result.error||'The review did not finish.');q('#reviewResult').textContent=result.error||'The review did not finish.';return;}
 originalEjectionId=null;q('#ejectOriginal').hidden=true;q('#reviewResult').textContent=result.ejection?.announcement||result.error||'No removal receipt was returned.';q('#reviewPreviewPanel').hidden=true;}
q('#retainSelected').onclick=()=>{const text=q('#retainText').value;if(native&&text&&text.length<=32768)window.webkit?.messageHandlers?.armorRetainText?.postMessage({text});};
function findingsReportHtml(report) {
  const r = (report && report.review) || {};
  const esc = (v) => String(v == null ? '' : v).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  const paras = (t) => String(t || '').split(/\n+/).map((x) => x.trim()).filter(Boolean).map((x) => '<p>' + esc(x) + '</p>').join('');
  const SEV = { critical: '#e5484d', high: '#f76b15', moderate: '#d9a406', low: '#6cb2f5', info: '#8b8b85', none: '#46a758' };
  const target = (r.complianceReport && r.complianceReport.target) || (report.source && (report.source.repository || report.source.host)) || '';
  let crest = '';
  try { const img = document.querySelector('#reportCrest'); if (img && img.src && img.src.indexOf('data:') === 0) crest = img.src; } catch {}
  const risk = String((r.risk && r.risk.level) || '').toLowerCase();
  const card = (f) => {
    const sev = String(f.severity || 'info').toLowerCase();
    return '<article class="finding" style="--sev:' + (SEV[sev] || SEV.info) + '"><header><span class="sev">' + esc(sev.toUpperCase()) + '</span><h3>' + esc(f.title || f.rule || 'Finding') + '</h3></header>'
      + (f.location ? '<div class="loc">' + esc(f.location) + '</div>' : '')
      + (f.detail ? '<p class="detail">' + esc(f.detail) + '</p>' : '')
      + (f.explanation && f.explanation.text ? '<div class="explain">' + paras(f.explanation.text) + '</div>' : (f.explanation && f.explanation.certainty ? '<p class="knows">' + esc(f.explanation.certainty) + '</p>' : ''))
      + '</article>';
  };
  let h = '';
  h += '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>' + esc(report.title || 'Security Findings Report') + '</title><style>'
    + ':root{--gold:#efbd3f;--ink:#ececea;--mut:#a3a39c;--panel:#101014;--line:#2a2a30}'
    + '*{box-sizing:border-box}body{margin:0;background:#050506;color:var(--ink);font:16px/1.55 -apple-system,"Segoe UI",Helvetica,Arial,sans-serif}'
    + '.wrap{max-width:880px;margin:0 auto;padding:40px 28px 56px}'
    + '.mast{text-align:center;border-bottom:2px solid var(--gold);padding-bottom:22px;margin-bottom:8px}'
    + '.mast img{width:104px;height:104px;object-fit:contain}'
    + '.mast .brand{font-size:30px;letter-spacing:.22em;font-weight:700;margin-top:10px}'
    + '.mast .by{color:var(--gold);letter-spacing:.34em;font-size:12px;text-transform:uppercase;margin-top:4px}'
    + '.mast h1{font-size:21px;font-weight:600;margin:18px 0 2px}'
    + '.meta{color:var(--mut);font-size:13.5px;text-align:center;margin:6px 0 22px}.meta b{color:var(--ink);font-weight:600}'
    + '.risk{text-align:center;font-weight:700;letter-spacing:.14em;padding:10px 14px;border:1px solid var(--rc,#8b8b85);color:var(--rc,#ececea);border-radius:8px;margin:0 0 22px;background:#0b0b0e}'
    + '.panel{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:16px 20px;margin:0 0 22px}'
    + '.panel p{margin:6px 0}.scope{color:var(--mut);font-size:14px}'
    + 'h2{font-size:14px;letter-spacing:.2em;color:var(--gold);text-transform:uppercase;margin:30px 0 12px;border-bottom:1px solid var(--line);padding-bottom:6px}'
    + '.finding{background:var(--panel);border:1px solid var(--line);border-left:5px solid var(--sev);border-radius:8px;padding:14px 18px;margin:0 0 14px}'
    + '.finding header{display:flex;gap:12px;align-items:baseline}.finding h3{font-size:16.5px;margin:0}'
    + '.sev{color:var(--sev);font-weight:700;font-size:12.5px;letter-spacing:.12em}'
    + '.loc{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:13px;color:var(--mut);margin:4px 0 8px;word-break:break-all}'
    + '.detail{margin:4px 0}.explain p{margin:5px 0;color:#d8d8d2}.knows{color:var(--mut);font-size:14.5px}'
    + '.area{border:1px solid var(--line);border-radius:8px;padding:12px 18px;margin:0 0 10px;background:var(--panel)}'
    + '.area header{display:flex;gap:12px;align-items:baseline;flex-wrap:wrap}.area h3{font-size:15.5px;margin:0}'
    + '.chip{font-size:11.5px;font-weight:700;letter-spacing:.1em;padding:2px 9px;border-radius:20px;border:1px solid}'
    + '.chip.fail{color:#ff8589;border-color:#e5484d}.chip.attn{color:#ffd60a;border-color:#d9a406}.chip.ok{color:#7ddba3;border-color:#46a758}'
    + '.area p{margin:6px 0}.controls{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12.5px;color:var(--mut)}'
    + 'ol.fixes{margin:6px 0 0;padding-left:22px}ol.fixes li{margin:7px 0}'
    + '.formal{border:1px solid var(--gold);border-radius:10px;padding:20px 26px;font-family:Georgia,"Times New Roman",serif;background:#0b0b0e}'
    + '.formal h2{border:none;margin-top:0}.formal p{margin:9px 0}'
    + '.cert{border:2px solid var(--gold);border-radius:10px;padding:22px 26px;margin-top:26px;text-align:center;background:#0b0b0e}.cert img{width:64px;height:64px;object-fit:contain}.cert-title{font-size:15px;font-weight:700;letter-spacing:.26em;color:var(--gold);margin:10px 0 8px}.cert p{margin:6px auto;max-width:640px}.cert-meta{color:var(--mut);font-size:13.5px;margin-top:10px}.cert-meta b{color:var(--ink)}'
    + '.limits{color:var(--mut);font-size:14px}.limits li{margin:4px 0}'
    + 'footer{margin-top:34px;border-top:1px solid var(--line);padding-top:14px;color:var(--mut);font-size:13px;text-align:center}'
    + '@media print{body{background:#fff;color:#111}.wrap{max-width:none}.panel,.finding,.area,.formal{background:#fff;border-color:#bbb}.explain p,.detail{color:#111}.loc,.controls,.scope,.meta,.limits,footer{color:#444}.risk{background:#fff}h2{color:#7a5d00}.mast .by{color:#7a5d00}}'
    + '</style></head><body><div class="wrap">';
  h += '<div class="mast">' + '%%CRESTIMG%%' + '<div class="brand">SCRIPTURE ARMOR</div><h1>' + esc(report.title || 'Security Findings Report') + '</h1></div>';
  h += '<div class="meta">' + (target ? 'Target: <b>' + esc(target) + '</b> &nbsp;·&nbsp; ' : '') + 'Report date: <b>' + esc(report.createdAt || '') + '</b></div>';
  if (risk) h += '<div class="risk" style="--rc:' + (SEV[risk] || '#ececea') + '">DANGER RATING: ' + esc(risk.toUpperCase()) + '</div>';
  if (r.announcement || (report.source && report.source.scope) || report.basis) {
    h += '<div class="panel">' + (r.announcement ? '<p>' + esc(r.announcement) + '</p>' : '') + (report.source && report.source.scope ? '<p class="scope">' + esc(report.source.scope) + '</p>' : '') + (report.basis ? '<p class="scope">' + esc(report.basis) + '</p>' : '') + '</div>';
  }
  const web = (r.webTest && r.webTest.findings) || [];
  if (web.length) { h += '<h2>What the page did — watched while it ran inside the sealed test cell</h2>' + web.map(card).join(''); }
  const stat = r.findings || [];
  if (stat.length) { h += '<h2>What the page source shows — read as text, not run</h2>' + stat.map(card).join(''); }
  if (!web.length && !stat.length) h += '<div class="panel"><p>No findings.</p></div>';
  const c = r.complianceReport;
  if (c) {
    h += '<h2>Compliance view — highest-level baseline ' + esc((c.baseline && c.baseline.version) || '') + '</h2>';
    if (c.baseline && c.baseline.frameworks && c.baseline.frameworks.length) h += '<p class="scope">Standards mapped: ' + esc(c.baseline.frameworks.join('; ')) + '.</p>';
    if (c.overall && c.overall.plainEnglish) h += '<div class="panel"><p>' + esc(c.overall.plainEnglish) + '</p></div>';
    for (const section of c.sections || []) {
      const chip = section.status === 'fails-baseline' ? '<span class="chip fail">FAILS THE BASELINE</span>' : section.status === 'needs-attention' ? '<span class="chip attn">NEEDS ATTENTION</span>' : '<span class="chip ok">NO ISSUE SEEN IN THIS RUN</span>';
      h += '<div class="area"><header><h3>' + esc(section.title || section.area || '') + '</h3>' + chip + '</header>' + (section.plainEnglish ? '<p>' + esc(section.plainEnglish) + '</p>' : '') + (section.controls && section.controls.length ? '<div class="controls">Mapped controls: ' + esc(section.controls.join('; ')) + '.</div>' : '') + '</div>';
    }
    if ((c.remediation || []).length) h += '<h2>Fixes, in the order to do them</h2><ol class="fixes">' + c.remediation.map((fix) => '<li><b>' + esc(fix.title || fix.area || '') + '</b> — ' + esc(fix.fix || '') + '</li>').join('') + '</ol>';
    if (c.notCertification) h += '<p class="scope">' + esc(c.notCertification) + '</p>';
    h += '<div class="formal"><h2>Formal statement</h2>'
      + '<p>This report records the results of an automated security assessment performed by Scripture Armor on the date stated in this report, against the target identified above.</p>'
      + (c.scope ? '<p><strong>Scope.</strong> ' + esc(c.scope) + '</p>' : '')
      + '<p><strong>Method and evidence.</strong> Findings described as observed were recorded while the subject executed inside a sealed, network-restricted test cell. Findings described as shielded record attempts that the cell\u2019s controls stopped before completion; the attempt and the stop are both matters of record, and the destination was not reached. Findings from the static lane rest on a reading of the subject\u2019s source text; the subject was not executed for those findings.</p>'
      + (c.coverage ? '<p><strong>Coverage.</strong> The watched run lasted ' + (Math.round((c.coverage.durationMs || 0) / 100) / 10) + ' seconds. The run ' + (c.coverage.timedOut ? 'reached its time limit before the page settled.' : 'completed within its time limit.') + (c.coverage.requestCapHit ? ' The run also reached its request limit; behavior beyond that limit was not recorded.' : '') + '</p>' : '')
      + '<p><strong>Reliance.</strong> This report speaks only to the target, the run, and the date stated. It is furnished for the internal use of the party that commissioned the assessment. It does not constitute a certification, an audit opinion, a warranty of security, or legal advice, and no statement in it shall be read as a representation that the target is free of vulnerabilities beyond the scope and limits stated in this report.</p></div>';
  }
  const limits = [...(r.limitations || []), ...((r.webTest && r.webTest.limitations) || [])];
  if (limits.length) h += '<h2>Review limits</h2><ul class="limits">' + limits.map((l) => '<li>' + esc(l) + '</li>').join('') + '</ul>';
  let certId = '';
  try { let hash = 0xcbf29ce484222325n; const seed = (report.title || '') + '|' + (report.createdAt || '') + '|' + target; for (let i = 0; i < seed.length; i++) { hash ^= BigInt(seed.charCodeAt(i)); hash = (hash * 0x100000001b3n) & 0xffffffffffffffffn; } certId = 'SA-' + hash.toString(16).toUpperCase().padStart(16, '0'); } catch {}
  const frameworks = (c && c.baseline && c.baseline.frameworks) || [];
  h += '<div class="cert">' + (crest ? '<img alt="Scripture Armor crest" src="' + crest + '">' : '')
    + '<div class="cert-title">CERTIFICATE OF ASSESSMENT</div>'
    + '<p>This certificate attests that the assessment recorded in this report was performed by Scripture Armor, and that this report was issued from that assessment\u2019s recorded findings.'
    + (frameworks.length ? ' The methods applied are mapped to the following standards: ' + esc(frameworks.join('; ')) + '.' : '')
    + ' This certificate attests the assessment and this report; it does not certify that the assessed target complies with any standard.</p>'
    + '<div class="cert-meta">' + (target ? 'Target: <b>' + esc(target) + '</b> &nbsp;·&nbsp; ' : '') + 'Date: <b>' + esc(report.createdAt || '') + '</b>' + (certId ? ' &nbsp;·&nbsp; Certificate ID: <b>' + certId + '</b>' : '') + '</div></div>';
  h += '<div class="formal"><p>This report is the complete deliverable of this assessment. Scripture Armor does not deliver a fix: the dangerous files are named above, with the proof for each, and the correction of those files rests with the party that owns them, unless that party takes the internal purge offered with these findings. Protection placed by Scripture Armor on a device is automatic with installation and permanent; a membership governs the use of Scripture Armor against further products, never the survival of protection already placed.</p></div>';
  h += '<footer>Report written ' + esc(report.createdAt || '') + ' by Scripture Armor.</footer></div></body></html>';
  const crestImg = crest ? '<img alt="Scripture Armor crest" src="' + crest + '">' : '';
  const fitted = h.replace('%%CRESTIMG%%', crestImg);
  return new TextEncoder().encode(fitted).length > 500000 ? h.replace('%%CRESTIMG%%', '') : fitted;
}
function exportFindingReport(){
 if(!findingReport)return;
 const title=findingReport.title,text=findingsReportHtml(findingReport);
 if(window.webkit?.messageHandlers?.armorSaveFindingReport){
  window.webkit.messageHandlers.armorSaveFindingReport.postMessage({title,text});
  return;
 }
 // Non-native fallback (browser/dev): force a file download; never render the report as the page.
 const a=document.createElement('a');
 a.href=URL.createObjectURL(new Blob([text],{type:'text/html;charset=utf-8'}));
 a.download=String(title||'security-findings').replace(/[^A-Za-z0-9._ -]/g,'-').slice(0,120)+'.html';
 a.rel='noopener';a.click();
 setTimeout(()=>URL.revokeObjectURL(a.href),2000);
}
function syncRunExportButton(){
 const btn=q('#runExportReport');
 if(!btn)return;
 btn.disabled=!findingReport;
}
q('#downloadFindingReport').onclick=()=>exportFindingReport();
const runExport=q('#runExportReport');
if(runExport)runExport.onclick=()=>exportFindingReport();
syncRunExportButton();
function showReview(result){
 if(batchJobResolve)batchJobResolve(result);
 stopTermWatch();
 if(!result||result.ok===false||!result.review){showReviewError((result&&result.error)||'The review did not finish.');return;}
 const r=result.review;q('#retainScope').textContent=result.sourceEjectionId?'Skip retention if you want to remove the reviewed original without keeping notes. Removal still requires native confirmation.':'This review has no authorized local-original removal receipt. It does not remove a remote webpage or repository.';
 const title=(result.source?.repository||result.source?.host||r.format||'File')+' — Security Findings Report';
 findingReport={schema:'scripture-armor.review-report/1',title,createdAt:new Date().toISOString(),basis:r.webTest?'Observed behavior in a sealed test cell, plus static evidence. Observed behavior is recorded fact; neither half is proof of a breach or infection.':'Static evidence; not proof of a breach or infection.',source:result.source||null,review:r};
 q('#findingReportPanel').hidden=false;q('#findingReportTitle').textContent=title;
 syncRunExportButton(); const list=q('#findingList');if(list.replaceChildren){list.replaceChildren();const addFinding=f=>{const box=document.createElement('article');box.className='finding-box sev-'+(f.severity||'info');const head=document.createElement('div');head.className='finding-head';const chip=document.createElement('span');chip.className='sev-chip';chip.textContent=(f.severity||'info').toUpperCase();const t=document.createElement('span');t.className='finding-title';t.textContent=f.title||f.rule||'Finding';head.append(chip,t);box.append(head);const loc=document.createElement('div');loc.className='finding-loc';loc.textContent=f.location||'Location unavailable';box.append(loc);const d=document.createElement('p');d.className='finding-detail';d.textContent=f.detail||'Potential risk pattern; not proof of execution.';box.append(d);if(f.excerpt){const e=document.createElement('p');e.className='finding-knows';e.textContent='Evidence: '+f.excerpt;box.append(e);}if(f.explanation?.certainty){const k=document.createElement('p');k.className='finding-knows';k.textContent=f.explanation.certainty;box.append(k);}list.append(box);};for(const f of (r.findings||[]).filter(f=>f.severity!=='info'))addFinding(f);for(const f of (r.webTest?.findings||[]))addFinding(f);const offer=document.createElement('p');offer.className='finding-knows';offer.textContent='Want these files gone instead of fixing them yourself? Scripture Armor offers an internal purge of the files named above — the report stays yours either way. Run Armor on a device and the protection is automatic and permanent; membership is what lets you aim it at the next product.';list.append(offer);}
 const cp=r.complianceReport;const panel=q('#compliancePanel');panel.hidden=!cp;
 if(cp){q('#complianceTitle').textContent='COMPLIANCE VIEW — HIGHEST-LEVEL BASELINE '+cp.baseline.version;q('#complianceOverall').textContent=cp.overall?.plainEnglish||'';const areas=q('#complianceAreas');if(areas.replaceChildren){areas.replaceChildren();for(const s of (cp.sections||[])){const row=document.createElement('div');row.className='area-row';const head=document.createElement('div');head.className='area-head';const at=document.createElement('span');at.className='finding-title';at.textContent=s.title;const st=document.createElement('span');st.className='area-status '+(s.status==='fails-baseline'?'st-fail':s.status==='needs-attention'?'st-attn':'st-ok');st.textContent=s.status==='fails-baseline'?'FAILS THE BASELINE':s.status==='needs-attention'?'NEEDS ATTENTION':'NO ISSUE SEEN IN THIS RUN';head.append(at,st);row.append(head);const tx=document.createElement('p');tx.className='area-text';tx.textContent=s.plainEnglish||'';row.append(tx);areas.append(row);}}
 const fixes=q('#complianceFixes');if(fixes.replaceChildren){fixes.replaceChildren();for(const fix of (cp.remediation||[])){const li=document.createElement('li');li.textContent=fix.title+' — '+fix.fix;fixes.append(li);}}q('#complianceFixTitle').hidden=!(cp.remediation||[]).length;q('#complianceNote').textContent=cp.notCertification||'';}
q('#retainPanel').hidden=!r.retention||!native;q('#retainText').value=r.retention?.text||'';q('#retainNotice').textContent=r.retention?.notice||'';originalEjectionId=result.sourceEjectionId||null;q('#ejectOriginal').hidden=!originalEjectionId;
purgeSource=result.purgeSourceId?{id:result.purgeSourceId,findings:r.findings||[]}:null;purgeDryReceipt=null;q('#purgeLive').hidden=true;q('#purgeReceipt').textContent='';q('#purgePanel').hidden=!purgeSource;
 q('#reviewResult').textContent=r.announcement||'Review finished with limitations. See the details.';
 q('#reviewResult').style.color=r.disposition==='ejected'?'#ff9b8b':'#f7d878';
 q('#reviewDetails').textContent=JSON.stringify({review:r,source:result.source||null},null,2);
 q('#reviewPreviewPanel').hidden=!r.preview;
 q('#reviewPreview').textContent=r.preview?.text||'';
 q('#reviewPreviewNotice').textContent=r.preview?(r.preview.notice+(r.preview.truncated?' Preview truncated.':'')):'';
 const source=result.source;
 q('#reviewScope').textContent=(source?source.scope+(source.commit?' Revision: '+source.commit+'.':'')+(source.files?' '+source.files.length+' inventory entries shown.':''):'')+(result.headroom==='low'?' Resource headroom is low on this device; this ran at your request.':'');
}
function runControls(){
 const headers=(q('#reviewHeaders')&&q('#reviewHeaders').value||'').trim();
 const userAgent=(q('#reviewUserAgent')&&q('#reviewUserAgent').value||'').trim();
 const rpsRaw=(q('#reviewRps')&&q('#reviewRps').value||'').trim();
 const hostsRaw=(q('#reviewScopeHosts')&&q('#reviewScopeHosts').value||'').trim();
 const payload={};
 if(headers)payload.headers=headers;
 if(userAgent)payload.userAgent=userAgent;
 if(rpsRaw)payload.rps=Number(rpsRaw);
 if(hostsRaw)payload.scope={hosts:hostsRaw.split(',').map(s=>s.trim()).filter(Boolean)};
 return payload;
}
function runPayload(url){return {url,...runControls()};}
async function reviewIntake(file,url){
 if(reviewBusy){feedback('One review is already running. Please wait.',true);return;}
 if(file&&(!file.size||file.size>16*1024*1024)){feedback('Choose a nonempty file up to 16 MiB.',true);return;}
 if(!file&&(!url||url.length>4096||!/^https:\/\//i.test(url))){feedback('Drop a file or paste one public HTTPS link.',true);return;}
 originalEjectionId=null;q('#ejectOriginal').hidden=true;purgeSource=null;purgeDryReceipt=null;q('#purgePanel').hidden=true;clearReviewError();reviewBusy=true;q('#reviewUpload').disabled=true;q('#reviewOpenLink').disabled=true;
 q('#reviewPreviewPanel').hidden=true;q('#compliancePanel').hidden=true;q('#reviewPreview').textContent='';q('#reviewScope').textContent='';
 q('#reviewResult').textContent='Preparing a fresh isolated review workspace…';
 try{
  const result=file?await call('/api/review/upload',{method:'POST',headers:{'content-type':'application/octet-stream','x-armor-filename':encodeURIComponent(file.name)},body:file}):await call('/api/review/link',{method:'POST',body:JSON.stringify(runPayload(url))});
  if(result.repositoryJob){window.showRepositoryProgress(result.repositoryJob);q('#reviewResult').textContent='Whole-repository inspection started. Findings are advisory; the device admin decides what to admit or remove.';}else showReview(result);q('#reviewFile').value='';q('#reviewLink').value='';await refresh();
 }catch(error){q('#reviewResult').textContent=error.message;showReviewError(error.message);}
 finally{reviewBusy=false;q('#reviewUpload').disabled=false;q('#reviewOpenLink').disabled=false;}
}
q('#coliseumFileReview').ontoggle=async()=>{
 if(!q('#coliseumFileReview').open||q('#coliseumProfile').options.length>1)return;
 try{const result=await call('/api/review/coliseum-profiles');
  for(const profile of result.profiles){const option=document.createElement('option');option.value=profile.id;option.textContent=profile.displayName+' ('+profile.id+')';q('#coliseumProfile').append(option);}
 }catch(error){q('#coliseumScanResult').textContent=error.message;}
};
q('#coliseumScan').onclick=async()=>{
 const file=q('#coliseumFile').files?.[0],profileId=q('#coliseumProfile').value,out=q('#coliseumScanResult');
 if(!file||!profileId){out.textContent='Select a local file and defensive profile.';return;}
 q('#coliseumScan').disabled=true;out.textContent='Scanning inside the sealed box…';
 try{
  const {coliseum:r}=await call('/api/review/upload',{method:'POST',headers:{'content-type':'application/octet-stream','x-armor-filename':encodeURIComponent(file.name),'x-armor-coliseum-profile':profileId},body:file});
  out.textContent=[r.complete?'Scan complete.':'Scan incomplete: '+(r.reason||'no complete receipt'),...(r.findings||[]).map(x=>x.detail)].join('\n');
 }catch(error){out.textContent=error.message;}finally{q('#coliseumScan').disabled=false;}
};
q('#reviewUpload').onclick=()=>q('#reviewFile').click();
q('#reviewFile').onchange=()=>{const file=q('#reviewFile').files?.[0];if(file)return reviewIntake(file);};
q('#reviewFullTest').onclick=()=>{const value=q('#reviewLink').value.trim();if(reviewBusy||batchBusy){feedback('One review is already running. Please wait.',true);return;}const links=value.match(/https?:\/\/[^\s]+/gi)||[];if(links.length>1)return startBatch({text:value});if(!value||value.length>4096||!/^https:\/\//i.test(value)){feedback('Paste one public HTTPS link to run the full web test.',true);return;}if(!window.confirm('Confirm manual intake and run the sealed web test?')){feedback('Full web test cancelled.',true);return;}clearReviewError();startTermWatch();q('#reviewResult').textContent='Running the full web test — the page is being loaded and watched inside the sealed cell…';window.webkit?.messageHandlers?.armorWebTest?.postMessage(runPayload(value));};
async function scanLinkFromBar(){
 const value=q('#reviewLink').value.trim();
 const links=value.match(/https?:\/\/[^\s]+/gi)||[];
 if(links.length>1)return startBatch({text:value});
 await reviewIntake(null,value);
 // Bar submit is unconfirmed intake: it may run the static link
 // review, but it never auto-starts the full web test or the
 // arsenal pass. Those require the explicit FULL WEB TEST confirm.
}
q('#reviewOpenLink').onclick=()=>scanLinkFromBar();
q('#reviewLink').onkeydown=event=>{if(event.key==='Enter'){event.preventDefault();scanLinkFromBar();}};
document.addEventListener('dragover',event=>{event.preventDefault();if(event.dataTransfer)event.dataTransfer.dropEffect='copy';});
document.addEventListener('drop',event=>{
 event.preventDefault();event.stopPropagation();
 const data=event.dataTransfer;if(!data)return;
 const files=[...data.files];
 if(files.length){if(files.length!==1){feedback('Drop one file at a time.',true);return;}const file=files[0];if(native&&window.webkit?.messageHandlers?.armorBatchIntake&&(/text\//i.test(file.type||'')||/\.(?:txt|md|csv|list|urls)$/i.test(file.name))){file.text().then(text=>startBatch({fileText:text,fileName:file.name},file)).catch(()=>reviewIntake(file));return;}return reviewIntake(file);}
 const uri=data.getData('text/uri-list').split(/\r?\n/).find(line=>line.trim()&&!line.startsWith('#'))||data.getData('text/plain').trim();
 return reviewIntake(null,uri?.trim());
});

window.showReview=showReview;window.showEjection=showEjection;
return {reviewIntake,showReview,showEjection};
}
export const REVIEW_INTAKE_SCRIPT='('+attachReviewControls.toString()+')({q,call,feedback,refresh,document,window,location});';
