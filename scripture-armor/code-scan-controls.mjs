// The "Read code for flaws" panel: server side (createCodeScanController) and
// page side (markup + script). Every decision is a button.
import fs from 'node:fs';
import path from 'node:path';
import { runCodeScan, folderSource, toolName } from './code-scan-loop.mjs';
import { liveSource } from './live-source.mjs';
import { urlAllowed, readProgram, confirmProgram, buildReports, confirmReport, renderReport } from './bounty.mjs';
import { emitFindingReports } from './finding-reports.mjs';

const text = (v, max) => (typeof v === 'string' ? v.slice(0, max).trim() : '');

export function createCodeScanController({ identityDir, feed = () => {}, exclusive = (f) => f(), scan = runCodeScan, live = liveSource, folder = folderSource }) {
  const file = path.join(identityDir, 'bug-reports.json');
  let program = null, username = '', result = null, reports = [], findingIndex = null, progress = null, state = 'idle', error = null, stopper = null, running = null;
  const findingsDir = path.join(identityDir, 'findings');
  try { const s = JSON.parse(fs.readFileSync(file, 'utf8')); ({ program = null, username = '', result = null, reports = [], findingIndex = null } = s); if (result) state = 'finished'; } catch { /* nothing saved yet */ }
  const save = () => { fs.mkdirSync(identityDir, { recursive: true, mode: 0o700 }); const t = `${file}.${process.pid}.tmp`; fs.writeFileSync(t, JSON.stringify({ program, username, result, reports, findingIndex }), { mode: 0o600 }); fs.renameSync(t, file); };
  const view = (r) => ({ ...r, text: renderReport(r) });
  const publicState = () => ({ state, error, progress, program: program && { name: program.name, confirmed: program.confirmed }, summary: result?.summary ?? null, reports: reports.length, findingReports: findingIndex?.count ?? 0 });

  async function start(input) {
    if (state === 'running') throw new Error('A code scan is already running.');
    const minutes = Math.min(720, Math.max(1, Number(input.minutes) || 15)), cleanPasses = Math.min(10, Math.max(1, Number(input.cleanPasses) || 2));
    const url = text(input.url, 4096), dir = text(input.folder, 4096);
    if (!url === !dir) throw new Error('Choose one: a folder or a live address.');
    const source = dir ? folder(dir, { identityDir }) : null; // refuse a bad folder before anything starts
    if (url && !program?.confirmed) throw new Error('Read and confirm the program’s rules before scanning a live address.');
    if (url && !/^https:\/\/[^/\s]+/i.test(url)) throw new Error('Enter the full address, starting with https://');
    if (url && !urlAllowed(program, url)) throw new Error('That address is not in the program’s scope.');
    const label = dir ? path.basename(dir) : new URL(url).hostname;
    stopper = new AbortController(); state = 'running'; error = null; progress = { setting: url ? 'reading the live site' : 'starting' }; result = null; reports = [];
    feed('code-scan', `Reading code for flaws: ${label}. Read-only, up to ${minutes} minutes.`);
    running = exclusive(async () => {
      const src = source || await live({ url, program, username, signal: stopper.signal, onProgress: (p) => { progress = { setting: 'reading the live site', filesRead: p.fetched }; } });
      return scan({ source: src, minutes, cleanPasses, signal: stopper.signal, onProgress: (p) => { progress = p; } });
    }).then((r) => {
      result = r; reports = buildReports(r, program || confirmProgram(readProgram('', { name: 'No program' })), { username });
      try { findingIndex = emitFindingReports(r, findingsDir, { target: r.target?.label, sourceLabel: 'code-scan' }).index; } catch { findingIndex = null; }
      state = 'finished'; save(); feed('code-scan', r.summary);
    }).catch((e) => { state = 'failed'; error = e.message; feed('code-scan', `Code scan did not finish: ${e.message}`); });
  }

  async function act(input) {
    switch (input?.action) {
      case 'start': await start(input); break;
      case 'stop': stopper?.abort(); break;
      case 'rules': {
        const page = text(input.text, 500000); if (page.length < 20) throw new Error('Paste the program page text first.');
        program = readProgram(page, { name: text(input.name, 120) || 'Program' }); username = text(input.username, 60).replace(/[^\w.-]/g, ''); save(); return { program };
      }
      case 'confirm-rules': if (!program) throw new Error('Read the rules first.'); program = confirmProgram(program); if (result) reports = buildReports(result, program, { username }); save(); return { program };
      case 'clear-rules': program = null; save(); break;
      case 'state': return { codeScan: publicState() };
      case 'results': return { result, program, reports: reports.map(view), findingIndex, findingsDir: findingIndex ? findingsDir : null };
      case 'export-findings': {
        if (!result) throw new Error('Run a code scan first.');
        findingIndex = emitFindingReports(result, findingsDir, { target: result.target?.label, sourceLabel: 'code-scan' }).index;
        save();
        return { findingIndex, findingsDir };
      }
      case 'prove': {
        const i = reports.findIndex((r) => r.id === input.id); if (i < 0) throw new Error('That report no longer exists.');
        if (!program?.confirmed) throw new Error('Confirm the program’s rules first.');
        const p = input.proof || {};
        reports[i] = confirmReport(reports[i], { reproduced: p.reproduced === true, understood: p.understood === true, asset: text(p.asset, 300), endpoint: text(p.endpoint, 2000), steps: text(p.steps, 20000).split('\n'), observed: text(p.observed, 20000), impact: text(p.impact, 10000), testIp: text(p.testIp, 60) }, program);
        save(); return { report: view(reports[i]) };
      }
      default: throw new Error('Unknown action.');
    }
    return {};
  }
  return { act, state: publicState, settled: () => running };
}

// What each tool looks for, so the owner can check it: written with the checks, shown as it is.
const own = (f) => JSON.parse(fs.readFileSync(new URL(f, import.meta.url), 'utf8')), LOOKS_FOR = own('./tools/ronin/tool-flaws/looks-for.json');
const esc = (t) => String(t).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
const TOOL_ROWS = own('./tool-registry.json').tools.map((t) => [toolName(t).replace(' (Ronin)', ''), LOOKS_FOR[t.id]]).sort(([a], [b]) => a.localeCompare(b, 'en')).map(([name, text]) => `<li><b>${esc(name)}</b> ${esc(text)}</li>`).join('');

export const CODE_SCAN_MARKUP = `<section class="sandbox-intake code-scan" aria-label="Read code for flaws" data-swaps><h3>READ CODE FOR FLAWS</h3><style>.code-scan label{display:block;margin:10px 0 4px}.code-scan input:not([type=checkbox]),.code-scan textarea{display:block;width:100%;box-sizing:border-box;margin-top:4px}.code-scan .cs-row{display:flex;flex-wrap:wrap;gap:14px;align-items:end}.code-scan .cs-row label{margin:0}.code-scan summary{cursor:pointer}.code-scan #csReports{display:flex;flex-direction:column;gap:8px;margin-top:12px}.code-scan button{margin-top:10px}.code-scan .cs-row button{margin-top:0}.code-scan #csTools{list-style:none;margin:12px 0 0;padding:0;max-height:60vh;overflow:auto}.code-scan #csTools li{padding:7px 0;border-top:1px solid var(--line)}.code-scan #csTools li[hidden]{display:none}</style>
<p class="review-link-hint">Every tool reads the code again and again until nothing new turns up. It only reads: nothing is attacked, changed or run.</p>
<div class="armor-box" data-swap="SCAN"><label for="csFolder">Code folder</label> <a id="csPick" class="review-choose" href="scripture-armor://choose-code-folder" hidden>CHOOSE A FOLDER</a><input id="csFolder" type="text" placeholder="Choose a folder, or enter its full path" spellcheck="false" autocomplete="off"><label for="csUrl">or a live address in your program’s scope</label><input id="csUrl" type="url" placeholder="https://" spellcheck="false" autocomplete="off"></div>
<details class="armor-box" id="csRules" data-swap="RULES" open><summary>Bug bounty program rules</summary><p class="review-link-hint">Paste the whole program page. Armor picks out the scope, speed limit, required headers and what is not eligible. Needed for live addresses and reports.</p><label>Program name<input id="csName" type="text" maxlength="120"></label><label>Your researcher name<input id="csUser" type="text" maxlength="60" autocomplete="off"></label><label>Program page<textarea id="csText" rows="6" spellcheck="false"></textarea></label><button type="button" id="csRead">READ THE RULES</button><div id="csProgram"></div><button type="button" id="csConfirm" hidden>THESE RULES ARE RIGHT</button></details>
<div class="armor-box cs-row" data-swap="SCAN"><label>Time limit <select id="csMinutes"><option value="5">5 minutes</option><option value="15" selected>15 minutes</option><option value="60">1 hour</option><option value="240">4 hours</option></select></label> <label>Stop after <select id="csClean"><option value="1">1 clean pass</option><option value="2" selected>2 clean passes</option><option value="3">3 clean passes</option><option value="5">5 clean passes</option></select></label> <button type="button" id="csStart">START READING</button> <button type="button" id="csStop" hidden>STOP</button></div>
<p id="csStatus" class="armor-box verdict-box" role="status" aria-live="polite">No code scan yet.</p><p id="csError" class="review-error" role="alert" hidden></p><div id="csCoverage" class="box-note" data-swap="REPORTS"></div><div id="csReports" data-swap="REPORTS"></div>
<div class="armor-box" data-swap="TOOLS"><p class="review-link-hint">What each tool looks for. All of them are Ronin’s own, most are named after a well-known security tool, and none of them attacks anything.</p><label for="csFind">Find a tool</label><input id="csFind" type="search" placeholder="A name, or a kind of flaw" spellcheck="false" autocomplete="off"><ul id="csTools">${TOOL_ROWS}</ul></div></section>`;

export function attachCodeScan({ q, call, document, navigator, location }) {
  const post = (body) => call('/api/code-scan', { method: 'POST', body: JSON.stringify(body) });
  const el = (tag, txt, cls) => { const e = document.createElement(tag); if (txt != null) e.textContent = txt; if (cls) e.className = cls; return e; };
  const fail = (e) => { q('#csError').textContent = e ? e.message : ''; q('#csError').hidden = !e; };
  const go = (f) => async () => { fail(null); try { await f(); } catch (e) { fail(e); } };
  const params = new URLSearchParams(location.search);
  q('#csPick').hidden = params.get('native') !== '1';
  q('#csFind').oninput = () => { const find = q('#csFind').value.trim().toLowerCase(); for (const row of q('#csTools').children) row.hidden = !row.textContent.toLowerCase().includes(find); };
  if (params.get('codeFolder')) { q('#csFolder').value = params.get('codeFolder'); document.querySelector('.pane-btn[data-pane="code"]')?.click(); }
  let last = null;

  function paintProgram(p) {
    const box = q('#csProgram'); box.replaceChildren(); q('#csConfirm').hidden = !p || p.confirmed; if (!p) return;
    const row = (k, v) => { const l = el('p'); l.append(el('b', k + ': '), el('span', v)); box.append(l); };
    row('In scope', p.inScope.join(', ') || 'nothing found'); row('Out of scope', p.outOfScope.join(', ') || 'nothing found');
    row('Speed limit', p.maxPerSecond ? `${p.maxPerSecond} per second` : 'not stated, using 1 per second'); row('Automated tools', p.automation);
    row('Sent with each request', [p.userAgent, ...Object.entries(p.headers).map(([k, v]) => `${k}: ${v}`)].filter(Boolean).join(' · ') || 'nothing required');
    row('Not eligible', p.excluded.join(', ') || 'nothing recognised'); for (const u of p.unsure) box.append(el('p', 'Check: ' + u, 'review-error'));
    if (p.confirmed) box.append(el('p', 'You confirmed these rules.'));
  }
  function reportCard(r) {
    const card = el('details', null, 'finding-box sev-' + (r.score >= 9 ? 'critical' : r.score >= 7 ? 'high' : 'moderate')), head = el('summary');
    head.append(el('b', r.title), el('span', r.status === 'ready' ? ' · READY TO SUBMIT' : r.status === 'blocked' ? ' · NOT ELIGIBLE' : ' · NEEDS YOUR PROOF')); card.append(head);
    for (const b of [...r.blocked, ...r.warnings]) card.append(el('p', b, 'finding-knows'));
    card.append(el('p', r.locations.join('  '), 'finding-loc'), el('p', r.detail, 'finding-detail'), el('p', r.how, 'finding-detail')); if (r.foundBy?.length) card.append(el('p', 'Found by ' + r.foundBy.join(', '), 'finding-knows'));
    const pre = el('pre', r.text); pre.style.whiteSpace = 'pre-wrap'; const full = el('details'); full.append(el('summary', 'Full report'), pre); card.append(full);
    if (r.status === 'ready') { const c = el('button', 'COPY REPORT'); c.type = 'button'; c.onclick = go(async () => { await navigator.clipboard.writeText(r.text); c.textContent = 'COPIED'; }); card.append(c); }
    if (r.status === 'needs-proof') {
      const form = el('details'); form.append(el('summary', 'I checked this one'));
      const field = (label, area, hint) => { const l = el('label', label), i = el(area ? 'textarea' : 'input'); if (area) i.rows = 3; i.placeholder = hint; l.append(i); form.append(l); return i; };
      const tick = (label) => { const l = el('label'), i = el('input'); i.type = 'checkbox'; l.append(i, el('span', ' ' + label)); form.append(l); return i; };
      const asset = field('Asset', false, 'shop.example.com'), endpoint = field('Exact address or component', false, 'https://'), steps = field('Your steps, one per line', true, 'Use only your own test accounts'), observed = field('What you saw', true, 'What proves the bug is real'), impact = field('What someone could really do', true, ''), testIp = field('IP address you tested from (if the program asks)', false, '');
      const did = tick('I reproduced this myself, inside the rules.'), know = tick('I understand it and can answer questions about it.');
      const b = el('button', 'MARK READY'); b.type = 'button';
      b.onclick = go(async () => { await post({ action: 'prove', id: r.id, proof: { reproduced: did.checked, understood: know.checked, asset: asset.value, endpoint: endpoint.value, steps: steps.value, observed: observed.value, impact: impact.value, testIp: testIp.value } }); await results(); });
      form.append(b); card.append(form);
    }
    return card;
  }
  async function results() {
    const d = await post({ action: 'results' }); paintProgram(d.program);
    const root = q('#csReports'), cov = q('#csCoverage'); root.replaceChildren(); cov.replaceChildren(); if (!d.result) return;
    const c = d.result.coverage, add = (t) => cov.append(el('p', t));
    add(`Files read: ${c.files.read} of ${c.files.total}. Tools run: ${c.tools.ran} of ${c.tools.registered}, ${c.tools.traceOnly ? `${c.tools.canFindFlaws} of them looking for flaws` : 'each looking for its own kind of flaw'}.`);
    for (const t of c.tools.skipped) add(`Not run: ${t.name}. ${t.reason}`);
    if (c.files.notRead.length) add('Not read: ' + c.files.notRead.slice(0, 20).map((f) => `${f.file} (${f.reason})`).join('; '));
    if (c.files.skipped.length) add('Skipped: ' + c.files.skipped.slice(0, 20).map((f) => `${f.file} (${f.reason})`).join('; '));
    add('Not checked: ' + c.notChecked.join(' '));
    const order = { ready: 0, 'needs-proof': 1, blocked: 2 };
    for (const r of [...d.reports].sort((a, b) => order[a.status] - order[b.status] || b.score - a.score).slice(0, 300)) root.append(reportCard(r));
  }
  function paint(s) {
    if (!s) return; const run = s.state === 'running', p = s.progress || {};
    q('#csStart').hidden = run; q('#csStop').hidden = !run;
    q('#csStatus').textContent = run ? `Pass ${p.pass || 1}, ${p.setting}. ${p.filesRead || 0}${p.filesTotal ? ' of ' + p.filesTotal : ''} files read, ${p.findings || 0} possible flaws, ${p.cleanPasses || 0} of ${p.cleanTarget || '?'} clean passes.` : s.state === 'failed' ? 'The scan did not finish. ' + s.error : s.summary || 'No code scan yet.';
    if (s.state !== last) { last = s.state; if (!run && s.state !== 'idle' || s.program) results().catch(fail); }
  }
  let watching = null;
  const watch = () => { if (watching) return; watching = setInterval(async () => { try { const s = (await post({ action: 'state' })).codeScan; paint(s); if (s.state !== 'running') { clearInterval(watching); watching = null; } } catch (e) { fail(e); } }, 1500); };
  q('#csRead').onclick = go(async () => paintProgram((await post({ action: 'rules', text: q('#csText').value, name: q('#csName').value, username: q('#csUser').value })).program));
  q('#csConfirm').onclick = go(async () => { paintProgram((await post({ action: 'confirm-rules' })).program); await results(); });
  q('#csStart').onclick = go(async () => { const url = q('#csUrl').value.trim(); await post({ action: 'start', url, folder: url ? '' : q('#csFolder').value.trim(), minutes: Number(q('#csMinutes').value), cleanPasses: Number(q('#csClean').value) }); paint({ state: 'running', progress: { setting: 'starting' } }); watch(); });
  q('#csStop').onclick = go(() => post({ action: 'stop' }));
  return { paint: (s) => { paint(s); if (s?.state === 'running') watch(); } };
}
export const CODE_SCAN_SCRIPT = `const codeScan=(${attachCodeScan.toString()})({q,call,document,navigator,location});`;
