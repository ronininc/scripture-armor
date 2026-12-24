// The SEALED page: sealed files in the Armor hand, decoys, and call-home alerts.
// Everything shown is written with textContent. The local side is canary-home.mjs.
export const SEALED_MARKUP = `<section class="panel sealed-page" data-swaps><style>
.sealed-page .hand{font:22px/1.5 'Armor Sealed Hand',serif;color:var(--gold-text);overflow-wrap:anywhere;margin:8px 0}
.sealed-page #seText{max-height:42vh;overflow-y:auto;border:1px solid var(--line);background:var(--panel-deep);padding:12px 14px}
.sealed-page .face{font-size:28px;color:var(--danger-bright)}
.sealed-page .se-row{border-top:1px solid var(--line);padding:10px 0;display:flex;gap:6px 14px;align-items:center;flex-wrap:wrap}
.sealed-page .se-row>b{flex:1 1 220px;overflow-wrap:anywhere}.sealed-page .se-row .hand{flex:1 1 100%;margin:0}
.sealed-page .se-list{max-height:46vh;overflow-y:auto}
.sealed-page button:not(.swap-btn){border:1px solid var(--gold-deep);background:var(--gold-wash);color:var(--gold-text);padding:9px 12px;font:600 11px ui-monospace,SFMono-Regular,Menlo,monospace;cursor:pointer}
.sealed-page select,.sealed-page input:not([type=checkbox]){background:var(--input-bg);border:1px solid var(--line);color:var(--input-text);padding:9px;font:14px sans-serif}
.sealed-page .se-form{display:flex;gap:10px 14px;align-items:end;flex-wrap:wrap}.sealed-page .se-form label{display:grid;gap:4px}
.sealed-page [hidden]{display:none!important}.sealed-page p{line-height:1.5}.sealed-page #seAlerts,.sealed-page #seDecoys{margin-top:14px}</style>
<p id="seError" class="review-error" role="alert" hidden></p>
<div data-swap="FILES"><h3>SEALED FILES</h3><p>Pick a sealed file to see what is on the outside. This never opens it or shows what is inside.</p><p><input id="seFile" type="file" accept=".scripture" aria-label="Choose a sealed file"></p><div id="seLook" hidden><p id="seFacts"></p><div>Its canary</div><div id="seFace" class="hand face" role="img" aria-label="Canary in the Armor hand"></div><div>The sealed text</div><div id="seText" class="hand" role="img" aria-label="Sealed text in the Armor hand"></div></div><h3>SEALED ON THIS COMPUTER</h3><div id="seFiles" class="se-list"></div></div>
<div data-swap="DECOYS"><h3>DECOY FILES</h3><p>A decoy looks worth stealing, but everything in it is made up. When someone opens it, you get an email. Opening it yourself sets it off too.</p><div class="se-form"><label>Decoy<select id="seKind"><option value="passwords">Passwords</option><option value="bank">Bank details</option><option value="recovery">Recovery codes</option></select></label><label>Put it in<select id="sePlace"><option value="desktop">Desktop</option><option value="documents">Documents</option><option value="downloads">Downloads</option><option value="other">Another folder</option></select></label><label id="seFolderBox" hidden>Folder<input id="seFolder" type="text" placeholder="Full folder path" spellcheck="false" autocomplete="off"></label><button id="sePlant" type="button">ADD DECOY</button></div><div id="seDecoys" class="se-list"></div><p class="datasets-note">A decoy can only report if the computer is online and the program loads web pictures. Some programs block them.</p></div>
<div data-swap="ALERTS"><h3>ALERTS</h3><p><label><input id="seOn" type="checkbox" checked> Call-home alerts</label></p><p class="datasets-note">On: your sealed files and decoys are watched and you are emailed. Your Armor also reports other people’s stolen files it meets. File contents are never sent.</p><p id="seWatching" role="status"></p><button id="seCheck" type="button">CHECK NOW</button><div id="seAlerts" class="se-list"></div></div></section>`;

export function attachSealed({ q, call, document }) {
  const post = (body) => call('/api/sealed', { method: 'POST', body: JSON.stringify(body) });
  const el = (tag, txt, cls) => { const e = document.createElement(tag); if (txt != null) e.textContent = txt; if (cls) e.className = cls; return e; };
  const when = (v) => { const d = new Date(v); return v == null || isNaN(d) ? 'unknown date' : d.toLocaleString(); };
  const fail = (e) => { q('#seError').textContent = e ? e.message : ''; q('#seError').hidden = !e; };
  const run = (f) => async (...a) => { fail(null); try { await f(...a); } catch (e) { fail(e); } };
  const WHY = { 'opened': 'Decoy opened', 'viewed-elsewhere': 'Looked at in another Armor', 'never-issued': 'Given to a vault that does not know it', 'hash-mismatch': 'Turned up changed', 'expiry-mismatch': 'Turned up with a changed expiry date', 'sender-mismatch': 'Turned up under a different sender', 'signature-invalid': 'Turned up tampered with' };

  function showFile(f) {
    q('#seLook').hidden = false; q('#seFace').textContent = f.face; q('#seText').textContent = f.text + (f.size > 1200 ? ' …' : '');
    q('#seFacts').textContent = [f.name, f.own ? 'Sealed by you' : 'Not sealed by you', f.intact ? 'Not tampered with' : 'TAMPERED WITH', 'Sealed ' + when(f.created), f.expiry ? 'Expires ' + when(f.expiry) : 'No expiry', f.size + ' characters'].join(' · ');
  }
  function paint(v) {
    q('#seOn').checked = v.on;
    q('#seFiles').replaceChildren(...(v.files.length ? v.files.map((f) => {
      const r = el('div', null, 'se-row'); r.append(el('b', f.label), el('span', when(f.created)));
      if (f.name) { const b = el('button', 'SHOW'); b.type = 'button'; b.onclick = run(async () => showFile((await post({ action: 'look-kept', name: f.name })).file)); r.append(b); }
      r.append(el('div', f.face, 'hand')); return r;
    }) : [el('p', 'Nothing has been sealed on this computer yet.')]));
    q('#seDecoys').replaceChildren(...(v.decoys.length ? v.decoys.map((d) => {
      const r = el('div', null, 'se-row'), b = el('button', 'REMOVE'); b.type = 'button'; b.onclick = run(async () => paint(await post({ action: 'remove-decoy', hash: d.hash })));
      r.append(el('b', d.path), el('span', d.there ? 'Watching since ' + when(d.at) : 'The file is gone or was moved. Still watching.'), b); return r;
    }) : [el('p', 'No decoys yet.')]));
  }
  async function loadAlerts() {
    q('#seWatching').textContent = 'Checking…';
    let r; try { r = await post({ action: 'alerts' }); } catch (e) { q('#seWatching').textContent = 'Not checked.'; throw e; }
    q('#seWatching').textContent = r.on ? `Watching: ${r.watching?.sealed ?? 0} sealed, ${r.watching?.decoy ?? 0} decoy.` : 'Alerts are off. Nothing is watched or sent.';
    q('#seAlerts').replaceChildren(...(r.alerts.length ? r.alerts.map((a) => {
      const row = el('div', null, 'se-row'); row.append(el('b', (WHY[a.reason] || 'Seen') + ': ' + a.name), el('span', when(a.seenAt * 1000)), el('span', `${a.place} · ${a.ip} · ${a.program}`)); if (a.face) row.append(el('div', a.face, 'hand')); return row;
    }) : r.on ? [el('p', 'No alerts.')] : []));
  }
  q('#sePlace').onchange = () => { q('#seFolderBox').hidden = q('#sePlace').value !== 'other'; };
  q('#seFile').onchange = run(async () => { const f = q('#seFile').files[0]; if (!f) return; if (f.size > 20 * 1024 * 1024) throw new Error('That file is too large to show here.'); showFile((await post({ action: 'look', name: f.name, text: await f.text() })).file); });
  q('#sePlant').onclick = run(async () => { q('#sePlant').disabled = true; try { paint(await post({ action: 'plant', kind: q('#seKind').value, place: q('#sePlace').value, folder: q('#seFolder').value })); } finally { q('#sePlant').disabled = false; } });
  q('#seOn').onchange = run(async () => { paint(await post({ action: 'switch', on: q('#seOn').checked })); await loadAlerts(); });
  q('#seCheck').onclick = run(loadAlerts);
  return { open: run(async () => paint(await post({ action: 'list' }))), alerts: run(loadAlerts) };
}
