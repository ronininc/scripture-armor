// The PHONES page. Text is only ever written with textContent. The local side is phone-node.mjs.
export const PHONES_MARKUP = `<section class="panel phones-page"><style>
.phones-page button{border:1px solid var(--gold-deep);background:var(--gold-wash);color:var(--gold-text);padding:10px 14px;font:600 11px ui-monospace,SFMono-Regular,Menlo,monospace;cursor:pointer}
.phones-page .ph-code{font:700 44px ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:.18em;color:var(--green);margin:10px 0}
.phones-page .ph-row{border-top:1px solid var(--line);padding:10px 0;display:flex;gap:6px 14px;align-items:center;flex-wrap:wrap}.phones-page .ph-row>b{flex:1 1 220px;overflow-wrap:anywhere}
.phones-page .ph-print{font:13px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace;overflow-wrap:anywhere}.phones-page img{max-width:100%;max-height:60vh;display:block;margin:12px 0}
.phones-page [hidden]{display:none!important}.phones-page p,.phones-page li{line-height:1.5}</style>
<h3>PHONES</h3><p id="phError" class="review-error" role="alert" hidden></p>
<p id="phState" role="status"></p><p><button id="phSwitch" type="button"></button></p>
<div id="phOn" hidden><h3>PAIR A PHONE</h3><ol><li>Open Scripture Armor Companion on your Android phone and tap MACS.</li><li>Type this address: <b id="phAddress"></b></li><li>Get a code here and type it on the phone.</li><li>The phone shows a long SHA-256 number. Agree only if it matches the one below.</li></ol>
<button id="phGet" type="button">GET A CODE</button><p id="phCode" class="ph-code" hidden></p><p id="phUntil" class="datasets-note"></p><p id="phPrint" class="ph-print"></p></div>
<h3>PAIRED PHONES</h3><div id="phList"></div>
<h3>PHOTOS FROM YOUR PHONES</h3><p class="datasets-note">Every photo is sealed as it arrives. SHOW opens it on this page only.</p><img id="phPhoto" alt="The photo you chose" hidden><div id="phPhotos"></div></section>`;

export function attachPhones({ q, call, document }) {
  const el = (tag, txt, cls) => { const e = document.createElement(tag); if (txt != null) e.textContent = txt; if (cls) e.className = cls; return e; };
  let changes = 0, loading = false;
  const post = (body) => { changes++; return call('/api/phones', { method: 'POST', body: JSON.stringify(body) }).finally(() => { changes++; }); };
  const fail = (e) => { q('#phError').textContent = e ? e.message : ''; q('#phError').hidden = !e; };
  const run = (f) => async (...a) => { fail(null); try { await f(...a); } catch (e) { fail(e); } };
  let on = false;
  const button = (label, f) => { const b = el('button', label); b.type = 'button'; b.onclick = run(f); return b; };
  const hidePhoto = () => { q('#phPhoto').hidden = true; q('#phPhoto').removeAttribute('src'); };
  function paint(v) {
    on = v.on;
    q('#phState').textContent = v.on ? 'On. Phones on your home network or private mesh can pair with this computer.' : v.error || 'Off. No phone can connect to Armor on this computer.';
    q('#phSwitch').textContent = v.on ? 'TURN OFF' : 'TURN ON'; q('#phOn').hidden = !v.on; q('#phGet').disabled = v.locked;
    q('#phAddress').textContent = v.addresses.join(' or ') || 'no home network found';
    q('#phCode').hidden = !v.code; q('#phCode').textContent = v.code ? v.code.code : '';
    q('#phUntil').textContent = v.locked ? 'Too many wrong codes. Pairing is locked for 15 minutes.' : v.code ? 'Works once, until ' + new Date(v.code.until).toLocaleTimeString() + '.' : '';
    q('#phPrint').textContent = v.fingerprint ? 'SHA-256 ' + v.fingerprint : '';
    q('#phList').replaceChildren(...(v.phones.length ? v.phones.map((p) => { const r = el('div', null, 'ph-row'); r.append(el('b', p.name), el('span', 'Paired ' + new Date(p.pairedAt).toLocaleString()), button('UNPAIR', async () => paint(await post({ action: 'unpair', id: p.id })))); return r; }) : [el('p', 'No phones yet.')]));
    q('#phPhotos').replaceChildren(...(v.photos.length ? v.photos.map((p) => {
      const r = el('div', null, 'ph-row');
      r.append(el('b', new Date(p.at).toLocaleString()), button('SHOW', async () => { const { photo } = await post({ action: 'photo', id: p.id }); q('#phPhoto').src = 'data:image/jpeg;base64,' + photo; q('#phPhoto').hidden = false; }),
        button('REMOVE', async () => { hidePhoto(); paint(await post({ action: 'remove-photo', id: p.id })); })); return r;
    }) : [el('p', 'No photos yet.')]));
  }
  q('#phSwitch').onclick = run(async () => { q('#phSwitch').disabled = true; try { paint(await post({ action: 'switch', on: !on })); } finally { q('#phSwitch').disabled = false; } });
  q('#phGet').onclick = run(async () => paint(await post({ action: 'code' })));
  let timer = null; // A list asked for before a change, or during one, is out of date when it arrives.
  const load = run(async () => {
    if (loading) return;
    loading = true; const asked = changes;
    try { const v = await call('/api/phones'); if (asked === changes) paint(v); } finally { loading = false; }
  });
  return { show(open) { clearInterval(timer); timer = null; if (open) { load(); timer = setInterval(load, 5000); } else hidePhoto(); } };
}
