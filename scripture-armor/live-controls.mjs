// The LIVE page. Text is only ever written with textContent.
export const LIVE_MARKUP = `<section class="panel live-page" data-swaps><style>
.live-page .hand{font:22px/1.4 'Armor Sealed Hand',serif;color:var(--gold-text);overflow-wrap:anywhere}
.live-page .lv-cols{display:grid;grid-template-columns:1fr 1fr;gap:12px}@media(max-width:760px){.live-page .lv-cols{grid-template-columns:1fr}}
.live-page .lv-col{border:1px solid var(--line);background:var(--panel-deep);padding:14px;min-width:0}
.live-page .lv-col h3{margin:0 0 4px}.live-page .lv-big{font:700 30px ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--green);margin:6px 0 0}
.live-page .lv-sub{color:var(--muted);font-size:13px;margin:2px 0 12px;min-height:2.6em}
.live-page .lv-list{height:40vh;overflow-y:auto}
.live-page .lv-ev{border-left:3px solid var(--green-deep);padding:7px 10px;margin:0 0 8px}.live-page .lv-ev[data-tone=stopped]{border-color:var(--danger-bright)}.live-page .lv-ev[data-tone=wait],.live-page .lv-ev[data-tone=note]{border-color:var(--gold-deep)}
.live-page .lv-ev time{display:block;color:var(--muted);font-size:12px}.live-page .lv-ev .hand{font-size:17px}
.live-page .lv-band{height:34px;overflow:hidden;white-space:nowrap;margin:0 0 10px}
@media(prefers-reduced-motion:no-preference){.live-page .lv-ev.new{animation:lvIn 1.2s ease-out}@keyframes lvIn{from{background:var(--gold-wash);transform:translateY(-6px);opacity:0}}}
.live-page textarea{width:100%;box-sizing:border-box;min-height:80px;background:var(--input-bg);border:1px solid var(--line);color:var(--input-text);padding:10px;font:16px/1.4 sans-serif}
.live-page button:not(.swap-btn){border:1px solid var(--gold-deep);background:var(--gold-wash);color:var(--gold-text);padding:10px 14px;font:600 11px ui-monospace,SFMono-Regular,Menlo,monospace;cursor:pointer;margin:10px 0}
.live-page #lvSealed{max-height:32vh;overflow-y:auto}</style>
<p id="lvError" class="review-error" role="alert" hidden></p>
<div data-swap="FEED"><div class="lv-cols">
<div class="lv-col"><h3>FIREWALL</h3><p id="lvFwBig" class="lv-big"></p><p id="lvFwSub" class="lv-sub"></p><button id="lvFwUpdate" type="button" hidden>UPDATE FIREWALL HELPER</button><div id="lvFw" class="lv-list" role="log" aria-label="Firewall events"></div></div>
<div class="lv-col"><h3>ENCRYPTION</h3><div id="lvBand" class="hand lv-band" role="img" aria-label="Your newest sealed text"></div><p id="lvEncSub" class="lv-sub"></p><div id="lvEnc" class="lv-list" role="log" aria-label="Encryption events"></div></div>
</div><p class="datasets-note">Only real events are shown. A quiet page means nothing has happened.</p></div>
<div data-swap="TRY IT"><h3>WATCH ARMOR SEAL A NOTE</h3><p>Type anything. Armor encrypts it with this computer’s own keys and shows what a thief would see. Nothing is saved or sent.</p><label for="lvNote">Your note</label><textarea id="lvNote" maxlength="500"></textarea><button id="lvTry" type="button">SEAL IT</button><div id="lvOut" hidden><div>What a thief sees</div><div id="lvSealed" class="hand" role="img" aria-label="Your note, sealed"></div><p>Its canary</p><div id="lvFace" class="hand" style="color:var(--danger-bright)" role="img" aria-label="Canary"></div><p class="datasets-note">Seal the same note again and it looks completely different.</p></div></div></section>`;

export function attachLive({ q, call, document, firewallPresentation, getFirewall }) {
  const el = (tag, txt, cls) => { const e = document.createElement(tag); if (txt != null) e.textContent = txt; if (cls) e.className = cls; return e; };
  const seen = new Set(); let first = true, timer = null, busy = false;
  const key = (e) => e.lane + e.at + e.text + e.face;
  function list(box, events, empty) {
    const rows = events.map((e) => { const r = el('div', null, 'lv-ev' + (first || seen.has(key(e)) ? '' : ' new')); r.dataset.tone = e.tone; r.append(el('time', new Date(e.at).toLocaleString()), el('span', e.text)); if (e.face) r.append(el('div', e.face, 'hand')); return r; });
    if (first || events.some((e) => !seen.has(key(e)))) box.replaceChildren(...(rows.length ? rows : [el('p', empty)]));
    for (const e of events) seen.add(key(e));
  }
  function paint(s) {
    const fw = firewallPresentation(getFirewall()), on = fw.state === 'verified-active', p = s.firewall.packets;
    q('#lvFwBig').textContent = on ? (p ? p.blocked.toLocaleString() + ' blocked' : 'ON') : fw.state === 'not-installed' ? 'NOT INSTALLED' : fw.state === 'verified-inactive' ? 'OFF' : 'NOT CONFIRMED';
    q('#lvFwBig').style.color = on ? '' : 'var(--danger)';
    q('#lvFwSub').textContent = !on ? fw.label + '.' : [p ? p.allowed.toLocaleString() + ' packets allowed through' : 'Packet counts need the newest firewall helper', s.firewall.listed != null ? s.firewall.listed + ' addresses on the block list' : ''].filter(Boolean).join(' · ');
    q('#lvFwUpdate').hidden = !(on && !p && globalThis.webkit?.messageHandlers?.armorFirewallInstall);
    q('#lvBand').textContent = s.encryption.sample ? s.encryption.sample.text : '';
    q('#lvEncSub').textContent = s.encryption.sample ? 'Your newest sealed text, exactly as it is stored.' : 'Nothing is stored in this vault yet. Use TRY IT to see how sealing works.';
    list(q('#lvFw'), s.firewall.events, 'No firewall events yet.'); list(q('#lvEnc'), s.encryption.events, 'No encryption events yet.'); first = false;
  }
  const fail = (e) => { q('#lvError').textContent = e ? e.message : ''; q('#lvError').hidden = !e; };
  async function tick() { if (busy) return; busy = true; try { paint((await call('/api/live')).live); fail(null); } catch (e) { fail(e); } finally { busy = false; } }
  q('#lvFwUpdate').onclick = () => globalThis.webkit.messageHandlers.armorFirewallInstall.postMessage({}); // the app's own installer, which asks for the Mac password
  q('#lvTry').onclick = async () => { try { const r = await call('/api/live', { method: 'POST', body: JSON.stringify({ text: q('#lvNote').value }) }); q('#lvOut').hidden = false; q('#lvSealed').textContent = r.sealed; q('#lvFace').textContent = r.face; fail(null); } catch (e) { fail(e); } };
  return { show(on) { clearInterval(timer); timer = null; if (on) { tick(); timer = setInterval(tick, 3000); } } };
}
