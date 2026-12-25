// The PERMISSIONS page: one row per app, and a popup with everything that app may or may not use.
// Text is only ever written with textContent. Pictures come from the app's own icon file, as image data.
export const PERMISSIONS_MARKUP = `<section class="panel perm-page"><style>
.perm-page .pm-top{display:grid;grid-template-columns:1fr auto;gap:14px;align-items:center}.perm-page h3{margin:0 0 6px}.perm-page p{line-height:1.5}
.perm-page .pm-sub{color:var(--muted);margin:0;max-width:70ch}
.perm-page .pm-need{border:1px solid var(--gold-deep);border-radius:16px;padding:14px 16px;margin:14px 0 0}.perm-page .pm-need ol{margin:8px 0 12px;padding-left:20px;line-height:1.7}.perm-page .pm-need .pm-sub{margin-top:8px}
.perm-page .pm-bar{display:flex;gap:10px;margin:16px 0 10px;flex-wrap:wrap}.perm-page .pm-bar input{flex:1;min-width:180px;background:var(--input-bg);border:1px solid var(--line);color:var(--input-text);padding:11px 14px;font:15px/1.3 inherit}
.pm-list{list-style:none;margin:0;padding:0;display:grid;gap:8px}
.pm-list .pm-row{width:100%;display:grid;grid-template-columns:48px minmax(0,1.1fr) minmax(0,1fr) 18px;gap:14px;align-items:center;text-align:left;padding:10px 14px;border:1px solid var(--line);background:var(--panel-deep);color:var(--text);font:inherit;cursor:pointer}
.pm-logo{width:48px;height:48px;border-radius:11px;display:grid;place-items:center;overflow:hidden;font:700 20px "Bodoni 72",Didot,Georgia,serif;color:var(--gold-text);background:var(--gold-wash)}.pm-logo.has{background:none}.pm-logo img{width:100%;height:100%;object-fit:contain;display:block}
.pm-name{font-weight:650;font-size:16px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;display:block}.pm-count{color:var(--muted);font-size:13px;display:block;margin-top:2px}
.pm-now{font-size:13px;color:var(--muted);overflow:hidden;text-overflow:ellipsis;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical}.pm-now[data-tone=open]{color:var(--gold-text)}.pm-now[data-tone=stuck]{color:var(--danger)}
.pm-go{color:var(--muted);font-size:20px}
.pm-pop{width:min(620px,calc(100vw - 28px));max-height:min(760px,calc(100vh - 40px));padding:0;border:1px solid var(--line);background:var(--panel);color:var(--text);overflow:hidden}
.pm-pop[open]{display:flex;flex-direction:column}.pm-pop::backdrop{background:var(--shadow)}
.pm-head{display:grid;grid-template-columns:56px minmax(0,1fr) auto;gap:14px;align-items:center;padding:18px 18px 12px}.pm-head .pm-logo{width:56px;height:56px}.pm-head h2{margin:0;font-size:20px;letter-spacing:0;overflow-wrap:anywhere}
.pm-head p{margin:3px 0 0;color:var(--muted);font-size:12px;overflow-wrap:anywhere}
.pm-pop button{cursor:pointer}.pm-close,.pm-all button,.perm-page .pm-btn{border:1px solid var(--gold-deep);background:var(--gold-wash);color:var(--gold-text);padding:10px 14px;font:700 12px ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:.06em;cursor:pointer}
.pm-all{display:flex;gap:8px;padding:0 18px 14px}.pm-scroll{overflow-y:auto;padding:4px 18px 18px;overscroll-behavior:contain;flex:1;min-height:0}
.pm-perm{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:14px;align-items:center;padding:12px 0;border-top:1px solid var(--line-soft)}
.pm-perm b{display:block;font-size:15px}.pm-perm small{display:block;color:var(--muted);font-size:13px;margin-top:2px;line-height:1.4}.pm-perm .pm-note{color:var(--gold-text)}.pm-perm .pm-note[data-tone=stuck]{color:var(--danger)}
.pm-switch{min-width:96px;border:1px solid var(--line);background:var(--panel-deep);color:var(--muted);padding:10px 12px;font:700 12px ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:.04em}.pm-switch[aria-checked=true]{background:var(--green-wash);border-color:var(--green-deep);color:var(--green-text)}
.pm-row:focus-visible,.pm-switch:focus-visible,.pm-close:focus-visible,.pm-all button:focus-visible,.pm-btn:focus-visible{outline:2px solid var(--gold);outline-offset:2px}
.pm-foot{color:var(--muted);font-size:13px;margin:16px 0 0;max-width:80ch}
@media(max-width:640px){.perm-page .pm-top{grid-template-columns:1fr}.pm-list .pm-row{grid-template-columns:44px minmax(0,1fr) 14px}.pm-list .pm-now{grid-column:2;grid-row:2}.pm-list .pm-go{grid-column:3;grid-row:1}}</style>
<p id="pmError" class="review-error" role="alert" hidden></p>
<div class="pm-top"><div><h3 id="pmTitle">APP PERMISSIONS</h3><p id="pmLead" class="pm-sub" role="status">Reading your apps…</p></div><button id="pmPower" type="button" class="pm-btn" hidden></button></div>
<div id="pmNeed" class="pm-need" hidden><b id="pmWhy"></b><ol id="pmSteps"><li>Press the button below.</li><li>Turn on Scripture Armor under Full Disk Access.</li><li>Open Armor again.</li></ol><p id="pmHow" class="pm-sub"></p><p id="pmFew" class="pm-sub" hidden></p><p><button id="pmSettings" type="button" class="pm-btn"></button></p></div>
<div id="pmBody" hidden><div class="pm-bar"><input id="pmFind" type="search" placeholder="Find an app" aria-label="Find an app" autocomplete="off"></div>
<ul id="pmList" class="pm-list"></ul><p id="pmPrograms" class="pm-foot" hidden></p>
<p class="pm-foot">This works while Armor is open. An app that macOS lets in can look for a moment before Armor takes the permission back, and one that is already using it may keep it until you quit the app. Location is kept apart by macOS. It is in System Settings, under Privacy &amp; Security, Location Services. <button id="pmLocation" type="button" class="pm-btn">OPEN LOCATION</button> No app can hide this Mac’s name or serial number from other apps.</p></div>
<dialog id="pmPop" class="pm-pop" aria-labelledby="pmPopName"><div class="pm-head"><span id="pmPopLogo" class="pm-logo"></span><div><h2 id="pmPopName"></h2><p id="pmPopId"></p></div><button id="pmClose" type="button" class="pm-close">DONE</button></div>
<div class="pm-all"><button id="pmAllow" type="button">ALLOW ALL</button><button id="pmBlock" type="button">BLOCK ALL</button></div><div id="pmPerms" class="pm-scroll" tabindex="-1"></div></dialog></section>`;

export function attachPermissions({ q, call, document }) {
  const el = (tag, txt, cls) => { const e = document.createElement(tag); if (txt != null) e.textContent = txt; if (cls) e.className = cls; return e; };
  const icons = new Map(); let s = null, openId = null, timer = null, busy = false, saving = false, drawn = '';
  const fail = (e) => { q('#pmError').textContent = e ? e.message : ''; q('#pmError').hidden = !e; };
  const post = (body) => call('/api/permissions', { method: 'POST', body: JSON.stringify(body) });
  const label = (id) => s.permissions.find((p) => p.id === id)?.label ?? id;
  // What Armor can see on this version of macOS. From macOS 27 on that is a small part, and nothing may be claimed about the rest.
  const here = () => s.permissions.filter((p) => p.here), part = () => here().length < s.permissions.length, names = (list) => list.map((p) => p.label).join(', ');
  const mine = (a) => here().filter((p) => a.allowed.includes(p.id)).length;
  // Only then may an app be said to have nothing, or everything to be blocked.
  const sure = (a) => s.access && !s.managed && !a.unknown && !a.has.length;

  async function logo(box, a) {
    box.replaceChildren(el('span', (a.name[0] || '?').toUpperCase())); box.classList.remove('has'); box.dataset.app = a.id;
    if (!a.installed) return;
    if (!icons.has(a.id)) icons.set(a.id, call('/api/permissions/icon', { headers: { 'x-armor-app': a.id } }).then((r) => r.icon, () => null));
    const src = await icons.get(a.id); if (!src || box.dataset.app !== a.id) return;
    const img = el('img'); img.alt = ''; img.src = src; box.replaceChildren(img); box.classList.add('has');
  }
  function now(a) {
    if (a.stuck.length) return ['stuck', 'macOS would not take back ' + a.stuck.map(label).join(', ')];
    if (a.has.length) return ['open', (s.on ? 'Using ' : 'Can use ') + a.has.map(label).join(', ')];
    if (!sure(a)) return ['', !s.access ? 'Not known yet' : a.unknown ? 'Has something that Armor does not know' : 'Armor cannot tell'];
    return ['', mine(a) ? 'Allowed, not used yet' : part() ? 'None of these ' + here().length : 'Nothing'];
  }
  function row(a) {
    const b = el('button', null, 'pm-row'), pic = el('span', null, 'pm-logo'), mid = el('span'), [tone, text] = now(a), n = el('span', text, 'pm-now'); b.type = 'button'; n.dataset.tone = tone;
    mid.append(el('span', a.name, 'pm-name'), el('span', mine(a) ? 'You allow ' + mine(a) + ' of ' + here().length : s.on && sure(a) ? (part() ? 'All ' + here().length + ' blocked' : 'Everything blocked') : 'Nothing allowed yet', 'pm-count'));
    b.append(pic, mid, n, el('span', '›', 'pm-go')); b.onclick = () => openApp(a.id); void logo(pic, a); const li = el('li'); li.append(b); return li;
  }
  function paintList() {
    const find = q('#pmFind').value.trim().toLowerCase(), list = s.apps.filter((a) => !find || a.name.toLowerCase().includes(find) || a.id.toLowerCase().includes(find));
    const sig = JSON.stringify([s.on, s.access, s.managed, find, list]); if (sig === drawn) return; drawn = sig;
    list.sort((a, b) => (b.has.length > 0) - (a.has.length > 0));
    q('#pmList').replaceChildren(...(list.length ? list.map(row) : [el('li', find ? 'No app by that name.' : 'No apps found.')]));
  }
  function paintPop() {
    const a = s.apps.find((x) => x.id === openId); if (!a) return;
    const rank = (p) => (a.has.includes(p.id) ? 0 : a.asks.includes(p.id) ? 1 : 2), box = q('#pmPerms'), at = box.scrollTop, focus = document.activeElement?.dataset?.perm;
    box.replaceChildren(...here().sort((x, y) => rank(x) - rank(y)).map((p) => {
      const r = el('div', null, 'pm-perm'), t = el('div'), ok = a.allowed.includes(p.id), sw = el('button', ok ? 'ALLOWED' : 'BLOCKED', 'pm-switch'); sw.type = 'button'; sw.dataset.perm = p.id;
      sw.setAttribute('role', 'switch'); sw.setAttribute('aria-checked', String(ok)); sw.setAttribute('aria-label', p.label); sw.onclick = () => set([p.id], !ok);
      t.append(el('b', p.label), el('small', p.what));
      const stuck = a.stuck.includes(p.id), say = stuck ? 'macOS would not take this back. A work or school profile may control it. If not, take it back yourself in System Settings, under Privacy & Security.' : a.has.includes(p.id) ? (ok ? 'It has this now' : s.on ? 'It has this. Armor is taking it back.' : 'It has this now. Turn blocking on to take it back.') : ok && s.access ? 'macOS may ask you the next time it needs this. If it does not, turn it on in System Settings, under Privacy & Security.' : a.asks.includes(p.id) ? 'This app can ask for it' : '';
      if (say) { const n = el('small', say, 'pm-note'); if (stuck) n.dataset.tone = 'stuck'; t.append(n); }
      r.append(t, sw); return r;
    }));
    const rest = s.permissions.filter((p) => !p.here), asks = rest.filter((p) => a.asks.includes(p.id));
    if (rest.length) box.append(el('p', 'Armor cannot see whether this app has any of the other ' + rest.length + '. ' + (asks.length ? 'It can ask for ' + names(asks) + '. ' : '') + (a.unknown ? 'macOS also lists something for this app that Armor does not know. ' : '') + 'Look in System Settings, under Privacy & Security.', 'pm-foot'));
    box.scrollTop = at; if (focus) box.querySelector('[data-perm="' + focus + '"]')?.focus();
  }
  function openApp(id) {
    const a = s.apps.find((x) => x.id === id); if (!a) return; openId = id;
    q('#pmPopName').textContent = a.name; q('#pmPopId').textContent = a.id; void logo(q('#pmPopLogo'), a); paintPop(); q('#pmPerms').scrollTop = 0; if (!q('#pmPop').open) q('#pmPop').showModal();
  }
  function paint(next) {
    s = next;
    if (!s.supported) { q('#pmLead').textContent = 'This page works on a Mac for now. Windows and Linux keep app permissions in other places that Armor does not control yet.'; return; }
    // ask: Full Disk Access opens the whole list. lost: it does not, so nothing is listed and the owner is shown where to look.
    const can = here().length, total = s.permissions.length, few = part(), ask = s.fda && !few, lost = !s.access && !ask;
    q('#pmBody').hidden = lost; if (lost && q('#pmPop').open) q('#pmPop').close();
    q('#pmNeed').hidden = s.access && !few; q('#pmSteps').hidden = !ask; q('#pmFew').hidden = !(lost && s.fda); q('#pmPower').hidden = !s.access && !s.on;
    q('#pmWhy').textContent = ask ? 'Armor needs one switch from you first' : few ? 'Since macOS 27, apps are no longer allowed to read macOS’s full list of app permissions.' : 'Armor could not read macOS’s list of app permissions.';
    q('#pmHow').textContent = ask ? 'macOS keeps its list of app permissions behind that switch. Armor uses it to read the list.'
      : (few ? '' : 'It tries again every few seconds. ') + (s.access ? 'Armor cannot see the other ' + (total - can) + ', so it cannot block them. You can look and change them yourself: ' : 'You can look and change it yourself: ') + 'open System Settings, click Privacy & Security, then click a permission, such as Camera.';
    q('#pmFew').textContent = 'With Full Disk Access, Armor could see and block at most ' + can + ' of the ' + total + ': ' + names(here()) + '. It is on that same page: click Full Disk Access, turn on Scripture Armor or add it with +, then open Armor again. If macOS offers Choose Folders, that is not enough: Armor needs Bypass System Protections. If all of that is done and you still read this, macOS keeps these ' + can + ' to itself too.';
    q('#pmSettings').textContent = ask ? 'OPEN FULL DISK ACCESS' : 'OPEN SYSTEM SETTINGS';
    const having = s.apps.filter((a) => a.has.some((p) => !a.allowed.includes(p))).length;
    q('#pmTitle').textContent = !s.on ? 'BLOCKING IS OFF' : !s.access ? 'BLOCKING IS STOPPED' : few ? 'BLOCKING ' + can + ' OF ' + total : 'BLOCKING IS ON';
    q('#pmLead').textContent = (s.changed && !lost ? 'The saved list does not match this installation, so nothing in it is trusted. Allow the apps you trust again. ' : '')
      + (ask ? 'Armor cannot see which app has which permission yet.'
      : lost ? 'Armor cannot see or block what your apps may use right now.'
      : s.on ? (few ? 'An app gets these ' + can + ' only if you allow it here: ' + names(here()) + '.' : 'An app gets your information only if you allow it here, even when macOS already said yes.')
      : (few ? 'Armor can see and block ' + can + ' of the ' + total + ' here: ' + names(here()) + '. ' : '') + 'Open the apps you trust and allow what they need, then turn blocking on. ' + (having ? having + (having === 1 ? ' app' : ' apps') + ' will lose something you have not allowed.' : 'No app will lose anything right now.'))
      + (s.managed ? ' A work or school profile may also give apps permissions on this Mac. Armor cannot see or block those.' : '');
    q('#pmPower').textContent = s.on ? 'TURN BLOCKING OFF' : 'TURN BLOCKING ON';
    q('#pmPrograms').hidden = !s.programs.length; q('#pmPrograms').textContent = 'macOS does not let Armor block these, because they are not apps: ' + s.programs.join(', ') + '.';
    paintList(); if (q('#pmPop').open && !saving) paintPop();
    fail(s.problem && s.problem !== 'no-access' ? new Error(s.problem) : null);
  }
  async function change(body) { saving = true; try { const r = await post(body); saving = false; if (r.permissions) paint(r.permissions); fail(null); } catch (e) { fail(e); } finally { saving = false; } }
  const set = (permissions, allow) => change({ action: 'set', app: openId, permissions, allow });
  async function tick() { if (busy || saving) return; busy = true; try { const r = await call('/api/permissions'); if (!saving) paint(r.permissions); } catch (e) { fail(e); } finally { busy = false; } }
  q('#pmFind').oninput = () => { if (s?.supported) paintList(); };
  q('#pmPower').onclick = () => change({ action: 'power', on: !s.on });
  q('#pmSettings').onclick = () => change({ action: s.fda && !part() ? 'settings' : 'privacy' }); q('#pmLocation').onclick = () => change({ action: 'location' });
  q('#pmAllow').onclick = () => set(here().map((p) => p.id), true); q('#pmBlock').onclick = () => set(here().map((p) => p.id), false);
  q('#pmClose').onclick = () => q('#pmPop').close(); q('#pmPop').onclick = (e) => { if (e.target === q('#pmPop')) q('#pmPop').close(); };
  return { show(on) { clearInterval(timer); timer = null; if (on) { void tick(); timer = setInterval(tick, 4000); } else if (q('#pmPop').open) q('#pmPop').close(); } };
}
