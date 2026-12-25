import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { createIdentity } from '../armor.mjs';
import { OWN_BUNDLE, PERMISSIONS, createAppPermissions, createMacApps, macVersion, parseInfo, readMacGrants, resetArgs } from '../app-permissions.mjs';
import { PERMISSIONS_MARKUP, attachPermissions } from '../permissions-controls.mjs';

const CHAT = 'app.example.chat', MEET = 'app.example.meet';
function mac({ grants, refuse = () => false, platform = 'darwin', home, version = 26, readGrants, takeBack } = {}) {
  const dir = home ?? path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'perm-')), 'vault'); if (!home) createIdentity(dir);
  const m = { dir, grants: grants ?? [{ app: CHAT, service: 'AddressBook' }, { app: CHAT, service: 'Camera' }, { app: MEET, service: 'Camera' }], ran: [], said: [], blind: false, clock: Date.now() };
  m.perms = createAppPermissions({
    identityDir: dir, platform, version: typeof version === 'function' ? version : async () => version, now: () => m.clock, feed: (type, text) => m.said.push(text),
    apps: { list: async () => [{ id: CHAT, name: 'Chatter', asks: ['contacts'] }, { id: MEET, name: 'Meet Now', asks: [] }], icon: async () => 'data:image/png;base64,AA==' },
    readGrants: readGrants ?? (async () => { if (m.blind) throw Object.assign(new Error('no'), { code: 'NO_ACCESS', refused: true }); return m.grants.map((g) => ({ ...g })); }),
    exec: async (file, args) => { m.ran.push([file, ...args]); if (args[0] === 'reset') { if (refuse(args)) throw Object.assign(new Error('failed'), { said: 'managed' }); takeBack?.(args[1], args[2]); m.grants = m.grants.filter((g) => !(g.service === args[1] && g.app === args[2])); } return ''; },
  });
  return m;
}
const on = (m) => m.perms.act({ action: 'power', on: true }), row = (s, id) => s.apps.find((a) => a.id === id);

// macOS keeps the list in two files: the owner's own, and one for the whole Mac. These lay them out as each macOS has them, so
// the real reader is what gets tested. null is a file that is not there, text is a file that is not a list, and shut is what
// macOS answers when it does not let an app open them (EPERM without Full Disk Access). What a work or school profile gives out
// is kept apart: in a file next to the list, and from macOS 27 on in a table of its own, which is there and empty on other Macs.
const LIST = 'Library/Application Support/com.apple.TCC/TCC.db', ARMOR = [OWN_BUNDLE, 'SystemPolicyAllFiles'], FOUR = ['screen', 'keyboard', 'control', 'disk'];
function writeList(file, rows) {
  if (rows === null) return; fs.mkdirSync(path.dirname(file), { recursive: true });
  if (typeof rows === 'string') return fs.writeFileSync(file, rows);
  const d = new DatabaseSync(file); d.exec('CREATE TABLE access (service TEXT, client TEXT, client_type INTEGER, auth_value INTEGER)');
  for (const [app, service, type = 0, value = 2] of rows) d.prepare('INSERT INTO access VALUES (?,?,?,?)').run('kTCCService' + service, app, type, value);
  d.close();
}
function laptop(t, version, { own = [[CHAT, 'Camera']], whole = [ARMOR, [MEET, 'Accessibility']], shut = false, profile = null } = {}) {
  const at = fs.mkdtempSync(path.join(os.tmpdir(), 'mac-')), home = path.join(at, 'home'), files = [path.join(home, LIST), path.join(at, LIST)], open = fs.openSync;
  t.after(() => fs.rmSync(at, { recursive: true, force: true })); writeList(files[0], own); writeList(files[1], whole);
  if (version >= 27 && Array.isArray(whole)) { const d = new DatabaseSync(files[1]); d.exec('CREATE TABLE managed_overrides (service TEXT, client TEXT)'); if (profile === 'table') d.exec("INSERT INTO managed_overrides VALUES ('kTCCServiceAccessibility', 'app.example.work')"); d.close(); }
  if (profile === 'file') fs.writeFileSync(path.join(path.dirname(files[1]), 'MDMOverrides.plist'), '');
  if (shut) t.mock.method(fs, 'openSync', (file, ...rest) => { if (files.includes(file)) { const code = shut === true ? 'EPERM' : shut; throw Object.assign(new Error(code), { code }); } return open(file, ...rest); });
  return mac({ version, readGrants: (o) => readMacGrants({ ...o, home, root: at }), takeBack: (service, app) => { for (const f of files) if (fs.existsSync(f)) { const d = new DatabaseSync(f); d.prepare('DELETE FROM access WHERE service IN (?, ?) AND client = ?').run('kTCCService' + service, 'kTCCService' + service + 'PerTarget', app); d.close(); } } });
}
async function screen(state) {
  const made = new Map(), sent = [], el = () => ({ textContent: '', value: '', dataset: {}, kids: [], classList: { add() {}, remove() {} }, append(...k) { this.kids.push(...k); }, replaceChildren(...k) { this.kids = k; }, setAttribute(k, v) { this[k] = v; }, querySelector: () => null, showModal() { this.open = true; }, close() { this.open = false; } });
  const q = (s) => { assert.ok(PERMISSIONS_MARKUP.includes(`id="${s.slice(1)}"`), s); if (!made.has(s)) made.set(s, el()); return made.get(s); };
  const words = (e) => [e.textContent, ...e.kids.map(words)].filter(Boolean).join(' '), read = (...ids) => ids.filter((i) => !q(i).hidden).map((i) => words(q(i))).join(' ');
  const page = attachPermissions({ q, document: { createElement: el }, call: async (_url, o) => { if (o?.body) sent.push(JSON.parse(o.body)); return o ? {} : { permissions: state }; } });
  return look();
  async function look() {
    page.show(true); await new Promise(setImmediate); const open = q('#pmPop').open === true; page.show(false);
    const need = !q('#pmNeed').hidden, body = !q('#pmBody').hidden, list = body ? q('#pmList').kids : [];
    return {
      open, next: (later) => { state = later; return look(); }, sent, title: read('#pmTitle'), lead: read('#pmLead'), power: read('#pmPower'), box: need ? read('#pmWhy', '#pmHow', '#pmFew') : '', steps: need && !q('#pmSteps').hidden, button: need ? read('#pmSettings') : '', rows: list.map(words), press: (id) => q(id).onclick(),
      popup(name) { list.find((li) => words(li).includes(name)).kids[0].onclick(); const kids = q('#pmPerms').kids; return { text: kids.map(words).join(' '), switches: kids.flatMap((k) => k.kids).filter((k) => k.role === 'switch').map((k) => k.dataset.perm) }; },
    };
  }
}
const all = (p) => [p.title, p.lead, p.box, ...p.rows].join(' '), PATH = /open System Settings, click Privacy & Security, then click a permission, such as Camera/i;
// "Nothing allowed yet" is about what the owner chose in Armor. The rest would be a claim about what macOS lets an app do.
const claimsNothing = (p) => assert.doesNotMatch(all(p), /Nothing(?! allowed yet)|None of|blocked|not used yet|No app will lose|only if you allow/);

test('nothing is touched until the owner turns blocking on', async () => {
  const m = mac(); await m.perms.sweep(); assert.deepEqual(m.ran, []);
  const s = await m.perms.state(); assert.equal(s.on, false); assert.deepEqual(row(s, CHAT).has, ['contacts', 'camera']);
});
test('an app that macOS already let in is blocked unless the owner allows it here', async () => {
  const m = mac(); await m.perms.act({ action: 'set', app: MEET, permissions: ['camera'], allow: true }); await on(m);
  assert.deepEqual(m.ran, [['/usr/bin/tccutil', 'reset', 'AddressBook', CHAT], ['/usr/bin/tccutil', 'reset', 'Camera', CHAT]]);
  assert.deepEqual(m.grants, [{ app: MEET, service: 'Camera' }]); assert.ok(m.said.includes('Took Contacts back from Chatter'));
});
test('an app that gets in later is put out again, and blocking again takes back what was allowed', async () => {
  const m = mac({ grants: [] }); await on(m); m.grants.push({ app: CHAT, service: 'Microphone' }); await m.perms.sweep(); assert.deepEqual(m.grants, []);
  await m.perms.act({ action: 'set', app: CHAT, permissions: ['microphone'], allow: true }); m.grants.push({ app: CHAT, service: 'Microphone' }); await m.perms.sweep(); assert.equal(m.grants.length, 1);
  const { permissions } = await m.perms.act({ action: 'set', app: CHAT, permissions: ['microphone'], allow: false }); assert.deepEqual(m.grants, []); assert.deepEqual(row(permissions, CHAT).allowed, []);
});
test('one permission never opens another', async () => {
  const m = mac({ grants: PERMISSIONS.flatMap((p) => p.services.map((service) => ({ app: CHAT, service }))) });
  await m.perms.act({ action: 'set', app: CHAT, permissions: ['photos'], allow: true }); await on(m);
  assert.deepEqual(m.grants.map((g) => g.service), ['Photos', 'PhotosAdd']);
});
test('another program cannot allow itself by editing or deleting the list', async () => {
  const m = mac(); await on(m); const file = path.join(m.dir, 'app-permissions.json');
  for (const spoil of [() => { const d = JSON.parse(fs.readFileSync(file)); d.allow[CHAT] = ['camera']; fs.writeFileSync(file, JSON.stringify(d)); }, () => { const d = JSON.parse(fs.readFileSync(file)); d.on = false; fs.writeFileSync(file, JSON.stringify(d)); }, () => fs.writeFileSync(file, 'x'), () => fs.unlinkSync(file)]) {
    spoil(); m.grants = [{ app: CHAT, service: 'Camera' }]; await m.perms.sweep(); assert.deepEqual(m.grants, []);
    const s = await m.perms.state(); assert.equal(s.on, true); assert.equal(s.changed, true); await on(m);
  }
});
test('Armor, Apple’s background parts and command-line programs are left alone', async () => {
  const keep = [{ app: OWN_BUNDLE, service: 'SystemPolicyAllFiles' }, { app: 'com.apple.example.agent', service: 'Accessibility' }, { app: '/usr/local/bin/tool', service: 'SystemPolicyAllFiles', program: true }];
  const m = mac({ grants: keep }); await on(m); assert.equal(m.ran.length, 0); const s = await m.perms.state(); assert.deepEqual(s.programs, ['tool']); assert.equal(row(s, OWN_BUNDLE), undefined);
  await assert.rejects(m.perms.act({ action: 'set', app: OWN_BUNDLE, permissions: ['camera'], allow: false }));
});
test('a permission macOS will not give up is reported, not claimed, and not asked for again at once', async () => {
  const m = mac({ grants: [{ app: CHAT, service: 'Camera' }], refuse: () => true }); await on(m); await m.perms.sweep(); await m.perms.sweep();
  assert.equal(m.ran.length, 1); assert.deepEqual(row(await m.perms.state(), CHAT).stuck, ['camera']); assert.equal(m.said.some((t) => t.startsWith('Took')), false);
  m.clock += 61_000; await m.perms.sweep(); assert.equal(m.ran.length, 2);
});
test('without Full Disk Access it says so and does not claim to block', async () => {
  const m = mac(); m.blind = true; await assert.rejects(on(m), /Full Disk Access/); const s = await m.perms.state(); assert.equal(s.on, false); assert.equal(s.access, false);
  m.blind = false; await on(m); m.blind = true; await m.perms.sweep(); const t = await m.perms.state(); assert.equal(t.on, true); assert.equal(t.access, false);
});
test('the reset command always names one real app, because without a name macOS resets every app', () => {
  assert.deepEqual(resetArgs('Camera', CHAT), ['reset', 'Camera', CHAT]);
  for (const bad of ['', undefined, null, ' ', 'x', '-h', '--all.x', 'a b.c', '/bin/sh', '../a.b', 'a.b;c']) assert.throws(() => resetArgs('Camera', bad));
  assert.throws(() => resetArgs('All', CHAT)); assert.throws(() => resetArgs('constructor', CHAT));
});
test('bad requests change nothing', async () => {
  const m = mac(); for (const b of [{}, null, { action: 'power', on: 'yes' }, { action: 'set', app: CHAT, permissions: ['nope'], allow: true }, { action: 'set', app: CHAT, permissions: [], allow: true }, { action: 'set', app: '__proto__', permissions: ['camera'], allow: true }]) await assert.rejects(m.perms.act(b));
  assert.equal(fs.existsSync(path.join(m.dir, 'app-permissions.json')), false);
});
test('other systems are told it does not work there yet', async () => {
  const m = mac({ platform: 'linux' }); assert.deepEqual(await m.perms.state(), { supported: false }); await assert.rejects(on(m), /Mac/); await m.perms.sweep(); assert.deepEqual(m.ran, []);
});
test('reads macOS’s own record: refused and undecided are not access, limited is', async () => {
  const at = fs.mkdtempSync(path.join(os.tmpdir(), 'tcc-')), home = path.join(at, 'home'); writeList(path.join(at, LIST), []);
  writeList(path.join(home, LIST), [['a.no', 'Camera', 0, 0], ['a.unknown', 'Camera', 0, 1], ['a.yes', 'Camera', 0, 2], ['a.some', 'Photos', 0, 3], ['a.other', 'Liverpool', 0, 2], ['/bin/x', 'Camera', 1, 2]]);
  assert.deepEqual((await readMacGrants({ home, root: at })).map((g) => g.app), ['a.yes', 'a.some', '/bin/x']);
  await assert.rejects(readMacGrants({ home: home + '-none', root: at }), { code: 'NO_ACCESS', refused: false });
});

test('macOS 15 and 26: with Full Disk Access the whole list is read, without it the page asks for it and claims nothing', async (t) => {
  for (const v of [15, 26]) {
    let m = laptop(t, v), s = await m.perms.state(), p = await screen(s);
    assert.deepEqual([s.access, s.fda, s.permissions.every((x) => x.here)], [true, false, true]); assert.deepEqual([row(s, CHAT).has, row(s, MEET).has], [['camera'], ['control']]);
    assert.equal(p.box, ''); assert.match(p.rows.join(), /Chatter Nothing allowed yet Can use Camera/); assert.equal(p.popup('Chatter').switches.length, 24);
    m = laptop(t, v, { shut: true }); await m.perms.act({ action: 'set', app: CHAT, permissions: ['camera'], allow: true }); s = await m.perms.state(); p = await screen(s);
    assert.deepEqual([s.access, s.fda], [false, true]); assert.equal(p.steps, true); assert.equal(p.button, 'OPEN FULL DISK ACCESS'); assert.equal(p.rows.length, 2); claimsNothing(p);
    assert.match(p.rows.join(), /Chatter You allow 1 of 24 Not known yet/); assert.doesNotMatch(p.popup('Chatter').text, /macOS (will|may) ask you|has this/);
    await p.press('#pmSettings'); assert.deepEqual(p.sent, [{ action: 'settings' }]); await assert.rejects(on(m), /Give Armor Full Disk Access first/);
  }
});
test('macOS 27 and any newer one, with Full Disk Access: judges only the four permissions it can see, and says the rest is hidden', async (t) => {
  for (const v of [27, 28, 40]) {
    const m = laptop(t, v, { own: null }), s = await m.perms.state(), p = await screen(s);
    assert.deepEqual([s.access, s.fda], [true, false]); assert.deepEqual(s.permissions.filter((x) => x.here).map((x) => x.id), FOUR); assert.deepEqual([row(s, CHAT).has, row(s, MEET).has], [[], ['control']]);
    assert.equal(p.steps, false); assert.match(p.lead, /4 of the 24 here: Screen recording, Keyboard and mouse, Control this Mac, All files/); assert.match(p.box, /Since macOS 27.*cannot see the other 20/); assert.match(p.box, PATH); assert.doesNotMatch(all(p), /Full Disk Access/);
    assert.match(p.rows.join(), /Chatter Nothing allowed yet None of these 4/); assert.match(p.rows.join(), /Meet Now Nothing allowed yet Can use Control this Mac/);
    const chat = p.popup('Chatter'); assert.deepEqual([...chat.switches].sort(), [...FOUR].sort()); assert.match(chat.text, /cannot see whether this app has any of the other 20\. It can ask for Contacts\. Look in System Settings/); assert.doesNotMatch(p.popup('Meet Now').text, /It can ask for/);
    await p.press('#pmSettings'); assert.deepEqual(p.sent, [{ action: 'privacy' }]);
  }
});
test('macOS 27 and newer: an old list left behind is not believed, and blocking says how much it covers and leaves the rest alone', async (t) => {
  for (const [v, own] of [[27, null], [27, [[CHAT, 'Camera']]], [28, null]]) {
    const m = laptop(t, v, { own, whole: [ARMOR, [MEET, 'Accessibility'], [MEET, 'Microphone'], [CHAT, 'ScreenCapture']] }); await m.perms.act({ action: 'set', app: CHAT, permissions: ['screen', 'camera'], allow: true });
    const { permissions: s } = await on(m), p = await screen(s); assert.deepEqual(m.ran, [['/usr/bin/tccutil', 'reset', 'Accessibility', MEET]]); assert.deepEqual([row(s, CHAT).has, row(s, MEET).has], [['screen'], []]);
    assert.deepEqual(m.said, ['App permission blocking is on for 4 of the 24 permissions', 'Took Control this Mac back from Meet Now']); assert.equal(s.problem, null); assert.equal(p.title, 'BLOCKING 4 OF 24'); assert.match(p.rows.join(), /Chatter You allow 1 of 4 Using Screen recording/); assert.match(p.rows.join(), /Meet Now All 4 blocked None of these 4/); assert.doesNotMatch(all(p), /Everything blocked|gets your information only/);
    await p.press('#pmPower'); p.popup('Meet Now'); for (const [button, allow] of [['#pmAllow', true], ['#pmBlock', false]]) { await p.press(button); assert.deepEqual(p.sent.at(-1), { action: 'set', app: MEET, permissions: FOUR, allow }); }
  }
});
test('macOS 27.3 keeps a permission for chosen apps only under a name of its own: the app is not said to have nothing, and it is taken back by the name tccutil knows', async (t) => {
  // As found in the list for the whole Mac on 27.3: the plain name refused, the new one "limited". macOS offers this choice first.
  const m = laptop(t, 27, { own: null, whole: [ARMOR, [CHAT, 'Accessibility', 0, 0], [CHAT, 'AccessibilityPerTarget', 0, 3], [MEET, 'PostEventPerTarget', 0, 3]] }), s = await m.perms.state(), p = await screen(s);
  assert.deepEqual([row(s, CHAT).has, row(s, MEET).has], [['control'], ['control']]); assert.match(p.rows.join(), /Chatter Nothing allowed yet Can use Control this Mac/); assert.match(p.lead, /2 apps will lose something/);
  assert.match(p.popup('Chatter').text, /Click, type and read inside other apps\. That can be all of them, or only the ones you chose\. It has this now/);
  const { permissions } = await on(m); assert.deepEqual(m.ran, [['/usr/bin/tccutil', 'reset', 'Accessibility', CHAT], ['/usr/bin/tccutil', 'reset', 'PostEvent', MEET]]);
  assert.deepEqual([row(permissions, CHAT).has, row(permissions, MEET).has], [[], []]); assert.ok(m.said.includes('Took Control this Mac back from Chatter')); assert.match((await screen(permissions)).rows.join(), /Chatter All 4 blocked None of these 4/);
});
test('macOS 27 and newer: a permission with a name Armor has never heard of is not called nothing, and not called blocked', async (t) => {
  for (const v of [27, 28]) {
    const m = laptop(t, v, { own: null, whole: [ARMOR, [CHAT, 'SomethingNew', 0, 3], [MEET, 'SomethingRefused', 0, 0], [MEET, 'DeveloperTool'], [MEET, 'Camera']] }), s = await m.perms.state(); assert.deepEqual(row(s, CHAT).has, []);
    assert.match((await screen(s)).rows.join(), /Chatter Nothing allowed yet Has something that Armor does not know ›,.*Meet Now Nothing allowed yet None of these 4 ›/); assert.match((await screen((await on(m)).permissions)).rows.join(), /Chatter Nothing allowed yet Has something that Armor does not know ›,.*Meet Now All 4 blocked None of these 4 ›/); assert.deepEqual(m.ran, []);
    const p = await screen(s), more = /macOS also lists something for this app that Armor does not know\. Look in System Settings, under Privacy & Security\.$/; assert.match(p.popup('Chatter').text, more); assert.doesNotMatch(p.popup('Meet Now').text, /macOS also lists/);
  }
  // The owner's own list is full of names that are not on the page, for iCloud and the like. On 15 and 26 they say nothing about an app, as before.
  for (const v of [15, 26]) assert.match((await screen(await laptop(t, v, { own: [[CHAT, 'Liverpool'], [CHAT, 'SomethingNew']], whole: [ARMOR] }).perms.state())).rows.join(), /Chatter Nothing allowed yet Nothing ›/);
});
test('a Mac where a work or school profile may give out permissions: Armor cannot see those, says so, and calls no app empty or blocked', async (t) => {
  const says = /A work or school profile may also give apps permissions on this Mac\. Armor cannot see or block those\.$/;
  for (const [v, profile] of [[15, 'file'], [26, 'file'], [27, 'file'], [27, 'table'], [28, 'table']]) {
    // Armor got Full Disk Access from the profile too, so the list itself names nobody who has it. It is the real list all the same.
    const m = laptop(t, v, { own: v < 27 ? [] : null, whole: [[MEET, 'Accessibility']], profile }), at = v + ' ' + profile; await m.perms.act({ action: 'set', app: CHAT, permissions: ['screen'], allow: true });
    let s = await m.perms.state(), p = await screen(s); assert.deepEqual([s.access, s.managed], [true, true], at); assert.match(p.lead, says, at); assert.match(p.rows.join(), /Meet Now Nothing allowed yet Can use Control this Mac ›,.*Chatter You allow 1 of \d+ Armor cannot tell ›/, at);
    s = (await on(m)).permissions; p = await screen(s); assert.deepEqual(m.ran, [['/usr/bin/tccutil', 'reset', 'Accessibility', MEET]], at); assert.match(p.lead, says, at); assert.match(p.rows.join(), /Meet Now Nothing allowed yet Armor cannot tell/, at);
  }
  for (const v of [26, 27]) { const s = await laptop(t, v).perms.state(); assert.equal(s.managed, false); assert.doesNotMatch((await screen(s)).lead, /profile/); }
  const s = await laptop(t, 27, { own: null, shut: true, profile: 'file' }).perms.state(); assert.equal(s.managed, false); assert.doesNotMatch((await screen(s)).lead, /profile/);
});
test('an app that still has something is never called blocked, on any version, and the owner is told what is left to do', async () => {
  for (const v of [15, 26, 27]) {
    const m = mac({ version: v, grants: [{ app: CHAT, service: 'Accessibility' }], refuse: () => true }), p = await screen((await on(m)).permissions);
    assert.match(p.rows.join(), /Chatter Nothing allowed yet macOS would not take back Control this Mac ›/); assert.match(p.rows.join(), v < 27 ? /Meet Now Everything blocked Nothing ›/ : /Meet Now All 4 blocked None of these 4 ›/);
    assert.match(p.popup('Chatter').text, /macOS would not take this back\. A work or school profile may control it\. If not, take it back yourself in System Settings, under Privacy & Security\./);
  }
});
test('a permission is described as what macOS really gives with it, and a switch is only promised where macOS asks', async (t) => {
  const see = 'See your screen, hear other apps, and read window names', apart = 'An app that may hear other apps but not see your screen is not shown here.', way = /macOS may ask you the next time it needs this\. If it does not, turn it on in System Settings, under Privacy & Security\./;
  for (const v of [26, 27]) {
    const m = laptop(t, v, { own: v < 27 ? [] : null, whole: [ARMOR, [MEET, 'ScreenCapture']] }); await m.perms.act({ action: 'set', app: CHAT, permissions: ['disk'], allow: true });
    const p = await screen(await m.perms.state()), meet = p.popup('Meet Now').text, chat = p.popup('Chatter').text; assert.ok(meet.includes(see)); assert.equal(meet.includes(apart), v >= 27); assert.doesNotMatch(meet, /cannot see whether it may also hear/); assert.match(chat, way); assert.doesNotMatch(chat, /macOS will ask/);
  }
});
test('macOS 27 and newer, without Full Disk Access: says it cannot look, shows the way, and does not pretend the switch would fix it', async (t) => {
  for (const v of [27, 28]) {
    const m = laptop(t, v, { own: null, shut: true }), s = await m.perms.state(), p = await screen(s);
    assert.deepEqual([s.access, s.fda, p.steps, p.power], [false, true, false, '']); assert.deepEqual(p.rows, []); claimsNothing(p); assert.match(p.box, /Since macOS 27/); assert.match(p.box, PATH); assert.match(p.box, /at most 4 of the 24: Screen recording/); assert.equal(p.button, 'OPEN SYSTEM SETTINGS');
    // It only works once Armor is opened again, and from 27.3 on only with the second of the two choices macOS offers. So "it is on, and macOS still says no" may only be said to someone who did both.
    assert.match(p.box, /click Full Disk Access, turn on Scripture Armor or add it with \+, then open Armor again\. If macOS offers Choose Folders, that is not enough: Armor needs Bypass System Protections\. If all of that is done and you still read this, macOS keeps these 4 to itself too\.$/);
    await assert.rejects(on(m), (e) => /cannot read/.test(e.message) && !/Full Disk Access/.test(e.message));
  }
});
test('a list that cannot be opened, or cannot be the one in use, is never believed, and Full Disk Access is not blamed for it', async (t) => {
  const broken = 'this is not a list';
  for (const [v, o] of [[15, { own: null }], [26, { own: broken }], [26, { whole: '' }], [27, { whole: null }], [27, { whole: broken }], [27, { whole: [] }], [28, { whole: null }], [28, { whole: '' }], [27, { whole: [[MEET, 'Accessibility']] }], [28, { whole: [[OWN_BUNDLE, 'SystemPolicyAllFiles', 0, 0], [MEET, 'Accessibility']] }], [0, { shut: true }], [26, { shut: 'EACCES' }], [27, { shut: 'EACCES' }]]) {
    const m = laptop(t, v, o), s = await m.perms.state(), p = await screen(s), at = v + ' ' + JSON.stringify(o);
    assert.deepEqual([s.access, s.fda, p.steps], [false, false, false], at); assert.deepEqual(p.rows, [], at); claimsNothing(p); assert.equal(p.lead, 'Armor cannot see or block what your apps may use right now.', at); assert.match(p.box, PATH, at); assert.equal(/Since macOS 27/.test(p.box), v >= 27, at); assert.doesNotMatch(all(p), /Full Disk Access/, at);
    await p.press('#pmSettings'); assert.deepEqual(p.sent, [{ action: 'privacy' }], at); await assert.rejects(on(m), (e) => !/Full Disk Access/.test(e.message), at); assert.deepEqual(m.ran, [], at);
  }
});
test('a list that is there but empty has been read, so saying that an app has nothing is true', async (t) => {
  for (const v of [15, 26]) { const s = await laptop(t, v, { own: [], whole: [] }).perms.state(), p = await screen(s); assert.deepEqual([s.access, s.fda, p.box], [true, false, '']); assert.match(p.rows.join(), /Chatter Nothing allowed yet Nothing/); assert.match(p.lead, /No app will lose anything/); }
  // The list for the whole Mac only opens with Full Disk Access, which is written in that list. So this is the emptiest a real one gets.
  const s = await laptop(t, 27, { own: null, whole: [ARMOR] }).perms.state(), p = await screen(s); assert.equal(s.access, true); assert.match(p.rows.join(), /Chatter Nothing allowed yet None of these 4/);
});
test('blocking that was on says it has stopped when the list can no longer be read, and can still be turned off', async (t) => {
  for (const v of [26, 27]) {
    const m = laptop(t, v); await on(m); m.blind = true; const lost = createAppPermissions({ identityDir: m.dir, platform: 'darwin', version: async () => v, apps: { list: async () => [{ id: CHAT, name: 'Chatter', asks: [] }] }, readGrants: async () => { throw Object.assign(new Error('no'), { code: 'NO_ACCESS', refused: true }); } });
    const p = await screen(await lost.state()); assert.equal(p.title, 'BLOCKING IS STOPPED'); assert.equal(p.power, 'TURN BLOCKING OFF'); claimsNothing(p);
  }
});
test('a saved list that was changed is reported on every version, without claiming that everything is blocked or sending the owner to a list that is not shown', async (t) => {
  const say = async (v, o) => { const m = laptop(t, v, o); await m.perms.act({ action: 'set', app: CHAT, permissions: ['screen'], allow: true }); const f = path.join(m.dir, 'app-permissions.json'); fs.writeFileSync(f, fs.readFileSync(f, 'utf8').replace('"screen"', '"disk"')); const s = await m.perms.state(); assert.equal(s.changed, true); return (await screen(s)).lead; };
  assert.match(await say(26), /does not match this installation.*Allow the apps you trust again\. An app gets your information only if you allow it here/); assert.match(await say(27, { own: null }), /does not match this installation.*Allow the apps you trust again\. An app gets these 4 only if you allow it here/);
  assert.equal(await say(27, { whole: null }), 'Armor cannot see or block what your apps may use right now.');
});
test('the page follows when the list can be read again, and closes an app it can no longer speak for', async (t) => {
  const state = (v, o) => laptop(t, v, { own: [], whole: [ARMOR], ...o }).perms.state();
  const p = await screen(await state(26, { shut: true })); assert.match(p.rows.join(), /Chatter Nothing allowed yet Not known yet/); assert.match((await p.next(await state(26))).rows.join(), /Chatter Nothing allowed yet Nothing/); assert.match((await p.next(await state(26, { profile: 'file' }))).rows.join(), /Chatter Nothing allowed yet Armor cannot tell/);
  const some = await state(27), w = await screen(some); w.popup('Chatter'); assert.equal((await w.next(some)).open, true); w.popup('Chatter'); assert.equal((await w.next(await state(27, { whole: null }))).open, false);
});
test('the version comes from macOS itself, is not guessed when macOS does not say, and is asked for again then', async () => {
  const v = await macVersion(); assert.ok(process.platform === 'darwin' ? v >= 14 : v === 0, String(v));
  const says = (out) => macVersion(async (...asked) => { assert.deepEqual(asked, ['/usr/bin/sw_vers', ['-productVersion']]); return out; });
  assert.deepEqual(await Promise.all(['15.7.2\n', '26.6\n', '27.0\n', '27.3.1\n', '28.0\n', '', 'x'].map(says)), [15, 26, 27, 27, 28, 0, 0]);
  let times = 0; const m = mac({ version: async () => (times++ ? 27 : 0) }), here = async () => (await m.perms.state()).permissions.filter((x) => x.here).length; assert.deepEqual([await here(), await here(), await here(), times], [24, 4, 4, 2]);
});
test('each button opens a page of System Settings that is there: from macOS 27 on, never the Full Disk Access link that Apple took away', async () => {
  const opened = async (version, action) => { const m = mac({ version }); await m.perms.act({ action }); assert.equal(m.ran.length, 1); assert.equal(m.ran[0][0], '/usr/bin/open'); return m.ran[0][1]; }, front = 'x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension';
  for (const v of [15, 26]) assert.match(await opened(v, 'settings'), /\?Privacy_AllFiles$/);
  for (const v of [0, 27, 28]) assert.equal(await opened(v, 'settings'), front);
  for (const v of [0, 15, 26, 27, 28]) { assert.equal(await opened(v, 'privacy'), front); assert.match(await opened(v, 'location'), /\?Privacy_LocationServices$/); }
  assert.match(PERMISSIONS_MARKUP, /System Settings, under Privacy &amp; Security, Location Services/);
});
test('app details come from the app’s own info file', () => {
  const a = parseInfo('<dict><key>CFBundleIdentifier</key><string>a.b</string><key>CFBundleName</key><string>A &amp; B</string><key>NSCameraUsageDescription</key><string>x</string></dict>');
  assert.deepEqual([a.id, a.name, a.asks], ['a.b', 'A & B', ['camera']]); assert.equal(parseInfo('<dict></dict>'), null);
});

// Changes this computer's own permission record, so it only runs on a throwaway build machine.
test('on a real Mac: macOS itself takes the permission back, and leaves the allowed one', { skip: !(process.platform === 'darwin' && process.env.ARMOR_REAL_TCC_TEST === '1') && 'needs a throwaway Mac' }, async () => {
  const part = (await macVersion()) >= 27; // from macOS 27 on only the list for the whole Mac is in reach
  const { execFileSync } = await import('node:child_process'), home = os.homedir(), id = 'org.ronininc.armor-permission-test', app = path.join(home, 'Applications', 'Armor Permission Test.app');
  fs.mkdirSync(path.join(app, 'Contents', 'MacOS'), { recursive: true });
  fs.writeFileSync(path.join(app, 'Contents', 'Info.plist'), `<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>CFBundleIdentifier</key><string>${id}</string><key>CFBundleName</key><string>Armor Permission Test</string><key>CFBundleExecutable</key><string>t</string><key>CFBundlePackageType</key><string>APPL</string><key>NSCameraUsageDescription</key><string>t</string></dict></plist>`);
  fs.writeFileSync(path.join(app, 'Contents', 'MacOS', 't'), '#!/bin/sh\n', { mode: 0o755 });
  execFileSync('/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister', ['-f', app]);
  const rel = 'Library/Application Support/com.apple.TCC/TCC.db', give = (db, service, root) => { const sql = `INSERT OR REPLACE INTO access (service,client,client_type,auth_value,auth_reason,auth_version,indirect_object_identifier,flags) VALUES ('kTCCService${service}','${id}',0,2,2,1,'UNUSED',0);`; root ? execFileSync('sudo', ['/usr/bin/sqlite3', db, sql]) : execFileSync('/usr/bin/sqlite3', [db, sql]); };
  const mine = path.join(home, rel), whole = '/' + rel; if (!part) for (const s of ['Camera', 'AddressBook', 'Microphone']) give(mine, s);
  for (const s of ['ScreenCapture', 'Accessibility', ...(part ? ['ListenEvent'] : [])]) give(whole, s, true);
  const has = async () => (await readMacGrants({ part })).filter((g) => g.app === id).map((g) => g.service).sort();
  assert.deepEqual(await has(), part ? ['Accessibility', 'ListenEvent', 'ScreenCapture'] : ['Accessibility', 'AddressBook', 'Camera', 'Microphone', 'ScreenCapture']);
  const dir = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'perm-')), 'vault'), said = []; createIdentity(dir); const others = (await readMacGrants({ part })).filter((g) => g.app !== id).length;
  const perms = createAppPermissions({ identityDir: dir, feed: (_t, m) => said.push(m), readGrants: async (o) => (await readMacGrants(o)).filter((g) => g.app === id) });
  const listed = (await createMacApps().list()).find((a) => a.id === id); assert.equal(listed?.name, 'Armor Permission Test');
  await perms.act({ action: 'set', app: id, permissions: [part ? 'keyboard' : 'microphone'], allow: true }); await perms.act({ action: 'power', on: true });
  assert.deepEqual(await has(), [part ? 'ListenEvent' : 'Microphone'], said.join('; ')); assert.equal((await readMacGrants({ part })).filter((g) => g.app !== id).length, others, 'no other app lost anything');
  const seen = await perms.state(); assert.deepEqual([seen.access, seen.permissions.filter((p) => p.here).length], [true, part ? 4 : 24], 'what is in reach on this version');
  const real = createMacApps(), withIcon = (await real.list()).find((a) => a.id === 'com.apple.Safari') ?? (await real.list()).find((a) => a.icon); assert.match(await real.icon(withIcon), /^data:image\/png;base64,/);
});
