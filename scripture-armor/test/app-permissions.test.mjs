import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { createIdentity } from '../armor.mjs';
import { OWN_BUNDLE, PERMISSIONS, createAppPermissions, createMacApps, parseInfo, readMacGrants, resetArgs } from '../app-permissions.mjs';

const CHAT = 'app.example.chat', MEET = 'app.example.meet';
function mac({ grants, refuse = () => false, platform = 'darwin', home } = {}) {
  const dir = home ?? path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'perm-')), 'vault'); if (!home) createIdentity(dir);
  const m = { dir, grants: grants ?? [{ app: CHAT, service: 'AddressBook' }, { app: CHAT, service: 'Camera' }, { app: MEET, service: 'Camera' }], ran: [], said: [], blind: false, clock: Date.now() };
  m.perms = createAppPermissions({
    identityDir: dir, platform, now: () => m.clock, feed: (type, text) => m.said.push(text),
    apps: { list: async () => [{ id: CHAT, name: 'Chatter', asks: ['contacts'] }, { id: MEET, name: 'Meet Now', asks: [] }], icon: async () => 'data:image/png;base64,AA==' },
    readGrants: async () => { if (m.blind) throw Object.assign(new Error('no'), { code: 'NO_ACCESS' }); return m.grants.map((g) => ({ ...g })); },
    exec: async (file, args) => { m.ran.push([file, ...args]); if (args[0] === 'reset') { if (refuse(args)) throw Object.assign(new Error('failed'), { said: 'managed' }); m.grants = m.grants.filter((g) => !(g.service === args[1] && g.app === args[2])); } return ''; },
  });
  return m;
}
const on = (m) => m.perms.act({ action: 'power', on: true }), row = (s, id) => s.apps.find((a) => a.id === id);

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
  const f = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'tcc-')), 'TCC.db'), d = new DatabaseSync(f);
  d.exec('CREATE TABLE access (service TEXT, client TEXT, client_type INTEGER, auth_value INTEGER)'); const add = d.prepare('INSERT INTO access VALUES (?,?,?,?)');
  add.run('kTCCServiceCamera', 'a.no', 0, 0); add.run('kTCCServiceCamera', 'a.unknown', 0, 1); add.run('kTCCServiceCamera', 'a.yes', 0, 2); add.run('kTCCServicePhotos', 'a.some', 0, 3); add.run('kTCCServiceLiverpool', 'a.other', 0, 2); add.run('kTCCServiceCamera', '/bin/x', 1, 2); d.close();
  assert.deepEqual((await readMacGrants({ files: [f] })).map((g) => g.app), ['a.yes', 'a.some', '/bin/x']);
  await assert.rejects(readMacGrants({ files: [f + '-none'] }), { code: 'NO_ACCESS' });
});
test('app details come from the app’s own info file', () => {
  const a = parseInfo('<dict><key>CFBundleIdentifier</key><string>a.b</string><key>CFBundleName</key><string>A &amp; B</string><key>NSCameraUsageDescription</key><string>x</string></dict>');
  assert.deepEqual([a.id, a.name, a.asks], ['a.b', 'A & B', ['camera']]); assert.equal(parseInfo('<dict></dict>'), null);
});

// Changes this computer's own permission record, so it only runs on a throwaway build machine.
test('on a real Mac: macOS itself takes the permission back, and leaves the allowed one', { skip: !(process.platform === 'darwin' && process.env.ARMOR_REAL_TCC_TEST === '1') && 'needs a throwaway Mac' }, async () => {
  const { execFileSync } = await import('node:child_process'), home = os.homedir(), id = 'org.ronininc.armor-permission-test', app = path.join(home, 'Applications', 'Armor Permission Test.app');
  fs.mkdirSync(path.join(app, 'Contents', 'MacOS'), { recursive: true });
  fs.writeFileSync(path.join(app, 'Contents', 'Info.plist'), `<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>CFBundleIdentifier</key><string>${id}</string><key>CFBundleName</key><string>Armor Permission Test</string><key>CFBundleExecutable</key><string>t</string><key>CFBundlePackageType</key><string>APPL</string><key>NSCameraUsageDescription</key><string>t</string></dict></plist>`);
  fs.writeFileSync(path.join(app, 'Contents', 'MacOS', 't'), '#!/bin/sh\n', { mode: 0o755 });
  execFileSync('/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister', ['-f', app]);
  const rel = 'Library/Application Support/com.apple.TCC/TCC.db', give = (db, service, root) => { const sql = `INSERT OR REPLACE INTO access (service,client,client_type,auth_value,auth_reason,auth_version,indirect_object_identifier,flags) VALUES ('kTCCService${service}','${id}',0,2,2,1,'UNUSED',0);`; root ? execFileSync('sudo', ['/usr/bin/sqlite3', db, sql]) : execFileSync('/usr/bin/sqlite3', [db, sql]); };
  const mine = path.join(home, rel), whole = '/' + rel; for (const s of ['Camera', 'AddressBook', 'Microphone']) give(mine, s); give(whole, 'ScreenCapture', true); give(whole, 'Accessibility', true);
  const has = async () => (await readMacGrants()).filter((g) => g.app === id).map((g) => g.service).sort();
  assert.deepEqual(await has(), ['Accessibility', 'AddressBook', 'Camera', 'Microphone', 'ScreenCapture']);
  const dir = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'perm-')), 'vault'), said = []; createIdentity(dir); const others = (await readMacGrants()).filter((g) => g.app !== id).length;
  const perms = createAppPermissions({ identityDir: dir, feed: (_t, m) => said.push(m), readGrants: async () => (await readMacGrants()).filter((g) => g.app === id) });
  const listed = (await createMacApps().list()).find((a) => a.id === id); assert.equal(listed?.name, 'Armor Permission Test');
  await perms.act({ action: 'set', app: id, permissions: ['microphone'], allow: true }); await perms.act({ action: 'power', on: true });
  assert.deepEqual(await has(), ['Microphone'], said.join('; ')); assert.equal((await readMacGrants()).filter((g) => g.app !== id).length, others, 'no other app lost anything');
  const real = createMacApps(), withIcon = (await real.list()).find((a) => a.id === 'com.apple.Safari') ?? (await real.list()).find((a) => a.icon); assert.match(await real.icon(withIcon), /^data:image\/png;base64,/);
});
