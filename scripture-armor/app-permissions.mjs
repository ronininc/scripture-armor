// Keeps apps out of personal information unless the owner allows it here.
//
// macOS keeps its own record of which app may use what (TCC). An app that has a permission there still has to be
// allowed on Armor's PERMISSIONS page. If it is not, Armor asks macOS to take the permission back with macOS's own
// tool, tccutil. Armor reads the record and never writes to it, and it cannot give an app a permission.
//
// Limits, said on the page too: this runs while Armor is open, there is a moment between an app being given a
// permission and Armor taking it back, and macOS has no permission at all for things like the serial number.
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { loadIdentity, macEqualHex } from './armor.mjs';

const P = (id, label, what, services, asks = []) => Object.freeze({ id, label, what, services, asks });
export const PERMISSIONS = Object.freeze([
  P('contacts', 'Contacts', 'Names, numbers and addresses', ['AddressBook'], ['NSContactsUsageDescription']),
  P('calendar', 'Calendar', 'Your events and who is in them', ['Calendar'], ['NSCalendarsUsageDescription', 'NSCalendarsFullAccessUsageDescription', 'NSCalendarsWriteOnlyAccessUsageDescription']),
  P('reminders', 'Reminders', 'Your lists', ['Reminders'], ['NSRemindersUsageDescription', 'NSRemindersFullAccessUsageDescription']),
  P('photos', 'Photos', 'Your pictures, and the place and time saved inside them', ['Photos', 'PhotosAdd'], ['NSPhotoLibraryUsageDescription', 'NSPhotoLibraryAddUsageDescription']),
  P('camera', 'Camera', 'See through the camera', ['Camera'], ['NSCameraUsageDescription']),
  P('microphone', 'Microphone', 'Listen through the microphone', ['Microphone'], ['NSMicrophoneUsageDescription']),
  P('screen', 'Screen recording', 'See your screen, hear other apps, and read window names', ['ScreenCapture', 'AudioCapture'], ['NSScreenCaptureUsageDescription', 'NSAudioCaptureUsageDescription']),
  P('keyboard', 'Keyboard and mouse', 'Read what you type in other apps', ['ListenEvent']),
  P('control', 'Control this Mac', 'Click, type and read inside other apps', ['Accessibility', 'PostEvent']),
  P('automation', 'Run other apps', 'Give orders to other apps and read their answers', ['AppleEvents'], ['NSAppleEventsUsageDescription']),
  P('disk', 'All files', 'Everything on the disk, with mail, messages and backups', ['SystemPolicyAllFiles', 'SystemPolicySysAdminFiles'], ['NSSystemAdministrationUsageDescription']),
  P('desktop', 'Desktop folder', 'Files on your desktop', ['SystemPolicyDesktopFolder'], ['NSDesktopFolderUsageDescription']),
  P('documents', 'Documents folder', 'Files in Documents', ['SystemPolicyDocumentsFolder'], ['NSDocumentsFolderUsageDescription']),
  P('downloads', 'Downloads folder', 'Files in Downloads', ['SystemPolicyDownloadsFolder'], ['NSDownloadsFolderUsageDescription']),
  P('drives', 'Other drives', 'USB and network drives', ['SystemPolicyRemovableVolumes', 'SystemPolicyNetworkVolumes'], ['NSRemovableVolumesUsageDescription', 'NSNetworkVolumesUsageDescription']),
  P('cloud', 'Cloud files', 'Files kept by cloud storage apps', ['FileProviderDomain'], ['NSFileProviderDomainUsageDescription']),
  P('appdata', 'Other apps’ data', 'What other apps have saved', ['SystemPolicyAppData']),
  P('appchange', 'Change other apps', 'Update or delete other apps', ['SystemPolicyAppBundles']),
  P('speech', 'Speech recognition', 'Send your voice to be turned into text', ['SpeechRecognition'], ['NSSpeechRecognitionUsageDescription']),
  P('bluetooth', 'Bluetooth', 'Find devices around you', ['BluetoothAlways'], ['NSBluetoothAlwaysUsageDescription']),
  P('music', 'Media library', 'Your music and what you play', ['MediaLibrary'], ['NSAppleMusicUsageDescription']),
  P('home', 'Home', 'Your smart home devices', ['Willow'], ['NSHomeKitUsageDescription']),
  P('focus', 'Focus status', 'Whether you are on Do Not Disturb', ['FocusStatus'], ['NSFocusStatusUsageDescription']),
  P('motion', 'Motion', 'Movement and fitness', ['Motion'], ['NSMotionUsageDescription']),
]);
const BY_SERVICE = new Map(PERMISSIONS.flatMap((p) => p.services.map((s) => [s, p.id])));
const BY_ID = new Map(PERMISSIONS.map((p) => [p.id, p]));
export const OWN_BUNDLE = 'org.ronininc.scripture-armor';
const SETTINGS_URL = 'x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles';
const LOCATION_URL = 'x-apple.systempreferences:com.apple.preference.security?Privacy_LocationServices';

// `tccutil reset Camera` with no app name takes the camera from EVERY app, so a name must always be there and be one.
const validApp = (id) => typeof id === 'string' && id.length <= 200 && /^[A-Za-z0-9][A-Za-z0-9_-]*(\.[A-Za-z0-9_-]+)+$/.test(id);
export function resetArgs(service, app) {
  if (!BY_SERVICE.has(service)) throw new Error('Unknown permission.');
  if (!validApp(app)) throw new Error('That is not an app name.');
  return ['reset', service, app];
}

const run = (file, args, opts = {}) => new Promise((resolve, reject) => execFile(file, args, { timeout: 15_000, maxBuffer: 4 * 1024 * 1024, ...opts }, (e, out, err) => (e ? reject(Object.assign(e, { said: String(err || out || '').trim() })) : resolve(out))));

/** What macOS has granted: [{ app, service }]. Throws { code: 'NO_ACCESS' } until Armor has Full Disk Access. */
export async function readMacGrants({ home = os.homedir(), files } = {}) {
  const { DatabaseSync } = await import('node:sqlite');
  const rel = 'Library/Application Support/com.apple.TCC/TCC.db', out = [];
  for (const file of files ?? [path.join(home, rel), path.join('/', rel)]) {
    let db;
    try {
      db = new DatabaseSync(file, { readOnly: true, timeout: 2000 });
      for (const r of db.prepare('SELECT service, client, client_type, auth_value FROM access').all()) {
        // 0 is refused and 1 is not decided. Anything above that lets the app in, "limited" too.
        if (Number(r.auth_value) < 2) continue;
        const service = String(r.service).replace(/^kTCCService/, '');
        if (BY_SERVICE.has(service)) out.push({ app: String(r.client), service, program: Number(r.client_type) === 1 });
      }
    } catch (e) {
      throw Object.assign(new Error('macOS will not let Armor read the permission list yet.'), { code: 'NO_ACCESS', cause: e });
    } finally { db?.close(); }
  }
  return out;
}

const unxml = (s) => s.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&amp;/g, '&');
export function parseInfo(xml) {
  const text = (key) => { const m = new RegExp(`<key>${key}</key>\\s*<string>([^<]*)</string>`).exec(xml); return m ? unxml(m[1]).trim() : ''; };
  const id = text('CFBundleIdentifier'); if (!validApp(id)) return null;
  return { id, name: text('CFBundleDisplayName') || text('CFBundleName'), icon: text('CFBundleIconFile'), asks: PERMISSIONS.filter((p) => p.asks.some((k) => xml.includes(`<key>${k}</key>`))).map((p) => p.id) };
}

/** Finds installed apps. Info files are only read again when they change. */
export function createMacApps({ home = os.homedir(), roots, exec = run } = {}) {
  const dirs = roots ?? ['/Applications', path.join(home, 'Applications'), '/System/Applications'], seen = new Map();
  let list = [], at = 0, busy = null;
  async function scan() {
    const found = [];
    const walk = (dir, depth) => {
      let names; try { names = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
      for (const e of names) {
        const full = path.join(dir, e.name);
        if (e.name.endsWith('.app')) found.push(full); else if (e.isDirectory() && depth > 0 && !e.name.startsWith('.')) walk(full, depth - 1);
      }
    };
    for (const d of dirs) walk(d, 1);
    const queue = [...found], apps = new Map();
    await Promise.all(Array.from({ length: 6 }, async () => {
      for (let app; (app = queue.shift());) {
        const info = path.join(app, 'Contents', 'Info.plist'); let stamp;
        try { stamp = fs.statSync(info).mtimeMs; } catch { continue; }
        let hit = seen.get(app);
        if (hit?.stamp !== stamp) {
          let parsed = null; try { parsed = parseInfo(String(await exec('/usr/bin/plutil', ['-convert', 'xml1', '-o', '-', info]))); } catch {}
          hit = { stamp, parsed }; seen.set(app, hit);
        }
        if (hit.parsed && !apps.has(hit.parsed.id)) apps.set(hit.parsed.id, { ...hit.parsed, name: hit.parsed.name || path.basename(app, '.app'), path: app });
      }
    }));
    list = [...apps.values()]; at = Date.now(); return list;
  }
  return {
    list: async () => (at && Date.now() - at < 30_000 ? list : (busy ??= scan().finally(() => { busy = null; }))),
    async icon(app) {
      const res = path.join(app.path, 'Contents', 'Resources'), name = app.icon && path.basename(app.icon); if (!name) return null;
      const file = path.join(res, name.endsWith('.icns') ? name : name + '.icns'); if (!fs.existsSync(file)) return null;
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-icon-'));
      try { const out = path.join(dir, 'i.png'); await exec('/usr/bin/sips', ['-s', 'format', 'png', '-z', '96', '96', file, '--out', out]); const b = fs.readFileSync(out); return b.length < 200_000 ? 'data:image/png;base64,' + b.toString('base64') : null; }
      catch { return null; } finally { fs.rmSync(dir, { recursive: true, force: true }); }
    },
  };
}

export function createAppPermissions({ identityDir, feed = () => {}, platform = process.platform, apps = createMacApps(), readGrants = readMacGrants, exec = run, now = Date.now, everyMs = 4000 }) {
  const file = path.join(identityDir, 'app-permissions.json'), supported = platform === 'darwin';
  const icons = new Map(), refused = new Map();
  let timer = null, busy = null, again = false, lastSweep = null, problem = null, warned = false, wasOn = false;

  // The list is signed with this installation's own key, so another program cannot quietly allow itself.
  const tag = (doc) => { const me = loadIdentity(identityDir); if (!me) throw new Error('Activate Scripture Armor first.'); return crypto.createHmac('sha256', Buffer.from(crypto.hkdfSync('sha256', String(me.kem_priv), '', 'armor app permissions v1', 32))).update(JSON.stringify([doc.v, doc.on, doc.allow])).digest('hex'); };
  function rules() {
    let raw; try { raw = fs.readFileSync(file, 'utf8'); } catch (e) { if (e.code !== 'ENOENT') throw e; raw = null; }
    if (raw === null && !wasOn) return { v: 1, on: false, allow: {} };
    try { const d = JSON.parse(raw), good = tag(d); if (d.v === 1 && macEqualHex(d.mac, good)) { warned = false; wasOn = d.on; return d; } } catch (e) { if (/Activate/.test(e.message)) throw e; }
    if (!warned) { warned = true; feed('permission-warning', 'The app permission list does not match this installation’s key, so it is not trusted. Every app is blocked until you allow it again.'); }
    return { v: 1, on: true, allow: {}, changed: true };
  }
  function save({ on, allow }) {
    const doc = { v: 1, on, allow }; doc.mac = tag(doc);
    const tmp = file + '.' + crypto.randomBytes(6).toString('hex');
    fs.writeFileSync(tmp, JSON.stringify(doc), { mode: 0o600, flag: 'wx' }); fs.renameSync(tmp, file); wasOn = on;
  }
  const allowed = (r, app, perm) => Object.hasOwn(r.allow, app) && r.allow[app].includes(perm);

  // Apple's background parts are not apps and macOS runs on them. Apple's own apps are treated like any other.
  const leaveAlone = (g, known) => g.program || g.app === OWN_BUNDLE || !validApp(g.app) || (g.app.startsWith('com.apple.') && !known.has(g.app));

  async function sweepOnce() {
    const r = rules(); if (!r.on) return;
    const list = await apps.list(), known = new Map(list.map((a) => [a.id, a])), nameOf = (id) => known.get(id)?.name || id;
    const due = (await readGrants()).filter((g) => !leaveAlone(g, known) && !allowed(r, g.app, BY_SERVICE.get(g.service)) && !(refused.get(g.app + ' ' + g.service)?.until > now()));
    for (const g of due) {
      // The owner may have just allowed it.
      if (allowed(rules(), g.app, BY_SERVICE.get(g.service))) continue;
      try { await exec('/usr/bin/tccutil', resetArgs(g.service, g.app)); g.done = true; }
      catch (e) { g.why = e.said || e.message; }
    }
    if (!due.length) return;
    const left = new Set((await readGrants()).map((g) => g.app + ' ' + g.service)), told = new Set();
    for (const g of due) {
      const key = g.app + ' ' + g.service, label = BY_ID.get(BY_SERVICE.get(g.service)).label;
      if (g.done && !left.has(key)) { refused.delete(key); if (!told.has(g.app + label)) { told.add(g.app + label); feed('permission-blocked', `Took ${label} back from ${nameOf(g.app)}`); } }
      else { if (!refused.has(key)) feed('permission-warning', `macOS would not take ${label} back from ${nameOf(g.app)}`); refused.set(key, { until: now() + 60_000 }); }
    }
  }
  function sweep() {
    if (!supported) return Promise.resolve();
    if (busy) { again = true; return busy; }
    return (busy = (async () => {
      do { again = false; try { await sweepOnce(); problem = null; lastSweep = new Date(now()).toISOString(); } catch (e) { problem = e.code === 'NO_ACCESS' ? 'no-access' : e.message; } } while (again);
    })().finally(() => { busy = null; }));
  }

  async function state() {
    if (!supported) return { supported: false };
    const r = rules(), list = await apps.list(); let grants = null, reading = null;
    try { grants = await readGrants(); } catch (e) { reading = e.code === 'NO_ACCESS' ? 'no-access' : e.message; }
    const known = new Map(list.map((a) => [a.id, a])), rows = new Map(list.map((a) => [a.id, { id: a.id, name: a.name, installed: true, asks: a.asks }]));
    const has = new Map(), programs = new Set();
    for (const g of grants ?? []) {
      if (g.program) { programs.add(g.app); continue; }
      if (leaveAlone(g, known) && g.app !== OWN_BUNDLE) continue;
      if (!rows.has(g.app)) rows.set(g.app, { id: g.app, name: g.app, installed: false, asks: [] });
      if (!has.has(g.app)) has.set(g.app, new Set()); has.get(g.app).add(BY_SERVICE.get(g.service));
    }
    rows.delete(OWN_BUNDLE);
    const stuck = (id, perm) => BY_ID.get(perm).services.some((s) => refused.has(id + ' ' + s));
    return {
      supported: true, on: r.on, access: reading === null, problem: reading ?? problem, changed: r.changed === true, lastSweep,
      permissions: PERMISSIONS.map(({ id, label, what }) => ({ id, label, what })),
      apps: [...rows.values()].map((a) => { const h = [...(has.get(a.id) ?? [])]; return { ...a, has: h, allowed: Object.hasOwn(r.allow, a.id) ? r.allow[a.id] : [], stuck: h.filter((p) => stuck(a.id, p)) }; }).sort((a, b) => a.name.localeCompare(b.name)),
      programs: [...programs].map((p) => path.basename(p)).sort(),
    };
  }

  async function act(input) {
    if (!supported) throw new Error('App permissions work on a Mac for now.');
    if (input?.action === 'settings' || input?.action === 'location') { await exec('/usr/bin/open', [input.action === 'settings' ? SETTINGS_URL : LOCATION_URL]); return {}; }
    const r = rules();
    if (input?.action === 'power') {
      if (typeof input.on !== 'boolean') throw new Error('Choose on or off.');
      if (input.on) await readGrants().catch((e) => { throw e.code === 'NO_ACCESS' ? new Error('Give Armor Full Disk Access first, then turn this on.') : e; });
      save({ on: input.on, allow: r.allow }); feed('permission-warning', input.on ? 'App permission blocking is on' : 'App permission blocking is off');
    } else if (input?.action === 'set') {
      if (!validApp(input.app) || input.app === OWN_BUNDLE) throw new Error('That is not an app on this list.');
      const picked = Array.isArray(input.permissions) ? [...new Set(input.permissions)] : [];
      if (!picked.length || !picked.every((p) => BY_ID.has(p)) || typeof input.allow !== 'boolean') throw new Error('Choose a permission.');
      const keep = new Set(Object.hasOwn(r.allow, input.app) ? r.allow[input.app] : []);
      for (const p of picked) { if (input.allow) keep.add(p); else keep.delete(p); }
      const allow = { ...r.allow }; delete allow[input.app]; if (keep.size) allow[input.app] = PERMISSIONS.map((p) => p.id).filter((p) => keep.has(p));
      save({ on: r.on, allow });
      for (const key of refused.keys()) if (key.startsWith(input.app + ' ')) refused.delete(key);
    } else throw new Error('Unknown choice.');
    await sweep(); return { permissions: await state() };
  }

  async function icon(id) {
    if (!supported || !validApp(id)) return null;
    if (!icons.has(id)) { const app = (await apps.list()).find((a) => a.id === id); if (!app) return null; icons.set(id, apps.icon(app)); }
    return icons.get(id);
  }
  return Object.freeze({
    state, act, icon, sweep,
    start() { if (!supported || timer) return; const tick = () => { if (wasOn || fs.existsSync(file)) void sweep(); }; tick(); timer = setInterval(tick, everyMs); timer.unref?.(); },
    stop() { clearInterval(timer); timer = null; },
  });
}
