// Keeps apps out of personal information unless the owner allows it here.
//
// macOS keeps its own record of which app may use what (TCC). An app that has a permission there still has to be
// allowed on Armor's PERMISSIONS page. If it is not, Armor asks macOS to take the permission back with macOS's own
// tool, tccutil. Armor reads the record and never writes to it, and it cannot give an app a permission.
//
// Limits, said on the page too: this runs while Armor is open, there is a moment between an app being given a
// permission and Armor taking it back, and macOS has no permission at all for things like the serial number. From
// macOS 27 on, apps can open only a small part of the record, so there Armor sees and blocks only that part.
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { loadIdentity, macEqualHex } from './armor.mjs';

const P = (id, label, what, services, asks = [], on27 = what) => Object.freeze({ id, label, what, services, asks, on27 });
export const PERMISSIONS = Object.freeze([
  P('contacts', 'Contacts', 'Names, numbers and addresses', ['AddressBook'], ['NSContactsUsageDescription']),
  P('calendar', 'Calendar', 'Your events and who is in them', ['Calendar'], ['NSCalendarsUsageDescription', 'NSCalendarsFullAccessUsageDescription', 'NSCalendarsWriteOnlyAccessUsageDescription']),
  P('reminders', 'Reminders', 'Your lists', ['Reminders'], ['NSRemindersUsageDescription', 'NSRemindersFullAccessUsageDescription']),
  P('photos', 'Photos', 'Your pictures, and the place and time saved inside them', ['Photos', 'PhotosAdd'], ['NSPhotoLibraryUsageDescription', 'NSPhotoLibraryAddUsageDescription']),
  P('camera', 'Camera', 'See through the camera', ['Camera'], ['NSCameraUsageDescription']),
  P('microphone', 'Microphone', 'Listen through the microphone', ['Microphone'], ['NSMicrophoneUsageDescription']),
  P('screen', 'Screen recording', 'See your screen, hear other apps, and read window names', ['ScreenCapture', 'AudioCapture'], ['NSScreenCaptureUsageDescription', 'NSAudioCaptureUsageDescription'], 'See your screen, hear other apps, and read window names. An app that may hear other apps but not see your screen is not shown here.'),
  P('keyboard', 'Keyboard and mouse', 'Read what you type in other apps', ['ListenEvent']),
  P('control', 'Control this Mac', 'Click, type and read inside other apps', ['Accessibility', 'PostEvent'], [], 'Click, type and read inside other apps. That can be all of them, or only the ones you chose.'),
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
// The record is two files: the owner's own, and one for the whole Mac. From macOS 27 on no app can open the owner's own, not
// even with Full Disk Access (Apple's macOS 27 release notes, under TCC). Makers of similar tools find that the other one still
// opens with it, on 27.3 too. Apple does not promise that, so it is tried and never assumed. These are the permissions kept in
// that one, and `on27` is what to say about a permission there.
const WHOLE_MAC = new Set(['ScreenCapture', 'ListenEvent', 'Accessibility', 'PostEvent', 'SystemPolicyAllFiles']);
// Also kept in that one, and not on the page: running unsigned programs, and watching the Mac for security.
const NOT_LISTED = new Set(['DeveloperTool', 'EndpointSecurityClient']);
const IN_REACH = new Set(PERMISSIONS.filter((p) => p.services.some((s) => WHOLE_MAC.has(s))).map((p) => p.id));
export const OWN_BUNDLE = 'org.ronininc.scripture-armor';
// Apple took this link away in macOS 27.3 (its release notes, under System Settings). The page above it, Privacy & Security, still opens.
const SETTINGS_URL = 'x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles';
const PRIVACY_URL = 'x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension';
const LOCATION_URL = 'x-apple.systempreferences:com.apple.preference.security?Privacy_LocationServices';

// `tccutil reset Camera` with no app name takes the camera from EVERY app, so a name must always be there and be one.
const validApp = (id) => typeof id === 'string' && id.length <= 200 && /^[A-Za-z0-9][A-Za-z0-9_-]*(\.[A-Za-z0-9_-]+)+$/.test(id);
export function resetArgs(service, app) {
  if (!BY_SERVICE.has(service)) throw new Error('Unknown permission.');
  if (!validApp(app)) throw new Error('That is not an app name.');
  return ['reset', service, app];
}

const run = (file, args, opts = {}) => new Promise((resolve, reject) => execFile(file, args, { timeout: 15_000, maxBuffer: 4 * 1024 * 1024, ...opts }, (e, out, err) => (e ? reject(Object.assign(e, { said: String(err || out || '').trim() })) : resolve(out))));

/** The first number of the macOS version: 27 for 27.3.1, and 0 when macOS does not say. */
export const macVersion = (exec = run) => exec('/usr/bin/sw_vers', ['-productVersion']).then((out) => Number.parseInt(out, 10) || 0, () => 0);

/**
 * What macOS has granted: [{ app, service }]. `part` reads only the list for the whole Mac, for macOS 27 and newer; an old copy
 * of the owner's own may be left behind there and is not believed. The answer also has `managed`, when a work or school profile
 * may give out more than the list shows, and `unknown`, the apps with a permission in it that has a name new to Armor.
 * Throws { code: 'NO_ACCESS', refused } when it could not look. Only `refused` is something Full Disk Access can help with: a
 * list that is missing or broken stays so.
 */
export async function readMacGrants({ home = os.homedir(), root = '/', part = false } = {}) {
  const { DatabaseSync } = await import('node:sqlite');
  const rel = 'Library/Application Support/com.apple.TCC/TCC.db', out = Object.assign([], { managed: false, unknown: new Set() });
  for (const file of part ? [path.join(root, rel)] : [path.join(home, rel), path.join(root, rel)]) {
    let db, refused = false;
    try {
      // The database says the same for a file it may not open and one that is not there, so macOS is asked first. EPERM is what it
      // says without Full Disk Access. EACCES would be about who owns the file, and that switch does not change it.
      try { fs.closeSync(fs.openSync(file)); } catch (e) { refused = e.code === 'EPERM'; throw e; }
      db = new DatabaseSync(file, { readOnly: true, timeout: 2000 });
      const rows = db.prepare('SELECT service, client, client_type, auth_value FROM access').all();
      // What a profile gives out is not in the list: it is in a file next to it, and from macOS 27 on also in a table of its own.
      let overrides = []; try { overrides = db.prepare('SELECT 1 FROM managed_overrides LIMIT 1').all(); } catch {}
      out.managed ||= overrides.length > 0 || fs.existsSync(path.join(path.dirname(file), 'MDMOverrides.plist'));
      // This list only opens with Full Disk Access, and who has that is written in it, unless a profile gave it. One where nobody has it is an old or empty copy.
      if (part && !out.managed && !rows.some((r) => r.service === 'kTCCServiceSystemPolicyAllFiles' && Number(r.auth_value) >= 2)) throw new Error('This is not the list in use.');
      for (const r of rows) {
        // 0 is refused and 1 is not decided. Anything above that lets the app in, "limited" too.
        if (Number(r.auth_value) < 2) continue;
        // From macOS 27.3 on, a permission for chosen apps only has PerTarget behind its name. tccutil takes both back by the name without it.
        const app = String(r.client), service = String(r.service).replace(/^kTCCService|PerTarget$/g, '');
        if ((part ? WHOLE_MAC : BY_SERVICE).has(service)) out.push({ app, service, program: Number(r.client_type) === 1 });
        else if (part && !BY_SERVICE.has(service) && !NOT_LISTED.has(service)) out.unknown.add(app);
      }
    } catch (e) {
      throw Object.assign(new Error('Armor could not read macOS’s list of app permissions.'), { code: 'NO_ACCESS', refused, cause: e });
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

export function createAppPermissions({ identityDir, feed = () => {}, platform = process.platform, apps = createMacApps(), readGrants = readMacGrants, version = macVersion, exec = run, now = Date.now, everyMs = 4000 }) {
  const file = path.join(identityDir, 'app-permissions.json'), supported = platform === 'darwin';
  const icons = new Map(), refused = new Map();
  let timer = null, busy = null, again = false, lastSweep = null, problem = null, warned = false, wasOn = false, major = 0;
  // A version newer than the ones known here is taken to be as closed as macOS 27.
  const onlyPart = async () => (major ||= await version()) >= 27;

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
    const r = rules(); if (!r.on) return; const part = await onlyPart();
    const list = await apps.list(), known = new Map(list.map((a) => [a.id, a])), nameOf = (id) => known.get(id)?.name || id;
    const due = (await readGrants({ part })).filter((g) => !leaveAlone(g, known) && !allowed(r, g.app, BY_SERVICE.get(g.service)) && !(refused.get(g.app + ' ' + g.service)?.until > now()));
    for (const g of due) {
      // The owner may have just allowed it.
      if (allowed(rules(), g.app, BY_SERVICE.get(g.service))) continue;
      try { await exec('/usr/bin/tccutil', resetArgs(g.service, g.app)); g.done = true; }
      catch (e) { g.why = e.said || e.message; }
    }
    if (!due.length) return;
    const left = new Set((await readGrants({ part })).map((g) => g.app + ' ' + g.service)), told = new Set();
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
    const r = rules(), part = await onlyPart(), list = await apps.list(); let grants = null, reading = null, fda = false;
    try { grants = await readGrants({ part }); } catch (e) { reading = e.code === 'NO_ACCESS' ? 'no-access' : e.message; fda = e.refused === true && major > 0; }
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
      // access: the list could be read. fda: Full Disk Access would open what can be opened. here: this macOS lets Armor see it at all.
      // managed: a profile may give out more than the list shows. unknown, on an app: it has something in the list that Armor has no name for.
      supported: true, on: r.on, access: reading === null, fda, managed: grants?.managed === true, problem: reading ?? problem, changed: r.changed === true, lastSweep,
      permissions: PERMISSIONS.map(({ id, label, what, on27 }) => ({ id, label, what: part ? on27 : what, here: !part || IN_REACH.has(id) })),
      apps: [...rows.values()].map((a) => { const h = [...(has.get(a.id) ?? [])]; return { ...a, has: h, unknown: grants?.unknown?.has(a.id) === true, allowed: Object.hasOwn(r.allow, a.id) ? r.allow[a.id] : [], stuck: h.filter((p) => stuck(a.id, p)) }; }).sort((a, b) => a.name.localeCompare(b.name)),
      programs: [...programs].map((p) => path.basename(p)).sort(),
    };
  }

  async function act(input) {
    if (!supported) throw new Error('App permissions work on a Mac for now.');
    const part = await onlyPart(), helps = major > 0 && !part; // helps: Full Disk Access opens the whole list on this version
    const link = input?.action === 'location' ? LOCATION_URL : input?.action === 'privacy' ? PRIVACY_URL : input?.action === 'settings' ? (helps ? SETTINGS_URL : PRIVACY_URL) : null;
    if (link) { await exec('/usr/bin/open', [link]); return {}; }
    const r = rules();
    if (input?.action === 'power') {
      if (typeof input.on !== 'boolean') throw new Error('Choose on or off.');
      if (input.on) await readGrants({ part }).catch((e) => { throw e.code !== 'NO_ACCESS' ? e : new Error(helps && e.refused ? 'Give Armor Full Disk Access first, then turn this on.' : 'Armor cannot read macOS’s list of app permissions, so there is nothing it could block.'); });
      save({ on: input.on, allow: r.allow }); feed('permission-warning', !input.on ? 'App permission blocking is off' : part ? `App permission blocking is on for ${IN_REACH.size} of the ${PERMISSIONS.length} permissions` : 'App permission blocking is on');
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
