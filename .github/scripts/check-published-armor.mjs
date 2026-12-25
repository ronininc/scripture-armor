// Gets Scripture Armor the way people do and proves that it opens: the site's download and its signed record, Apple's
// approval, the first start, a Mac without Node, and an older copy updating itself. It replaces the installed app and
// wipes Armor's own folders, so it only runs on a throwaway Mac in CI. It uses no keys and publishes nothing.
import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkForUpdates, compareVersions } from '../../scripture-armor/updater.mjs';

if (!process.env.CI || process.platform !== 'darwin') throw Error('This only runs on a throwaway Mac in CI: it replaces the installed Scripture Armor.');

const SITE = 'https://ronininc.org', GITHUB = 'https://github.com/ronininc/scripture-armor/releases', NAME = 'Scripture Armor', APP = `/Applications/${NAME}.app`;
const OLD = process.env.OLD_VERSION || '1.3.0';
const LOGS = path.join(os.homedir(), 'Library/Logs', NAME), SERVICE_LOG = path.join(LOGS, 'dashboard-service.log');
const OUT = path.resolve(process.env.CHECK_OUT || 'published-app-check');
const NODE_PLACES = ['/opt/homebrew/bin/node', '/usr/local/bin/node'];
fs.mkdirSync(OUT, { recursive: true });

const results = [];
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const run = (cmd, args) => { const r = spawnSync(cmd, args, { encoding: 'utf8' }); return { ok: r.status === 0, text: `${r.stdout ?? ''}${r.stderr ?? ''}${r.error?.message ?? ''}`.trim() }; };
const must = (r) => { if (!r.ok) throw Error(r.text || 'failed'); return r.text; };
async function until(what, seconds, probe) {
  for (const end = Date.now() + seconds * 1000; Date.now() < end; await wait(500)) { const found = await probe(); if (found) return found; }
  throw Error(`${what} did not happen within ${seconds} seconds`);
}
async function check(name, work) {
  const from = Date.now();
  try { const note = await work(); results.push(true); console.log(`PASS ${name} (${((Date.now() - from) / 1000).toFixed(1)}s)${note ? `\n     ${String(note).replace(/\n/g, '\n     ')}` : ''}`); return true; }
  catch (e) { results.push(false); console.log(`FAIL ${name}\n     ${String(e.message).replace(/\n/g, '\n     ')}`); return false; }
  finally { await tidy(); }
}
/** After every check, passed or not: the app is closed and Node is back, so one failure does not spoil the next check. */
async function tidy() { if (appPid()) await quit().catch((e) => console.log(`     the app is still open: ${e.message}`)); if (nodeAway) setNode(true); }

async function download(url, file) {
  const r = await fetch(url);
  if (!r.ok) throw Error(`${url} answered ${r.status}`);
  const hash = createHash('sha256'), out = fs.createWriteStream(file);
  let size = 0;
  for await (const part of r.body) { hash.update(part); size += part.length; if (!out.write(part)) await new Promise((d) => out.once('drain', d)); }
  await new Promise((d, no) => out.end((e) => (e ? no(e) : d())));
  return { size, sha256: hash.digest('hex') };
}
/** What this Mac gets from the site: the way Armor asks (Node), and with a browser's name, for each thing an app needs. */
async function siteAnswers() {
  const safari = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.6 Safari/605.1.15';
  const ask = async (url, headers) => { const r = await fetch(url, { redirect: 'manual', headers }).catch((e) => ({ status: String(e.cause ?? e), headers: new Headers() })); return `${r.status}${r.headers.get('cf-mitigated') ? ` (Cloudflare ${r.headers.get('cf-mitigated')})` : ''}`; };
  const lines = [];
  for (const url of [`${SITE}/armor/latest.json`, `${SITE}/download/scripture-armor?platform=mac`, `${SITE}/api/releases.json`, 'https://www.ronininc.org/api/releases.json', `${SITE}/api/auth/me`, `${SITE}/`]) lines.push(`${url}: ${await ask(url)}, named Safari: ${await ask(url, { 'user-agent': safari })}`);
  const trace = await fetch(`${SITE}/cdn-cgi/trace`).then((r) => r.text()).catch(() => '');
  lines.push(`asked from ${/^loc=.*$/m.exec(trace)?.[0]} ${/^colo=.*$/m.exec(trace)?.[0]}`);
  return lines.join('\n');
}
const appVersion = () => must(run('/usr/bin/plutil', ['-extract', 'CFBundleShortVersionString', 'raw', `${APP}/Contents/Info.plist`]));
const appPid = () => Number(run('/usr/bin/pgrep', ['-x', NAME]).text.split('\n')[0]) || 0;
/** Takes a picture of the screen and gives back the words in it. */
function picture(name) {
  const file = path.join(OUT, `${name}.png`);
  must(run('/usr/sbin/screencapture', ['-x', file]));
  return must(run('/usr/bin/swift', [fileURLToPath(new URL('read-screen.swift', import.meta.url)), file])).replace(/\s+/g, ' ');
}
const shows = (screen, words) => { if (!screen.toUpperCase().includes(words.toUpperCase())) throw Error(`the screen does not say "${words}". It says: ${screen.slice(0, 600)}`); return screen.slice(0, 300); };

/** Drag to Applications, in effect: open the disk image, copy the app, put the disk image away. */
function install(dmg) {
  const at = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-dmg-'));
  must(run('/usr/bin/hdiutil', ['attach', '-readonly', '-nobrowse', '-mountpoint', at, dmg]));
  try { must(run('/usr/bin/ditto', [`${at}/${NAME}.app`, APP])); } finally { run('/usr/bin/hdiutil', ['detach', at, '-force']); }
}
function wipe() {
  const home = os.homedir();
  for (const p of [APP, `${home}/.scripture-armor`, `${home}/.scripture-armor.installation`, `${home}/Library/Application Support/Ronin Inc/Scripture Armor`, LOGS]) fs.rmSync(p, { recursive: true, force: true });
}
let nodeAway = false;
function setNode(present) {
  nodeAway = !present;
  for (const p of NODE_PLACES) must(run('/usr/bin/sudo', ['/bin/rm', '-f', p]));
  if (present) { must(run('/usr/bin/sudo', ['/bin/mkdir', '-p', '/usr/local/bin'])); must(run('/usr/bin/sudo', ['/bin/ln', '-s', process.execPath, '/usr/local/bin/node'])); }
}
const serviceUrl = () => (fs.existsSync(SERVICE_LOG) ? /http:\/\/127\.0\.0\.1:\d+/.exec(fs.readFileSync(SERVICE_LOG, 'utf8'))?.[0] : null);
/** The app is up once its own window's page answers. */
async function opened() {
  const url = await until("the app's own page", 90, serviceUrl);
  const page = await (await fetch(`${url}/?native=1`)).text();
  const token = /const TOKEN="([^"]+)"/.exec(page)?.[1];
  if (!page.includes('<title>Scripture Armor') || !token) throw Error(`the app's page is not Armor's page (${page.length} characters)`);
  const ask = async (route, body) => {
    const r = await fetch(url + route, { method: body ? 'POST' : 'GET', headers: { origin: url, 'x-scripture-armor-token': token, ...(body && { 'content-type': 'application/json' }) }, ...(body && { body: JSON.stringify(body) }) });
    return { http: r.status, ...(await r.json()) };
  };
  return { url, page, ask, pid: appPid() };
}
async function open() { fs.rmSync(SERVICE_LOG, { force: true }); must(run('/usr/bin/open', [APP])); return opened(); }
async function quit() {
  spawnSync('/usr/bin/osascript', ['-e', `tell application "${NAME}" to quit`], { timeout: 10_000 });
  if (await until('quitting', 15, () => !appPid()).catch(() => false)) return;
  run('/usr/bin/pkill', ['-x', NAME]); run('/usr/bin/pkill', ['-f', 'armor/dashboard.mjs']); // the Mac refused the quit request
  await until('quitting', 15, () => !appPid());
}

let latest, siteOpen = true;
const site = path.join(os.tmpdir(), 'from-site.dmg'), older = path.join(os.tmpdir(), 'older.dmg');
console.log(run('/usr/bin/sw_vers', []).text, `\nGatekeeper: ${run('/usr/sbin/spctl', ['--status']).text}\n`);

const signedRecord = async (latestUrl) => {
  const key = fs.readFileSync(new URL('../../scripture-armor/issuer-key.pem', import.meta.url), 'utf8');
  const r = await checkForUpdates({ currentVersion: '0.0.0', latestUrl, pinnedPublicKeyPem: key });
  if (r.status !== 'update-available') throw Error(`${r.status} ${r.error ?? ''}`);
  latest = r.latest;
  return `version ${latest.version}`;
};
siteOpen = await check("the site's update record is signed by Ronin", async () => {
  try { return await signedRecord(`${SITE}/armor/latest.json`); } catch (e) { throw Error(`${e.message}\n${await siteAnswers()}`); }
});
const gets = (from) => async () => {
  const got = await download(from, site);
  if (got.sha256 !== latest.sha256 || got.size !== latest.size) throw Error(`got ${got.size} bytes ${got.sha256}`);
  return `${got.size} bytes, sha256 ${got.sha256}`;
};
if (siteOpen) siteOpen = await check('the site hands out exactly that file', gets(`${SITE}/download/scripture-armor?platform=mac`));
if (!siteOpen) {
  // Go on with GitHub's copy of the same signed record and file, and have Armor on this Mac ask GitHub too.
  if (!(await check("GitHub's copy of the record is signed by Ronin", () => signedRecord(`${GITHUB}/latest/download/latest.json`)))) process.exit(1);
  await check('GitHub hands out exactly that file', gets(`${GITHUB}/download/v${latest.version}/Scripture-Armor-${latest.version}.dmg`));
  const swap = path.join(os.tmpdir(), 'ask-github.mjs');
  fs.writeFileSync(swap, `const real = globalThis.fetch, to = ${JSON.stringify({ [`${SITE}/armor/latest.json`]: `${GITHUB}/latest/download/latest.json`, [`${SITE}/download/scripture-armor?platform=mac`]: `${GITHUB}/download/v${latest.version}/Scripture-Armor-${latest.version}.dmg` })};\nglobalThis.fetch = (url, ...rest) => real(to[url] ?? url, ...rest);\n`);
  must(run('/bin/launchctl', ['setenv', 'NODE_OPTIONS', `--import=file://${swap}`]));
}

/** Apple's verdict, without the name on the certificate. */
const approved = (args) => must(run('/usr/sbin/spctl', ['-a', '-vv', ...args])).split('\n').filter((l) => !l.startsWith('origin=')).join('\n');
const marked = () => ['-w', 'com.apple.quarantine', `0081;${Math.floor(Date.now() / 1000).toString(16)};Safari;`];
await check('Apple approved the disk image', () => {
  must(run('/usr/bin/xattr', [...marked(), site]));
  return `${approved(['-t', 'open', '--context', 'context:primary-signature', site])}\n${must(run('/usr/bin/xcrun', ['stapler', 'validate', site])).split('\n').pop()}`;
});
await check('it installs, whole and approved by Apple', () => {
  wipe(); install(site);
  if (appVersion() !== latest.version) throw Error(`the installed app says ${appVersion()}`);
  must(run('/usr/bin/codesign', ['--verify', '--deep', '--strict', APP]));
  must(run('/usr/bin/xattr', [...marked(), APP]));
  const said = approved(['-t', 'exec', APP]);
  must(run('/usr/bin/xattr', ['-d', 'com.apple.quarantine', APP])); // a person clicks Open here; nobody can on this Mac
  return said;
});
await check('it opens and stays open', async () => {
  setNode(true);
  const app = await open();
  const status = await app.ask('/api/status'), update = await app.ask('/api/update/check', {});
  await wait(30_000);
  const screen = shows(picture('1-opened'), 'Automatic protection');
  if (!appPid() || appPid() !== app.pid) throw Error('the app closed by itself');
  if (status.http !== 200 || !status.ok) throw Error(`its status page answered ${status.http}`);
  if (update.status !== 'up-to-date') throw Error(`its update check says ${JSON.stringify(update).slice(0, 300)}`);
  return `update check: ${update.status}\non screen: ${screen}`;
});
// From 1.4.1 on Armor brings its own Node and opens all the same.
const ownNode = compareVersions(latest.version, '1.4.1') >= 0;
await check(`on a Mac without Node it ${ownNode ? 'opens all the same' : 'says what to install'}`, async () => {
  setNode(false);
  if (ownNode) await open(); else must(run('/usr/bin/open', [APP]));
  await wait(12_000);
  const screen = picture('2-without-node');
  if (!appPid()) throw Error('the app closed by itself');
  return `on screen: ${shows(screen, ownNode ? 'Automatic protection' : 'Node 24 or newer is required')}`;
});

await check(`Armor ${OLD} updates itself to ${latest.version}`, async () => {
  wipe();
  await download(`${GITHUB}/download/v${OLD}/Scripture-Armor-${OLD}.dmg`, older);
  install(older);
  const before = appVersion(), app = await open();
  const found = await app.ask('/api/update/check', {});
  if (found.status !== 'update-available' || found.latest.version !== latest.version) throw Error(`the update check says ${JSON.stringify(found).slice(0, 300)}`);
  const { staged, ...answer } = await app.ask('/api/update/stage', { version: latest.version });
  if (!staged) throw Error(`the update did not download: ${JSON.stringify(answer).slice(0, 300)}`);
  picture('3-older-version');
  // What the app's own "Install and Relaunch" button does: start the helper, then quit.
  spawn(`${APP}/Contents/Helpers/ArmorUpdateHelper`, ['--dmg', staged.path, '--sha256', staged.sha256, '--version', staged.version, '--app', APP, '--pid', String(app.pid),
    '--health-file', path.join(LOGS, 'update-health.json'), '--log', path.join(LOGS, 'update-helper.log')], { detached: true, stdio: 'ignore' }).unref();
  await wait(1000);
  await quit();
  const receipt = JSON.parse(await until('the update', 180, () => { try { return fs.readFileSync(path.join(LOGS, 'update-receipt.json'), 'utf8'); } catch { return null; } }));
  if (!receipt.ok) throw Error(`the updater says ${JSON.stringify(receipt)}`);
  const after = await opened();
  await wait(5000);
  const screen = shows(picture('4-after-update'), 'Automatic protection');
  if (appVersion() !== latest.version || !appPid()) throw Error(`after the update the app is ${appVersion()}`);
  return `${before} -> ${appVersion()}, open again as process ${after.pid}\non screen: ${screen}`;
});

for (const f of ['dashboard-service.log', 'update-helper.log', 'update-receipt.json']) if (fs.existsSync(path.join(LOGS, f))) fs.copyFileSync(path.join(LOGS, f), path.join(OUT, f));
const crashes = path.join(os.homedir(), 'Library/Logs/DiagnosticReports');
for (const f of fs.existsSync(crashes) ? fs.readdirSync(crashes) : []) if (/scripture|armor/i.test(f)) { results.push(false); console.log(`FAIL crash report: ${f}`); fs.copyFileSync(path.join(crashes, f), path.join(OUT, f)); }
console.log(`\n${results.filter(Boolean).length} of ${results.length} checks passed`);
process.exit(results.every(Boolean) ? 0 : 1);
