#!/usr/bin/env node
// Make a Scripture Armor release on the owner's Mac. docs/OWNER-MAC-RELEASE.md says how to use it.
//
//   node scripture-armor/mac/release.mjs check     lists what is missing; changes nothing
//   node scripture-armor/mac/release.mjs build     gets GitHub's build of this commit, signs it, has Apple notarize it,
//                                                  packs the DMG and signs the update record; publishes nothing
//   node scripture-armor/mac/release.mjs publish   once the new app is open on this Mac: one button, then GitHub;
//                                                  installed copies see it
//
// Settings: ARMOR_UPDATE_KEY = path of the offline update-signing key (its text is never printed).
//           ARMOR_NOTARY_PROFILE = the saved Apple login, default ronin-notary.
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { canonicalManifest, compareVersions } from '../updater.mjs';

const MAC = path.dirname(fileURLToPath(import.meta.url)), ARMOR = path.dirname(MAC), ROOT = path.dirname(ARMOR);
const REPO = 'ronininc/scripture-armor', WORKFLOW = 'build-armor-macos-app.yml', TEAM = 'W9DZM3W6QC', APP = 'Scripture Armor.app';
export const DOWNLOAD_URL = 'https://ronininc.org/download/scripture-armor?platform=mac';
const version = () => JSON.parse(fs.readFileSync(path.join(ARMOR, 'package.json'), 'utf8')).version;

export function shell(cmd, args, { cwd = ROOT, env = process.env, show = false } = {}) {
  const r = spawnSync(cmd, args, { cwd, env, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, stdio: show ? 'inherit' : 'pipe' });
  return { ok: r.status === 0, out: String(r.stdout ?? '').trim(), err: String(r.stderr || r.error?.message || '').trim() };
}
function must(r, text) { if (!r.ok) throw new Error(text + (r.err ? '\n' + r.err.split('\n').slice(-6).join('\n') : '')); return r.out; }
export function askWithButtons(text, yes, no = 'No', run = shell) {
  const script = 'on run argv\nset r to display dialog (item 1 of argv) buttons {item 3 of argv, item 2 of argv} default button (item 3 of argv) with title "Scripture Armor release"\nreturn button returned of r\nend run';
  const r = run('/usr/bin/osascript', ['-e', script, text, yes, no]); return r.ok && r.out === yes;
}

/** The key that signs the update record must be the one whose public half every installed copy carries. */
export function updateKey(file, publicPem = fs.readFileSync(path.join(ARMOR, 'issuer-key.pem'), 'utf8')) {
  if (!file) return { problem: 'ARMOR_UPDATE_KEY is not set: the path of the offline key that signs Armor updates.' };
  let st, pem; try { st = fs.lstatSync(file); pem = fs.readFileSync(file, 'utf8'); } catch { return { problem: 'There is no key at the path in ARMOR_UPDATE_KEY.' }; }
  if (!st.isFile() || (st.mode & 0o077) !== 0) return { problem: 'Other accounts on this Mac can read the update key. Run chmod 600 on it.' };
  const der = (k) => k.export({ type: 'spki', format: 'der' }).toString('hex');
  try { const key = crypto.createPrivateKey(pem); if (der(crypto.createPublicKey(key)) === der(crypto.createPublicKey(publicPem))) return { key }; } catch { /* said below */ }
  return { problem: 'That is not the key installed copies trust for updates.' };
}
export function signRecord({ version: v, sha256, size }, key) {
  const record = { version: v, url: DOWNLOAD_URL, sha256, size };
  return { ...record, signature: crypto.sign(null, Buffer.from(canonicalManifest(record)), key).toString('base64') };
}

export function look({ env = process.env, run = shell, platform = process.platform, v = version(), key = updateKey(env.ARMOR_UPDATE_KEY), freeGb } = {}) {
  const problems = [], found = { version: v, tag: `v${v}`, key: key.key }, need = (ok, text) => { if (!ok) problems.push(text); return ok; };
  if (!need(platform === 'darwin', 'This has to run on a Mac: Apple only signs and notarizes there.')) return { problems, found };
  need(Number(process.versions.node.split('.')[0]) >= 24, 'Node 24 or newer is needed.');
  need(run('git', ['diff', '--quiet', 'HEAD']).ok, 'This folder has changes that are not committed. Use a clean copy of main.');
  run('git', ['fetch', '--quiet', 'origin', 'main']);
  found.commit = run('git', ['rev-parse', 'HEAD']).out;
  need(run('git', ['merge-base', '--is-ancestor', 'HEAD', 'origin/main']).ok, 'This folder is not on main. Run: git checkout main, then git pull.');
  const latest = run('gh', ['api', `repos/${REPO}/releases/latest`, '--jq', '.tag_name']);
  if (need(latest.ok, 'GitHub is not signed in on this Mac. Run: gh auth login')) need(compareVersions(v, latest.out.replace(/^v/, '')) > 0, `${latest.out} is already published, so ${found.tag} cannot be.`);
  found.identity = /"(Developer ID Application: [^"]*\(W9DZM3W6QC\))"/.exec(run('/usr/bin/security', ['find-identity', '-v', '-p', 'codesigning']).out)?.[1];
  need(found.identity, `The Ronin Developer ID certificate (${TEAM}) is not in this Mac's keychain.`);
  found.profile = env.ARMOR_NOTARY_PROFILE || 'ronin-notary';
  need(run('/usr/bin/xcrun', ['notarytool', 'history', '--keychain-profile', found.profile]).ok, `Apple did not accept the saved login "${found.profile}". Save it again with: xcrun notarytool store-credentials ${found.profile}`);
  need(!key.problem, key.problem);
  const st = fs.statfsSync(ROOT); need((freeGb ?? (st.bavail * st.bsize) / 1e9) >= 6, 'About 6 GB of free space is needed.');
  return { problems, found };
}

const files = (v) => { const dir = path.join(ROOT, 'dist', `armor-${v}`); return { dir, dmg: path.join(dir, `Scripture-Armor-${v}.dmg`), latest: path.join(dir, 'latest.json'), state: path.join(dir, 'release.json') }; };
const sha256 = (file) => { const h = crypto.createHash('sha256'), fd = fs.openSync(file, 'r'), b = Buffer.alloc(1 << 20); try { for (let n; (n = fs.readSync(fd, b, 0, b.length)) > 0;) h.update(b.subarray(0, n)); } finally { fs.closeSync(fd); } return h.digest('hex'); };

/** The two kinds of Mac GitHub can build on, asked in turn. Of 85 requests in December 2026 a third got a Mac within the
 *  first minute, and hardly any in the next four, however long they had waited before. So a build without a Mac is given
 *  up after a minute and asked for again. */
const MACS = ['macos-26', 'macos-15'], TRIES = 20, PATIENCE = 60, KEPT = 13 * 24 * 3600e3; // GitHub throws a build away after fourteen days
/** GitHub builds the app from the exact commit. Starts that build if there is none, and waits for it. */
export function cloudBuild(commit, dir, run, print) {
  const givenUp = new Set(), gh = (...args) => run('gh', args), again = () => run('/bin/sleep', ['5']);
  // The connection may be gone for a moment, so a look at GitHub is repeated for a minute.
  const read = (what) => { for (let i = 0; ; i++) { const r = gh('api', `repos/${REPO}/actions/${what}`); if (r.ok || i >= 12) return JSON.parse(must(r, 'Could not read GitHub\'s builds.')); again(); } };
  const find = () => {
    const there = read(`workflows/${WORKFLOW}/runs?head_sha=${commit}&per_page=60`).workflow_runs.filter((r) => !givenUp.has(r.id));
    return there.find((r) => r.conclusion === 'success' && !(Date.now() - Date.parse(r.created_at) > KEPT)) ?? there.find((r) => r.status === 'in_progress') ?? there.find((r) => r.status !== 'completed');
  };
  const getsMac = (id) => { for (let waited = 0; ; waited += 5) { const { jobs } = read(`runs/${id}/jobs`); if (jobs.some((j) => j.runner_name)) return true; if (waited >= PATIENCE || (jobs.length && jobs.every((j) => j.status === 'completed'))) return false; again(); } };
  for (let asked = 0, build = find(); ; build = find()) {
    if (build && build.status !== 'completed') print('· GitHub is building this version already');
    if (!build) {
      if (asked >= TRIES) throw new Error('GitHub has no Mac free right now. Nothing was built. Try again later.');
      if (!asked) print('· asking GitHub to build this version (5 to 15 minutes)');
      must(gh('workflow', 'run', WORKFLOW, '--repo', REPO, '--ref', 'main', '-f', `machine=${MACS[asked++ % MACS.length]}`), 'GitHub would not start the build.');
      for (let i = 0; i < 24 && !build; i++) { again(); build = find(); }
      if (!build) throw new Error('GitHub did not start a build of this commit. If main has moved, run git pull and try again.');
    }
    const id = String(build.id);
    if (build.status !== 'completed') {
      if (!getsMac(id)) { givenUp.add(build.id); gh('run', 'cancel', id, '--repo', REPO); print('· no Mac was free at GitHub, asking again'); continue; }
      for (let i = 0; !run('gh', ['run', 'watch', id, '--repo', REPO, '--exit-status', '--interval', '30'], { show: true }).ok; i++) { // the build failed, or only the connection
        const { status, conclusion } = read(`runs/${id}`); if (conclusion === 'success') break;
        if (status === 'completed' || i >= 9) throw new Error('GitHub\'s build failed.'); again();
      }
    }
    must(run('gh', ['run', 'download', id, '--repo', REPO, '--name', `scripture-armor-cloud-app-${commit}`, '--dir', dir], { show: true }), 'Could not download GitHub\'s build.');
    return;
  }
}
function notarize(file, profile, run) {
  const out = must(run('/usr/bin/xcrun', ['notarytool', 'submit', file, '--keychain-profile', profile, '--wait', '--output-format', 'json']), 'Apple could not be reached.');
  const r = JSON.parse(out); if (r.status !== 'Accepted') throw new Error(`Apple refused ${path.basename(file)} (${r.status}). Its reasons: xcrun notarytool log ${r.id} --keychain-profile ${profile}`);
}

export function build({ env = process.env, run = shell, print = console.log, looked = look({ env, run }) } = {}) {
  const { problems, found } = looked; if (problems.length) { for (const p of problems) print('✗ ' + p); return 1; }
  const f = files(found.version); if (fs.existsSync(f.dir)) { print(`✗ ${f.dir} already exists. Move it away to build ${found.tag} again.`); return 1; }
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-release-')), app = path.join(work, 'dmg', APP);
  try {
    cloudBuild(found.commit, work, run, print);
    const zip = path.join(work, 'Scripture-Armor-cloud-app.zip'), said = /^([0-9a-f]{64})\b/.exec(fs.readFileSync(zip + '.sha256', 'utf8'))?.[1];
    if (sha256(zip) !== said) throw new Error('GitHub\'s build does not match its own checksum.');
    must(run('/usr/bin/ditto', ['-x', '-k', zip, path.join(work, 'dmg')]), 'Could not unpack the build.');
    const got = must(run('/usr/bin/plutil', ['-extract', 'CFBundleShortVersionString', 'raw', '-o', '-', path.join(app, 'Contents', 'Info.plist')]), 'The build has no version.');
    if (got !== found.version) throw new Error(`The build says it is ${got}, not ${found.version}.`);
    print('· signing every program inside');
    must(run('/bin/sh', [path.join(MAC, 'sign-cloud-built-app.sh'), app], { env: { ...env, SCRIPTURE_SIGN_IDENTITY: found.identity, SCRIPTURE_BUILD_ATTESTATION: path.join(work, 'build-attestation.json') }, show: true }), 'Signing stopped.');
    print('· Apple is checking the app (a few minutes)');
    const send = path.join(work, 'app.zip'); must(run('/usr/bin/ditto', ['-c', '-k', '--keepParent', app, send]), 'Could not pack the app.');
    notarize(send, found.profile, run); must(run('/usr/bin/xcrun', ['stapler', 'staple', app]), 'Apple\'s ticket could not be attached.');
    fs.mkdirSync(f.dir, { recursive: true });
    // Installed copies expect exactly one app in the image. A link to Applications does not count as one.
    fs.symlinkSync('/Applications', path.join(work, 'dmg', 'Applications'));
    must(run('/usr/bin/hdiutil', ['create', '-volname', 'Scripture Armor', '-srcfolder', path.join(work, 'dmg'), '-format', 'UDZO', f.dmg]), 'Could not make the DMG.');
    must(run('/usr/bin/codesign', ['--force', '--timestamp', '--sign', found.identity, f.dmg]), 'Could not sign the DMG.');
    print('· Apple is checking the DMG');
    notarize(f.dmg, found.profile, run); must(run('/usr/bin/xcrun', ['stapler', 'staple', f.dmg]), 'Apple\'s ticket could not be attached to the DMG.');
    must(run('/usr/sbin/spctl', ['--assess', '--type', 'execute', app]), 'This Mac would refuse to open the app.');
    const record = signRecord({ version: found.version, sha256: sha256(f.dmg), size: fs.statSync(f.dmg).size }, found.key);
    fs.writeFileSync(f.latest, JSON.stringify(record, null, 2) + '\n'); fs.writeFileSync(f.state, JSON.stringify({ commit: found.commit, tag: found.tag }) + '\n');
  } catch (e) { fs.rmSync(f.dir, { recursive: true, force: true }); throw e; } finally { fs.rmSync(work, { recursive: true, force: true }); }
  print(`\n✓ Scripture Armor ${found.version} is ready. Nothing is published.\nInstall it like a customer: open "${f.dmg}", drag it to Applications, open it and sign in.\nLeave it open, then: node scripture-armor/mac/release.mjs publish`);
  return 0;
}

/** What still has to happen on this Mac before a release, or null. The new app is asked, not the person. */
export async function untried(v, { log = path.join(os.homedir(), 'Library/Logs/Scripture Armor/dashboard-service.log'), get = fetch } = {}) {
  let page = '', url;
  try { url = /http:\/\/127\.0\.0\.1:\d+\//.exec(fs.readFileSync(log, 'utf8'))[0]; page = await (await get(url)).text(); } catch { /* said below */ }
  if (!page.includes(`INSTALLER V${v}`)) return `Scripture Armor ${v} is not open on this Mac.`;
  const ask = async (route) => (await get(url + route, { headers: { 'x-scripture-armor-token': /const TOKEN="([^"]+)"/.exec(page)?.[1] ?? '' } })).json();
  if (!(await ask('api/status')).activated) return `Scripture Armor ${v} is open, but nobody is signed in to it.`;
  return (await ask('api/permissions')).permissions?.apps?.length ? null : `The PERMISSIONS page of Scripture Armor ${v} lists no apps.`;
}

export async function publish({ run = shell, print = console.log, ask = (q, yes) => askWithButtons(q, yes, 'No', run), v = version(), f = files(v), publicPem = fs.readFileSync(path.join(ARMOR, 'issuer-key.pem'), 'utf8'), tried = untried } = {}) {
  if (!fs.existsSync(f.state)) { print('✗ Run "build" first.'); return 1; }
  const { commit, tag } = JSON.parse(fs.readFileSync(f.state, 'utf8')), r = JSON.parse(fs.readFileSync(f.latest, 'utf8'));
  if (r.version !== v || r.url !== DOWNLOAD_URL || r.sha256 !== sha256(f.dmg) || r.size !== fs.statSync(f.dmg).size || !crypto.verify(null, Buffer.from(canonicalManifest(r)), publicPem, Buffer.from(r.signature, 'base64'))) { print('✗ The update record does not match the DMG, so installed copies would refuse it. Build again.'); return 1; }
  const missing = await tried(v);
  if (missing) { print(`✗ ${missing} Nothing was published.\nInstall it like a customer: open "${f.dmg}", drag it to Applications, open it and sign in. Leave it open, then run publish again.`); return 1; }
  if (!ask(`Publish Scripture Armor ${v}? Every installed copy from 1.3.0 on will be offered it.`, 'Publish')) { print('Not published.'); return 1; }
  const notes = path.join(ROOT, 'docs', 'releases', `${v}.md`);
  must(run('gh', ['release', 'create', tag, f.dmg, f.latest, '--repo', REPO, '--target', commit, '--draft', '--title', `Scripture Armor ${v}`, '--notes-file', notes], { show: true }), 'The upload stopped. Nothing is public.');
  const up = JSON.parse(must(run('gh', ['release', 'view', tag, '--repo', REPO, '--json', 'assets']), 'Could not check the upload.')).assets;
  for (const file of [f.dmg, f.latest]) { const a = up.find((x) => x.name === path.basename(file)); if (!a || a.size !== fs.statSync(file).size || (a.digest && a.digest !== 'sha256:' + sha256(file))) throw new Error(`${path.basename(file)} did not arrive whole. The release is still a draft.`); }
  must(run('gh', ['release', 'edit', tag, '--repo', REPO, '--draft=false', '--latest']), 'The release is uploaded but still a draft.');
  print(`✓ Scripture Armor ${v} is out. ronininc.org offers it within about five minutes, and open copies notice within half a day.`);
  return 0;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const mode = process.argv[2];
    if (mode === 'check') { const { problems, found } = look(); for (const p of problems) console.log('✗ ' + p); if (!problems.length) console.log(`✓ Everything Scripture Armor ${found.version} needs is here. Next: node scripture-armor/mac/release.mjs build`); process.exitCode = problems.length ? 1 : 0; }
    else if (mode === 'build') process.exitCode = build();
    else if (mode === 'publish') process.exitCode = await publish();
    else { console.error('usage: node scripture-armor/mac/release.mjs check | build | publish'); process.exitCode = 2; }
  } catch (e) { console.error('✗ ' + e.message); process.exitCode = 1; }
}
