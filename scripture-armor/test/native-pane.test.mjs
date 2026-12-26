import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

test('release version is consistent across package, bundle, plist and visible installer label', () => {
  const version = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8')).version;
  assert.match(version, /^\d+\.\d+\.\d+$/);
  assert.match(fs.readFileSync(path.join(ROOT, 'build-standalone.mjs'), 'utf8'), new RegExp(`version: '${version.replaceAll('.', '\\.')}'`));
  const nativeBuild = fs.readFileSync(path.join(ROOT, 'mac', 'build-native-app.sh'), 'utf8');
  assert.equal((nativeBuild.match(new RegExp(`<string>${version.replaceAll('.', '\\.')}</string>`, 'g')) || []).length, 2);
  assert.match(fs.readFileSync(path.join(ROOT, 'dashboard-view.mjs'), 'utf8'), /INSTALLER V\$\{version/);
});

test('macOS client is a real WKWebView pane with closed navigation and local service lifecycle', () => {
  const source = fs.readFileSync(path.join(ROOT, 'mac', 'ScriptureArmorApp.swift'), 'utf8');
  assert.match(source, /WKWebView/);
  assert.match(source, /websiteDataStore = \.nonPersistent\(\)/);
  assert.match(source, /url\.host == "127\.0\.0\.1"/);
  assert.match(source, /url\.host == "www\.ronininc\.org" && url\.path == "\/armor\/checkout"/);
  assert.doesNotMatch(source, /evaluateJavaScript|developerExtrasEnabled"\s*,\s*forKey:\s*true/);
  assert.match(source, /dashboard\.terminate\(\)/);
  assert.match(source, /api\/review\/native-status/);
  assert.match(source, /x-armor-native-review-token/);
  assert.match(source, /statusCode == 200/);
  for (const command of ['cut:', 'copy:', 'paste:', 'selectAll:']) assert.match(source, new RegExp(`Selector\\(\\(\\"${command}\\"\\)\\)`));
  assert.match(source, /NSApp\.mainMenu = main/);
});

test('macOS native pane compiles against AppKit and WebKit', { skip: process.platform !== 'darwin' }, () => {
  const out = path.join(process.env.TMPDIR || '/tmp', `scripture-armor-pane-${process.pid}`);
  try {
    execFileSync('swiftc', ['-target','arm64-apple-macosx14.0','-j','1',
      ...['ScriptureArmorApp.swift','WebProbe.swift','LocalKeyAuthorization.swift','ProtectedIdentityVault.swift','ProtectedGenerationStore.swift','NativeKeyRotation.swift'].map(file=>path.join(ROOT,'mac',file)),
      '-framework','AppKit','-framework','WebKit','-framework','LocalAuthentication','-framework','Security','-o',out,
    ], { stdio: 'pipe', timeout: 120000 });
    assert.ok(fs.statSync(out).size > 0);
    assert.equal(fs.readFileSync(out).includes(Buffer.from('Disposable UI fixture configuration is missing or invalid.')),false,'test-only startup is absent from production compilation');
  } finally { fs.rmSync(out, { force: true }); }
});

test('macOS release builder packages the approved crest as the application icon', () => {
  const source = fs.readFileSync(path.join(ROOT, 'mac', 'build-native-app.sh'), 'utf8');
  assert.match(source, /ui\/scripture-armor-app-icon-dark\.png/);
  assert.match(source, /iconutil -c icns/);
  assert.match(source, /<key>CFBundleIconFile<\/key><string>ScriptureArmor<\/string>/);
  assert.match(source, /SCRIPTURE_PREPRUNED_GHIDRA/);
  assert.match(source, /--prepruned-ghidra/);
});

test('the app brings its own Node, so nothing has to be installed first', () => {
  const app = fs.readFileSync(path.join(ROOT, 'mac', 'ScriptureArmorApp.swift'), 'utf8'), build = fs.readFileSync(path.join(ROOT, 'mac', 'build-native-app.sh'), 'utf8');
  assert.ok(app.includes('Contents/Helpers/node'), 'the app starts the Node inside it');
  assert.match(app, /scrubbedDashboardEnvironment/);
  assert.match(app, /DYLD_/);
  assert.match(app, /JAVA_TOOL_OPTIONS/);
  assert.match(app, /armor\/tools\/jdk\/bin/);
  assert.ok(!app.includes('/bin/node"'), 'a Node found on the Mac is never run in its place');
  assert.equal(build.match(/--macho "Contents\/Helpers\/node"/g)?.length, 2, 'both records that signing checks name it');
  const out = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'armor-app-')), 'Scripture Armor.app');
  const r = spawnSync('sh', [path.join(ROOT, 'mac', 'build-native-app.sh'), out], { encoding: 'utf8', env: { PATH: process.env.PATH, SCRIPTURE_GHIDRA_HOME: '/none', SCRIPTURE_JDK_HOME: '/none' } });
  assert.notEqual(r.status, 0); assert.match(r.stderr, /SCRIPTURE_NODE_HOME/); assert.equal(fs.existsSync(out), false);
});

test('the app is built for the oldest macOS it says it runs on', () => {
  const build = fs.readFileSync(path.join(ROOT, 'mac', 'build-native-app.sh'), 'utf8');
  const oldest = /<key>LSMinimumSystemVersion<\/key><string>([\d.]+)<\/string>/.exec(build)[1];
  assert.equal(build.match(/^swiftc /gm).length, 2);
  assert.equal(build.match(new RegExp(`^swiftc -target arm64-apple-macosx${oldest.replaceAll('.', '\\.')} `, 'gm'))?.length, 2);
});
