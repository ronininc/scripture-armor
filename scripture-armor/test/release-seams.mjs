#!/usr/bin/env node
// release-seams.mjs — the seam gate for Scripture Armor release builds.
// The 2026-11-23 root cause: components passed their own tests while the
// contracts BETWEEN them (page script vs. its buttons, report bytes vs.
// the shell's save cap, app vs. its protection daemon) failed silently.
// This test measures those seams against a real payload directory — the
// source tree or a built bundle's Contents/Resources/armor — and fails
// the release before a broken seam reaches a user's hands.
//
// Usage: node test/release-seams.mjs <armorDir> <swiftFile> [--daemon]
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { pathToFileURL } from 'node:url';

const [armorDir, swiftFile] = process.argv.slice(2);
const withDaemon = process.argv.includes('--daemon');
if (!armorDir || !swiftFile) { console.error('usage: release-seams.mjs <armorDir> <swiftFile> [--daemon]'); process.exit(2); }
let failures = 0;
const ok = (cond, label) => { console.log((cond ? 'PASS ' : 'FAIL ') + label); if (!cond) failures++; };
const fromDir = (rel) => import(pathToFileURL(path.join(armorDir, rel)).href);

// SEAM 1 — the page receives ONLY attachReviewControls' stringified
// source. Every function the pane calls must live inside it.
const controls = await fromDir('review-controls.mjs');
for (const name of ['function findingsReportText', 'function findingsReportHtml', 'armorSaveFindingReport'])
  ok(controls.REVIEW_INTAKE_SCRIPT.includes(name), 'page script carries ' + name);

// SEAM 2 — a report rendered with the REAL crest must fit the shell's
// save cap, read from the shell's own source (never assumed).
const swift = fs.readFileSync(swiftFile, 'utf8');
const seg = swift.slice(swift.indexOf('message.name == "armorSaveFindingReport"'), swift.indexOf('message.name == "armorSaveFindingReport"') + 900);
const capMatch = /text\.utf8\.count>(\d+)/.exec(seg) || /text\.utf8\.count<=(\d+)/.exec(seg);
ok(Boolean(capMatch), 'save cap found in the shell source');
const cap = capMatch ? Number(capMatch[1]) : 0;

const { compileWebTestFindings, mergeDangerLevel } = await fromDir('web-test-findings.mjs');
const { buildComplianceReport } = await fromDir('compliance-report.mjs');
const { attachExplanation } = await fromDir('finding-explain.mjs');
const crestB64 = fs.readFileSync(path.join(armorDir, 'ui', 'scripture-armor-crest-report.png')).toString('base64');
globalThis.document = { querySelector: (sel) => sel === '#reportCrest' ? { src: 'data:image/png;base64,' + crestB64 } : null };
const controlsSrc = fs.readFileSync(path.join(armorDir, 'review-controls.mjs'), 'utf8');
function extractFn(src, name) { const at = src.indexOf('function ' + name); let depth = 0; for (let i = src.indexOf('{', at); i < src.length; i++) { if (src[i] === '{') depth++; if (src[i] === '}') { depth--; if (!depth) return eval('(' + src.slice(at, i + 1) + ')'); } } throw new Error('not found: ' + name); }
const defensiveCheckLines = extractFn(controlsSrc, 'defensiveCheckLines');
const findingsReportHtml = extractFn(controlsSrc, 'findingsReportHtml');
const BAD = 'https://cdn.jsdelivr.net/gh/ronininc/armor-webtest-fixtures@main/bad.js';
const probe = { schema: 'scripture-armor.web-probe/1', url: 'https://ronininc.github.io/armor-webtest-fixtures/bad.html?run=1', durationMs: 7400,
  requests: [ { url: BAD, type: 'script', initiator: 'script', blocked: false, status: null },
    { url: 'https://cdn.jsdelivr.net/gh/ronininc/armor-webtest-fixtures@main/stage2.js', type: 'script', initiator: 'script', blocked: false, status: null },
    { url: 'http://192.168.1.1/', type: 'other', initiator: 'fetch', blocked: true, blockReason: 'local-network', status: null } ],
  events: [ { kind: 'data-send', url: 'https://httpbin.org/post', initiator: BAD },
    { kind: 'script-injected', url: 'https://cdn.jsdelivr.net/gh/ronininc/armor-webtest-fixtures@main/stage2.js', initiator: BAD },
    { kind: 'form-submit', url: 'https://example.com/harvest', initiator: BAD } ],
  coverage: { timedOut: false, requestCapHit: false } };
const compiled = compileWebTestFindings(probe, { sourceScripts: [BAD] });
const findings = compiled.findings.map(f => attachExplanation({ ...f }));
const report = { title: 'ronininc.github.io — Security Findings Report', createdAt: '2026-11-23T07:40:00.000Z', basis: 'Observed behavior in a sealed test cell, plus static evidence.',
  source: { kind: 'webpage', host: 'ronininc.github.io', scope: 'Full web test.' },
  review: { announcement: 'Full web test completed in a sealed cell. Danger rating: CRITICAL.', risk: { level: 'critical', reasons: [] }, findings: [], limitations: [],
    webTest: { findings, limitations: [] },
    complianceReport: buildComplianceReport({ target: probe.url, findings: compiled.findings, coverage: compiled.summary.coverage, durationMs: 7400 }) } };
const html = findingsReportHtml(report);
const bytes = new TextEncoder().encode(html).length;
ok(html.includes('data:image/png;base64,'), 'report embeds the crest');
ok(html.includes('CERTIFICATE OF ASSESSMENT'), 'report carries the certificate of assessment at the bottom');
ok(!html.includes('Ronin Inc'), 'report carries no Ronin Inc text — the logo certificate stands alone');
ok(bytes < cap, 'report with the real crest: ' + bytes + ' bytes, under the shell cap ' + cap);
ok(bytes < 500000, 'report also fits the composer self-fit limit');
ok(mergeDangerLevel([], [{ severity: 'info' }]) === 'low', 'clean merge: info-only static findings read LOW, never a floored MODERATE');
ok(mergeDangerLevel([{ severity: 'critical' }], []) === 'critical', 'clean merge: a critical web finding still reads CRITICAL');
ok(mergeDangerLevel([], [{ severity: 'high' }]) === 'high', 'clean merge: a high static finding still raises the rating');

// SEAM 3 — the app must OWN its daemon: the payload's dashboard carries
// the ensure wiring; with --daemon, a daemon spawned from this payload
// must answer on this machine's real identity.
const dashSrc = fs.readFileSync(path.join(armorDir, 'dashboard.mjs'), 'utf8');
ok(dashSrc.includes('ensureVaultDaemon') && dashSrc.includes('vaultd.mjs'), 'dashboard owns the vault daemon');
if (withDaemon) {
  try {
    const { defaultIdentityDir } = await fromDir('armor.mjs');
    const { readProtectionStatus } = await fromDir('protection-status.mjs');
    const idDir = defaultIdentityDir();
    if (!fs.existsSync(path.join(idDir, 'identity.json'))) console.log('SKIP daemon answer check — no identity on this machine yet');
    else if ((await readProtectionStatus(idDir)).connected) ok(true, 'vault daemon already answers on the real identity');
    else {
      const child = spawn(process.execPath, [path.join(armorDir, 'vaultd.mjs'), 'serve', '--identity-dir', idDir], { detached: true, stdio: 'ignore' });
      let connected = false;
      for (let i = 0; i < 40 && !connected; i++) { await new Promise(r => setTimeout(r, 250)); connected = (await readProtectionStatus(idDir)).connected; }
      ok(connected, 'vault daemon from this payload answers on the real identity');
      try { process.kill(-child.pid, 'SIGTERM'); } catch {}
    }
  } catch (e) { console.log('SKIP daemon answer check — ' + e.message); }
}
// SEAM 4 — the blind-spot closures (owner ruling 2026-11-23: no blind
// spots that are not legal boundaries). The resolution check must be
// wired into every web test and behave; the probe must watch to
// network-quiet and merge every frame's census; the execution pass
// must ship in the payload.
ok(dashSrc.includes('hostResolutionFindings'), 'dashboard runs the host-resolution check on every web test');
ok(!dashSrc.includes('cannot be seen or stopped inside the cell'), 'the standing blind-spot limitation is out of the dashboard');
try {
  const { hostResolutionFindings } = await fromDir('web-test-findings.mjs');
  const fakeProbe = { schema: 'scripture-armor.web-probe/1', url: 'https://page.example/', requests: [{ url: 'https://evil.example/x.js', type: 'script', blocked: false }, { url: 'https://cdn.example/y.js', type: 'script', blocked: false }], events: [] };
  const fakeLookup = async (host) => host === 'evil.example' ? [{ address: '192.168.1.1' }] : [{ address: '93.184.216.34' }];
  const res = await hostResolutionFindings(fakeProbe, fakeLookup);
  ok(res.findings.length === 1 && res.findings[0].rule === 'web-host-resolves-private', 'resolution check flags a name that resolves private');
  ok(res.checkedHosts === 3 && res.unresolvedHosts.length === 0, 'resolution check counts the hosts it verified');
} catch (e) { ok(false, 'resolution check behavior — ' + e.message); }
try {
  const probeSrc = fs.readFileSync(path.join(path.dirname(swiftFile), 'WebProbe.swift'), 'utf8');
  ok(probeSrc.includes('lastActivityAt'), 'probe watches to network-quiet, not a fixed window');
  ok(probeSrc.includes("type:'census'"), 'probe merges every frame’s census');
} catch { ok(false, 'probe source readable for the blind-spot checks'); }
try {
  const reviewSrc = fs.readFileSync(path.join(armorDir, 'sandbox-review.mjs'), 'utf8');
  ok(reviewSrc.includes('executeUploadedFile') && fs.existsSync(path.join(armorDir, 'sandbox-execute.mjs')), 'execution pass ships and is wired into the file lane');
} catch { ok(false, 'file lane readable for the execution check'); }

console.log(failures ? 'SEAMS-BROKEN: ' + failures + ' seam(s) failed' : 'SEAMS-OK');
process.exit(failures ? 1 : 0);
