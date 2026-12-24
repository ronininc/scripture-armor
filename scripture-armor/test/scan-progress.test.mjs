// SCAN page progress / percent / ETA (owner request 2026-12-08).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createScanProgress, estimateRemainingSeconds, paintScanProgress, scanProgressView, WEB_TEST_STAGES } from '../scan-progress.mjs';
import { runArsenalPass, makeArsenalHumanGate } from '../arsenal-runner.mjs';
import { renderArmorDashboard } from '../dashboard-view.mjs';

test('ETA reads as estimating until there is enough measured data, then follows the smoothed rate', () => {
  assert.equal(estimateRemainingSeconds([{ t: 0, done: 0 }, { t: 1000, done: 1 }], 10), null, 'two samples');
  assert.equal(estimateRemainingSeconds([{ t: 0, done: 0 }, { t: 500, done: 1 }, { t: 1000, done: 2 }], 10), null, 'under 3 s');
  assert.equal(estimateRemainingSeconds([{ t: 0, done: 0 }, { t: 2000, done: 0 }, { t: 4000, done: 0 }], 10), null, 'no progress yet');
  const steady = [0, 1, 2, 3, 4].map((i) => ({ t: i * 1000, done: i }));
  assert.equal(estimateRemainingSeconds(steady, 10), 6); // 1 unit/s, 6 left
  // One slow interval does not blow the estimate up: smoothed, and floored at a quarter of the overall rate.
  const spiky = [...steady, { t: 30000, done: 5 }];
  const eta = estimateRemainingSeconds(spiky, 10);
  assert.ok(eta > 6 && eta < 200, String(eta));
});

test('tracker counts real units: stages plus one per bound arsenal tool, then completes at 100%', () => {
  let t = 0; const p = createScanProgress({ now: () => t, boundTools: 4 });
  assert.equal(p.state().state, 'idle');
  p.start('run-1', { label: 'https://example.test/' });
  const total = WEB_TEST_STAGES.length - 1 + 4;
  assert.equal(p.state().total, total);
  p.stage('intake'); t += 1000; p.stage('source-review'); t += 1000; p.stage('cell-probe');
  assert.equal(p.state().done, 2);
  p.tool('completed'); assert.equal(p.state().toolsDone, 0, 'tool events outside the arsenal stage are ignored');
  for (const s of ['host-resolution', 'enrichment', 'blocklist', 'arsenal']) { t += 1000; p.stage(s); }
  assert.equal(p.state().done, 6);
  for (const st of ['completed', 'skipped', 'started', 'failed', 'completed', 'completed']) { t += 500; p.tool(st); }
  assert.equal(p.state().toolsDone, 4, 'started is not a unit; never more than the bound tools');
  t += 500; p.stage('verdict');
  const running = p.state();
  assert.equal(running.done, 10); assert.equal(running.state, 'running'); assert.ok(running.etaSeconds !== null);
  p.complete('done'); const done = p.state();
  assert.equal(done.state, 'completed'); assert.equal(done.done, done.total); assert.equal(done.etaSeconds, null);
  p.fail('late'); assert.equal(p.state().state, 'completed', 'a finished run cannot be re-labelled');
});

test('failure and cancel keep the reached percentage and say so', () => {
  let t = 0; const p = createScanProgress({ now: () => t, boundTools: 2 });
  p.start('r'); p.stage('intake'); p.stage('source-review'); t += 4000; p.fail('network down');
  const v = scanProgressView(p.state(), null);
  assert.equal(v.state, 'failed'); assert.match(v.label, /failed at \d+% .*network down/); assert.match(v.etaText, /^Stopped after 4s$/);
  const c = createScanProgress({ now: () => t, boundTools: 2 }); c.start('r2'); c.stage('intake'); c.cancel('owner stopped it');
  assert.equal(scanProgressView(c.state(), null).state, 'cancelled');
});

test('view: running never shows 100% early; repository review, paused, idle', () => {
  const web = { state: 'running', stage: 'arsenal', done: 99, total: 100, toolsDone: 92, toolsTotal: 93, etaSeconds: 75 };
  const v = scanProgressView(web, null);
  assert.equal(v.percentText, '99%'); assert.equal(v.etaText, 'About 1m 15s remaining'); assert.match(v.label, /arsenal 92 \/ 93 tools/);
  assert.equal(scanProgressView({ ...web, etaSeconds: null }, null).etaText, 'Estimating…');
  assert.equal(scanProgressView({ state: 'completed', done: 100, total: 100, elapsedSeconds: 3725 }, null).etaText, 'Done in 1h 02m');
  const repo = { state: 'scanning', totalFiles: 200, scanned: 50, estimateSeconds: 30 };
  assert.deepEqual([scanProgressView(null, repo).percentText, scanProgressView(null, repo).etaText], ['25%', 'About 30s remaining']);
  assert.equal(scanProgressView({ state: 'completed', done: 1, total: 1 }, repo).label.startsWith('Repository review'), true, 'an active review outranks a finished web test');
  assert.equal(scanProgressView(null, { ...repo, state: 'paused_by_admin' }).etaText, 'Paused');
  assert.equal(scanProgressView(null, { ...repo, state: 'completed' }).percentText, '100%');
  assert.equal(scanProgressView(null, { state: 'inventory', totalFiles: 0 }).indeterminate, true);
  assert.equal(scanProgressView(undefined, undefined).state, 'idle');
});

test('engine to page: real arsenal records drive the tracker, and the page code renders them', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-scan-progress-'));
  try {
    fs.mkdirSync(path.join(root, 'tools', 'a', 'bin'), { recursive: true });
    fs.writeFileSync(path.join(root, 'tools', 'a', 'bin', 'a'), '#!/bin/sh\necho usage: a\n', { mode: 0o755 });
    fs.mkdirSync(path.join(root, 'tools', 'c'), { recursive: true });
    fs.writeFileSync(path.join(root, 'tools', 'c', 'go.mod'), 'module c\n');
    const tools = [{ id: 'a', toolPath: 'tools/a', defaultStage: 'armor-scan' }, { id: 'b', toolPath: 'tools/missing', defaultStage: 'armor-scan' }, { id: 'c', toolPath: 'tools/c', defaultStage: 'armor-scan' }, { id: 'native', defaultStage: 'rea' }];
    let t = 0; const p = createScanProgress({ now: () => (t += 700), boundTools: tools.filter((x) => x.toolPath).length });
    p.start('run'); for (const s of WEB_TEST_STAGES.slice(0, 7)) p.stage(s);
    const states = [];
    const result = await runArsenalPass({ tools, target: { kind: 'selftest' }, armorRoot: root, humanGate: makeArsenalHumanGate(), record: (id, stage, state) => { states.push(state); p.tool(state); } });
    // No fixture here is on the probe-only list, so none is started and all are recorded as skipped.
    assert.deepEqual([result.verified, result.failed, result.skipped], [0, 0, 3]);
    assert.equal(p.state().toolsDone, 3);
    p.stage('verdict');
    const html = renderArmorDashboard({ token: 't', logo: '', reportLogo: '', emblemMasks: null, termsText: '', checkout: { discordMembership: '#', download: '#' }, version: '1.3.0' });
    for (const id of ['scanProgressBar', 'scanProgressFill', 'scanProgressPercent', 'scanProgressEta', 'scanProgressLabel']) assert.ok(html.includes('id="' + id + '"'), id);
    assert.match(html, /renderScanProgress\(s\.scanProgress,s\.repositoryReview\)/);
    // The page carries these exact functions (injected from source), wired to render().
    assert.ok(html.includes('const scanProgressView=' + scanProgressView.toString() + ';'));
    assert.ok(html.includes('const paintScanProgress=' + paintScanProgress.toString() + ';'));
    assert.ok(html.includes('function renderScanProgress(web,repo){paintScanProgress(q,scanProgressView,web,repo);}'));
    const els = {}; const el = () => { const attrs = {}; return { textContent: '', style: {}, dataset: {}, classList: { on: new Set(), toggle(c, f) { f ? this.on.add(c) : this.on.delete(c); } }, setAttribute: (k, v) => { attrs[k] = v; }, removeAttribute: (k) => { delete attrs[k]; }, attrs }; };
    for (const id of ['#scanProgressFill', '#scanProgressBar', '#scanProgressPercent', '#scanProgressEta', '#scanProgressLabel']) els[id] = el();
    const renderScanProgress = (web, repo) => paintScanProgress((sel) => els[sel], scanProgressView, web, repo);
    renderScanProgress(p.state(), null);
    const total = p.state().total;
    assert.equal(els['#scanProgressFill'].style.width, Math.min(99, Math.floor(100 * (total - 1) / total)) + '%');
    assert.match(els['#scanProgressPercent'].textContent, /^\d+%$/);
    assert.match(els['#scanProgressLabel'].textContent, /^Web test running — verdict · step \d+ of \d+$/);
    p.complete(); renderScanProgress(p.state(), null);
    assert.equal(els['#scanProgressPercent'].textContent, '100%'); assert.equal(els['#scanProgressBar'].attrs['aria-valuenow'], '100');
    assert.equal(els['#scanProgressFill'].dataset.state, 'completed');
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});
