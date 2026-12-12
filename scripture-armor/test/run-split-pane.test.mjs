// Owner ruling 2026-12-09: RUN page fits the window.
// Order: intake → progress → live roster | run record.
// Whole-page scroll avoided; only feeds inside the two boxes scroll vertically.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { renderArmorDashboard } from '../dashboard-view.mjs';

const src = fs.readFileSync(new URL('../dashboard-view.mjs', import.meta.url), 'utf8');
const html = renderArmorDashboard({
  token: 'test', logo: '', reportLogo: '', emblemMasks: '', termsText: '',
  checkout: { discordMembership: 'https://example.invalid/d', download: 'https://example.invalid/p' },
  version: '1.3.0',
});

test('datasets nav is OVERVIEW + RUN only', () => {
  assert.match(html, /data-pane="overview"/);
  assert.match(html, /data-pane="run"/);
  assert.doesNotMatch(html, /data-pane="findings"/);
  assert.doesNotMatch(html, /data-pane="feed"/);
  assert.doesNotMatch(html, /data-pane="review"/);
});

test('RUN pane order: intake → progress → live roster | run record', () => {
  const run = html.slice(html.indexOf('data-pane="run"'));
  const intake = run.indexOf('sandbox-intake');
  const progress = run.indexOf('class="scan-progress run-progress"');
  const split = run.indexOf('class="run-split"');
  assert.ok(intake > 0 && progress > intake && split > progress, `order intake(${intake}) progress(${progress}) split(${split})`);
  assert.match(run, /id="toolRosterLive"/);
  assert.match(run, /id="reviewTerminal"/);
  assert.match(run, /id="terminal"/);
  assert.match(run, /id="findings"/);
  assert.doesNotMatch(run, /TOOLS AVAILABLE ON THIS SURFACE/);
  assert.doesNotMatch(run, /RUN TERMINAL — EACH TOOL AS IT RUNS/);
});

test('intake markup has no embedded middle run terminal', async () => {
  const { REVIEW_INTAKE_MARKUP } = await import('../review-controls.mjs');
  assert.equal((REVIEW_INTAKE_MARKUP.match(/id="reviewTerminal"/g) || []).length, 0);
});

test('RUN pane fits the window; each box scrolls independently', () => {
  assert.match(src, /pane\[data-pane="run"\]\{[^}]*overflow:hidden/);
  assert.match(src, /max-height:calc\(100vh/);
  // Left box body scrolls alone
  assert.match(src, /roster-live\{[^}]*overflow-y:auto/);
  // Right box body (.run-record) is the single scroll container for that box
  assert.match(src, /\.run-record\{[^}]*overflow-y:auto/);
  // Nested terminal/findings must NOT create competing scroll regions
  assert.match(src, /#reviewTerminal,\.run-box #terminal\{[^}]*overflow:visible/);
  assert.match(src, /#findings\{[^}]*overflow:visible/);
  assert.match(src, /overflow-x:hidden/);

  // Advanced/protection feed stay off the RUN page so the two boxes keep the space
  assert.match(src, /pane\[data-pane="run"\] > details[\s\S]*?display:none !important/);
});

test('reports deliver only via DOWNLOAD REPORT to a chosen folder', () => {
  assert.match(html, /id="runExportReport"/);
  assert.match(html, /DOWNLOAD REPORT/);
  assert.match(html, /Live stream only — the deliverable report is the DOWNLOAD REPORT file/);
  // Inline finding-report panel stays demoted (hidden) in the RUN pane CSS
  assert.match(src, /#findingReportPanel/);
  assert.match(src, /display:none !important/);
});
