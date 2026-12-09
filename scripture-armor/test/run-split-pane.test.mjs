// Owner ruling 2026-12-09 (t805–t812): one RUN page — intake on top,
// tools | run-record side by side, collective progress underneath.
// FINDINGS / SCAN / SANDBOX REVIEW are no longer separate dataset panes.
import test from 'node:test';
import assert from 'node:assert/strict';
import { renderArmorDashboard } from '../dashboard-view.mjs';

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
  assert.match(html, />RUN</);
});

test('RUN pane: intake on top, two-box split, progress below both', () => {
  const run = html.slice(html.indexOf('data-pane="run"'));
  const intakeAt = run.indexOf('sandbox-intake');
  const splitAt = run.indexOf('class="run-split"');
  const progressAt = run.indexOf('class="scan-progress run-progress"');
  assert.ok(intakeAt > 0 && splitAt > intakeAt && progressAt > splitAt, 'order: intake → split → progress');
  assert.match(run, /aria-label="Tool roster feed"/);
  assert.match(run, /aria-label="Run record feed"/);
  assert.match(run, /TOOLS AVAILABLE ON THIS SURFACE/);
  assert.match(run, /id="terminal"/);
  assert.match(run, /id="terminalCoverage"/);
  assert.match(run, /id="findings"/);
  assert.match(run, /id="scanProgressBar"/);
  // Progress is outside the split boxes.
  const afterSplit = run.slice(splitAt);
  const closeSplit = afterSplit.indexOf('</div>\n<div class="scan-progress');
  assert.ok(closeSplit > 0, 'progress follows the split grid, not nested inside a run-box');
});
