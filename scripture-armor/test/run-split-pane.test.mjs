// Owner ruling 2026-12-09 (t805–t812, revised): RUN page is ONLY
// 1) sandbox intake (full-width)  2) collective progress bar
// 3) two boxes — LEFT live tool roster, RIGHT run record.
// No middle terminal panel; no bottom duplicate TOOLS/RUN RECORD section.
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
});

test('RUN pane order: intake → progress → live roster | run record', () => {
  const run = html.slice(html.indexOf('data-pane="run"'));
  const intakeAt = run.indexOf('REVIEW_INTAKE_MARKUP') >= 0 ? run.indexOf('${REVIEW_INTAKE_MARKUP}') : run.indexOf('sandbox-intake');
  // renderArmorDashboard interpolates REVIEW_INTAKE_MARKUP, so sandbox-intake appears
  const intake = run.indexOf('sandbox-intake');
  const progress = run.indexOf('class="scan-progress run-progress"');
  const split = run.indexOf('class="run-split"');
  assert.ok(intake > 0 && progress > intake && split > progress, `order intake(${intake}) progress(${progress}) split(${split})`);
  assert.match(run, /id="toolRosterLive"/);
  assert.match(run, /id="reviewTerminal"/);
  assert.match(run, /id="terminal"/);
  assert.match(run, /id="findings"/);
  assert.match(run, /id="scanProgressBar"/);
  assert.doesNotMatch(run, /TOOLS AVAILABLE ON THIS SURFACE/);
  assert.doesNotMatch(run, /RUN TERMINAL — EACH TOOL AS IT RUNS/);
});

test('intake markup no longer embeds a middle run terminal', async () => {
  const { REVIEW_INTAKE_MARKUP } = await import('../review-controls.mjs');
  assert.equal((REVIEW_INTAKE_MARKUP.match(/id="reviewTerminal"/g) || []).length, 0);
  assert.doesNotMatch(REVIEW_INTAKE_MARKUP, /RUN TERMINAL — EACH TOOL AS IT RUNS/);
});
