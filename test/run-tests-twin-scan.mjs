#!/usr/bin/env node
// Sequential digital-twin scan battery: hardware → firmware → software.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { STAGE_ORDER, loadTwin, scanTwin } from '../lib/twin-scan.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.join(HERE, '..');
const FIX = path.join(HERE, 'fixtures-twin');
const CLI = path.join(ROOT, 'twin-scan.mjs');

let pass = 0, fail = 0;
const check = (name, ok, info = '') => {
  if (ok) { pass++; console.log(`  PASS ${name}`); }
  else { fail++; console.log(`  FAIL ${name}${info ? ` — ${info}` : ''}`); }
};

function rules(report) {
  return (report.findings || []).map((f) => f.ruleId);
}

console.log('\n[T1] clean twin passes and records strict stage order');
{
  const order = [];
  const report = scanTwin(path.join(FIX, 'clean'), {
    onStage(name, payload) { order.push({ name, order: payload.order, hasPrior: payload.prior != null }); },
  });
  check('clean verdict is pass', report.verdict === 'pass', `${report.verdict} ${rules(report).join(',')}`);
  check('stageOrder is hardware, firmware, software', JSON.stringify(report.stageOrder) === JSON.stringify(['hardware', 'firmware', 'software']));
  check('observer saw hardware then firmware then software', order.map((s) => s.name).join('>') === 'hardware>firmware>software', order.map((s) => s.name).join('>'));
  check('firmware observer received hardware summary', order[1]?.hasPrior === true);
  check('software observer received prior summaries', order[2]?.hasPrior === true);
  check('three stage receipts exist', report.stages.length === 3 && report.stages.every((s) => /^[0-9a-f]{64}$/.test(s.receipt)));
  check('firmware priorReceipt matches hardware receipt', report.stages[1].priorReceipt === report.stages[0].receipt);
  check('software priorReceipt matches firmware receipt', report.stages[2].priorReceipt === report.stages[1].receipt);
  check('hardware finished before firmware started', report.stages[0].finishedAt <= report.stages[1].startedAt);
  check('firmware finished before software started', report.stages[1].finishedAt <= report.stages[2].startedAt);
  check('stage names follow STAGE_ORDER', report.stages.map((s) => s.stage).join(',') === STAGE_ORDER.join(','));
  check('containment flags stay closed', report.containment.targetExecuted === false && report.containment.ghidraInvoked === false && report.containment.networkEgress === false && report.containment.decompiled === false);
  check('clean findings stay empty', report.findings.length === 0, rules(report).join(','));
}

console.log('\n[T2] risky twin fails and surfaces cross-layer findings in sequence');
{
  const report = scanTwin(path.join(FIX, 'risky'));
  const ids = rules(report);
  check('risky verdict is fail', report.verdict === 'fail', report.verdict);
  check('hardware debug JTAG is reported', ids.includes('hardware.debug-jtag-exposed'));
  check('firmware unsigned updates are reported', ids.includes('firmware.unsigned-updates-allowed'));
  check('firmware stage sees hardware debug context', report.stages[1].summary.hardwareContext.exposedDebug.includes('jtag'));
  check('cross debug+unsigned firmware is on the firmware stage', report.findings.some((f) => f.ruleId === 'cross.debug-and-unsigned-firmware' && f.stage === 'firmware'));
  check('software privileged entry is reported', ids.includes('software.privileged-entry') || ids.some((id) => /privilege/.test(id)));
  check('software stage sees firmware unsigned context', report.stages[2].summary.firmwareContext.unsigned === true);
  check('cross debug+unsigned+privileged is on the software stage', report.findings.some((f) => f.ruleId === 'cross.debug-unsigned-privileged' && f.stage === 'software'));
  check('unified findings carry stage, ruleId, severity, evidence, remediation', report.findings.every((f) => f.stage && f.ruleId && f.severity && f.evidence && f.remediation));
  check('hardcoded firmware credential value is redacted', !JSON.stringify(report).includes('fixture-not-a-real-secret'));
  check('firmware binaries were hashed and not executed', (report.stages[1].summary.binaries || []).every((b) => b.executed === false && b.decompiled === false && b.sha256));
  check('REA intake ran on the software layer', typeof report.stages[2].summary.reaVerdict === 'string');
}

console.log('\n[T3] fail-closed on invalid or missing input');
{
  const missing = scanTwin(path.join(FIX, 'does-not-exist'));
  check('missing path is refused', missing.verdict === 'refused' && missing.stages.length === 0, missing.verdict);
  const bad = scanTwin(path.join(FIX, 'bad-json'));
  check('invalid JSON is refused', bad.verdict === 'refused', `${bad.verdict} ${bad.reason}`);
  const incomplete = scanTwin(path.join(FIX, 'missing-firmware'));
  check('missing firmware layer is refused', incomplete.verdict === 'refused' && /firmware/i.test(incomplete.reason || ''), incomplete.reason);
  const empty = scanTwin('');
  check('empty path is refused', empty.verdict === 'refused');
  let threw = false;
  try { loadTwin(path.join(FIX, 'bad-json')); } catch { threw = true; }
  check('loadTwin throws on invalid JSON (scanTwin still returns refused)', threw);
}

console.log('\n[T4] CLI usage, JSON report, and exit codes');
{
  const help = spawnSync(process.execPath, [CLI, '--help'], { encoding: 'utf8' });
  check('help exits 0 and names the three stages', help.status === 0 && /hardware/.test(help.stdout) && /firmware/.test(help.stdout) && /software/.test(help.stdout));
  const noArgs = spawnSync(process.execPath, [CLI], { encoding: 'utf8' });
  check('no-args prints usage and exits 2', noArgs.status === 2 && /Usage:/.test(noArgs.stdout + noArgs.stderr));
  const clean = spawnSync(process.execPath, [CLI, path.join(FIX, 'clean')], { encoding: 'utf8' });
  let cleanReport = null;
  try { cleanReport = JSON.parse(clean.stdout); } catch { /* handled below */ }
  check('CLI clean twin exits 0 with JSON pass', clean.status === 0 && cleanReport?.verdict === 'pass', `status=${clean.status} verdict=${cleanReport?.verdict}`);
  const risky = spawnSync(process.execPath, [CLI, path.join(FIX, 'risky', 'twin.json')], { encoding: 'utf8' });
  let riskyReport = null;
  try { riskyReport = JSON.parse(risky.stdout); } catch { /* handled below */ }
  check('CLI accepts a manifest path and exits 1 on fail', risky.status === 1 && riskyReport?.verdict === 'fail', `status=${risky.status}`);
  check('CLI report keeps hardware→firmware→software receipts', riskyReport?.stages?.map((s) => s.stage).join('>') === 'hardware>firmware>software');
  const refused = spawnSync(process.execPath, [CLI, path.join(FIX, 'missing-firmware')], { encoding: 'utf8' });
  let refusedReport = null;
  try { refusedReport = JSON.parse(refused.stdout); } catch { /* handled below */ }
  check('CLI refused input exits 2 with JSON refused', refused.status === 2 && refusedReport?.verdict === 'refused');
}

console.log('\n[T5] symlink twin root is refused; scan does not execute fixture scripts');
{
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'twin-scan-'));
  const link = path.join(tmp, 'twin-link');
  fs.symlinkSync(path.join(FIX, 'clean'), link);
  const report = scanTwin(link);
  check('symlink twin root fails closed', report.verdict === 'refused', report.reason);
  const marker = path.join(tmp, 'executed');
  const probe = path.join(FIX, 'risky', 'software', 'src', 'admin.sh');
  check('fixture script still present and unexecuted', fs.existsSync(probe) && !fs.existsSync(marker));
}

console.log('\n[T6] two clean runs produce the same findings, verdict, and receipts');
{
  const a = scanTwin(path.join(FIX, 'clean'));
  const b = scanTwin(path.join(FIX, 'clean'));
  check('verdicts match', a.verdict === b.verdict);
  check('receipts match', a.stages.map((s) => s.receipt).join() === b.stages.map((s) => s.receipt).join());
  check('findings match', JSON.stringify(a.findings) === JSON.stringify(b.findings));
}

console.log(`\n${pass} passed, ${fail} failed`);
if (fail) process.exit(1);
