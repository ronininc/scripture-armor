#!/usr/bin/env node
// run-all-tests.mjs — the ONE aggregate test command (Codex gap 10).
//
// Before this, package.json's "test" ran only the default suite and
// the other seven batteries ran only when someone remembered their
// filenames — a green `npm test` said almost nothing. This runner
// executes EVERY suite sequentially, in a fixed order, and fails if
// any suite exits non-zero OR prints a FAIL / SKIP line that is not
// allowlisted in test/aggregate-allowlist.txt (one substring per
// line; '#' comments). Environment-bound skips (no /dev/kvm, no
// Ghidra on this machine) belong in the allowlist, named and
// visible — never silently ignored by the runner itself.

import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const HERE = path.dirname(new URL(import.meta.url).pathname);
const SUITES = [
  'run-tests-rescan-hardening.mjs',
  'run-tests.mjs',
  'run-tests-v2-scan.mjs',
  'run-tests-scan-languages.mjs',
  'run-tests-v2-cell.mjs',
  'run-tests-v2-airlock.mjs',
  'run-tests-v2-estate.mjs',
  'run-tests-v4-pq.mjs',
  'run-tests-v2-phase4.mjs',
  'run-tests-gemini-fix.mjs',
  'run-tests-codex-gaps.mjs',
  'run-tests-license.mjs',
  'run-tests-approval-hardening.mjs',
  'run-tests-custody.mjs',
  'run-tests-identity-seal.mjs',
  'run-tests-identity-rotation.mjs',
  'run-tests-dns-shield.mjs',
  'run-tests-dns-shield-regressions.mjs',
  'run-tests-twin-scan.mjs',
];
const allowlist = fs.existsSync(path.join(HERE, 'aggregate-allowlist.txt'))
  ? fs.readFileSync(path.join(HERE, 'aggregate-allowlist.txt'), 'utf8')
    .split('\n').map((l) => l.trim()).filter((l) => l && !l.startsWith('#'))
  : [];
const allowlisted = (line) => allowlist.some((a) => line.includes(a));

function runSuite(file) {
  return new Promise((resolve) => {
    const proc = spawn(process.execPath, [path.join(HERE, file)], { stdio: ['ignore', 'pipe', 'pipe'] });
    let out = '';
    proc.stdout.on('data', (d) => { out += d; process.stdout.write(d); });
    proc.stderr.on('data', (d) => { out += d; process.stderr.write(d); });
    proc.on('close', (code) => resolve({ code, out }));
  });
}

const verdicts = [];
for (const suite of SUITES) {
  console.log(`\n================ ${suite} ================`);
  const { code, out } = await runSuite(suite);
  const badLines = out.split('\n')
    .filter((l) => /^\s*(FAIL|SKIP)\b/.test(l) && !allowlisted(l))
    .map((l) => l.trim());
  const ok = code === 0 && badLines.length === 0;
  verdicts.push({ suite, ok, code, badLines });
  console.log(`---- ${suite}: ${ok ? 'OK' : `FAILED (exit ${code})`}${badLines.length ? ` — unallowlisted lines: ${badLines.join(' | ')}` : ''}`);
}

console.log('\n================ AGGREGATE ================');
for (const v of verdicts) console.log(`${v.ok ? 'PASS' : 'FAIL'}  ${v.suite}`);
const failed = verdicts.filter((v) => !v.ok);
console.log(failed.length
  ? `\nAGGREGATE FAILED: ${failed.map((f) => f.suite).join(', ')}`
  : '\nALL SUITES PASSED');
process.exit(failed.length ? 1 : 0);
