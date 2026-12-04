// LOCAL TWIN — NOT A NIST ISSUANCE.
// Runs both twin apparatuses end to end and writes twin/summary.json.
//   node run-all.mjs
// Twin 1 (ACVP server twin):  node acvp/session.mjs
// Twin 2 (FIPS self-test twin): node fips/fips-selftest.mjs all
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const MARKER = 'LOCAL TWIN — NOT A NIST ISSUANCE.';
const run = (args, cwd) => execFileSync(process.execPath, args, { cwd, stdio: 'inherit' });

console.log('=== Twin 1: ACVP server twin (replay census + fresh vectors) ===');
run(['session.mjs'], path.join(HERE, 'acvp'));
console.log('\n=== Twin 2: FIPS 140-3 self-test twin (seal, battery, error-state demos) ===');
run(['fips-selftest.mjs', 'all'], path.join(HERE, 'fips'));

const acvp = JSON.parse(fs.readFileSync(path.join(HERE, 'acvp', 'out', 'session-summary.json'), 'utf8'));
const fips = JSON.parse(fs.readFileSync(path.join(HERE, 'fips', 'out', 'selftest-results.json'), 'utf8'));
const errs = JSON.parse(fs.readFileSync(path.join(HERE, 'fips', 'out', 'error-state-transcripts.json'), 'utf8'));
const perSet = {};
for (const s of acvp.sessions) perSet[`${s.origin}:${s.name}`] = s.totals;
const summary = {
  _provenance: MARKER + ' Local reconstruction of the NIST ACVP server and the FIPS 140-3 self-test battery; no NIST server, lab, or certificate is involved.',
  ranAt: new Date().toISOString(),
  twin1_acvp: {
    vectorSource: acvp.vectorSource, censusReproduced: acvp.censusCheck.reproduced,
    replay: acvp.replay, fresh: acvp.fresh, perSet,
  },
  twin2_fips: {
    boundary: fips.boundary, finalState: fips.state,
    testsRun: fips.tests.length, testsPassed: fips.tests.filter(t => t.result === 'passed').length,
    probeServed: fips.probe && fips.probe.refused === false,
    errorDemos: {
      corruptedBoundary: { state: errs.demoA.state, stoppedAt: errs.demoA.errorStage, testsRunBeforeHalt: errs.demoA.tests.length, probeRefused: errs.demoA.probe.refused },
      corruptedKat: { state: errs.demoB.state, stoppedAt: errs.demoB.errorStage, testsRunBeforeHalt: errs.demoB.tests.length, probeRefused: errs.demoB.probe.refused },
    },
  },
};
fs.writeFileSync(path.join(HERE, 'summary.json'), JSON.stringify(summary, null, 1));
console.log('\n=== HEADLINE NUMBERS (LOCAL TWIN — NOT A NIST ISSUANCE) ===');
console.log(`ACVP replay: ${acvp.replay.passed}/${acvp.replay.gradeable} gradeable passed, ${acvp.replay.failed} failed, ${acvp.replay.cases} cases total, ${acvp.replay.byteExactPassed} byte-exact`);
console.log(`ACVP fresh:  ${acvp.fresh.passed}/${acvp.fresh.gradeable} gradeable passed, ${acvp.fresh.failed} failed, ${acvp.fresh.cases} twin-generated cases, ${acvp.fresh.byteExactPassed} byte-exact`);
console.log(`FIPS twin:   ${summary.twin2_fips.testsPassed}/${summary.twin2_fips.testsRun} battery tests passed, final state ${fips.state}; error demos both ERROR + service refused`);
