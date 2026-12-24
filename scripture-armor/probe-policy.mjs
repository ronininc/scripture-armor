// The probe-only gate. Owner rule: every registered tool may look, none may
// attack, leave its sandbox, or reach another program.
//
// This is the one place that decides whether a tool may start. It allows by
// name and refuses everything else, so a new registry row, a repointed path or
// a forged `boxed` flag starts nothing until it is listed here.
//
//   native      Armor's own review stages. They have no tool tree, and the
//               arsenal runner never launches them.
//   static-box  Ronin's own read-only analyzers. They run only inside the
//               sealed scanner box: no network, no host writes, no programs.
//   withheld    Everything else. Never started.
//
// arsenal-runner.mjs asks probeLane() before it looks at a tool, and
// assertProbeOnlyLaunch() again where the sandbox command line is built, which
// every launch (the runner and arsenal-boundary.mjs) has to pass through.
import path from 'node:path';

const NATIVE = new Set(['format-inspection', 'source-scan', 'rea-inspection', 'binary-analysis', 'execution-pass']);

// tool tree -> the only script that may be its entry point
const STATIC_BOX = Object.freeze({
  'tools/ronin/boxed-defense': 'boxed-defense.mjs',
  'tools/ronin/scanner-box': 'box-cli.mjs',
});

// Why each live third-party tool is withheld. They talk to a live target over
// an encrypted tunnel the sandbox cannot see into, so Armor cannot prove what
// they send. What cannot be proven probe-only is not run.
const LIVE_REASONS = Object.freeze({
  'colosseum-f-001': 'it guesses GraphQL field names against a live server',
  'colosseum-f-004': 'it sends overload-style GraphQL queries to a live server',
  'colosseum-f-007': 'it floods a live server with guessed parameter names',
  'colosseum-f-008': 'it sends command-injection payloads to a live server',
  'colosseum-f-013': 'it sends template-injection payloads to a live server',
  'colosseum-f-024': 'it downloads the contents of an exposed repository from a live server',
  'colosseum-j-013': 'it queries live name servers about the target',
});

export function probeLane(tool) {
  const withheld = (why) => ({ lane: 'withheld', reason: `Withheld by the probe-only rule: ${why}.` });
  if (!tool || typeof tool.id !== 'string') return withheld('it is not a registered tool');
  if (NATIVE.has(tool.id) && !tool.toolPath) return { lane: 'native', reason: null };
  const script = STATIC_BOX[tool.toolPath];
  const argv = Array.isArray(tool.entry?.argv) ? tool.entry.argv : [];
  if (tool.boxed === true && script && argv[0] === 'node' && argv[1] === script) return { lane: 'static-box', reason: null };
  return withheld(LIVE_REASONS[tool.id] || 'it is not one of the read-only analyzers this build allows');
}

export function probeCensus(tools) {
  const lanes = { native: 0, 'static-box': 0, withheld: 0 };
  const withheld = [];
  for (const tool of tools) {
    const { lane, reason } = probeLane(tool);
    lanes[lane] += 1;
    if (lane === 'withheld') withheld.push({ id: tool.id, name: tool.displayName, path: path.posix.normalize(tool.toolPath || '.'), reason });
  }
  return { total: tools.length, lanes, withheld };
}

// No tool process gets a network. There is no argument that turns this off.
export function assertProbeOnlyLaunch({ network = 'none' } = {}) {
  if (network !== 'none') throw new Error('probe-only rule: a tool may not be started with network access — refused');
}
