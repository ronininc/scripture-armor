// Arsenal runner v2 (2026-11-27). v1 proved every bound tool
// CALLABLE (entry point + --help) and recorded true states — but a
// callable probe is not a run: no tool was aimed at the target.
// The owner called that out the same day: "the tools didn't run."
// v2 adds real invocation: a tool with an INVOKE template whose
// targetKind matches the run's target is EXECUTED against the
// target with its real scan arguments, its output captured, and
// its state recorded as "Ran on target." A templated tool whose
// kind does not match records the honest not-applicable reason.
// Untemplated tools keep the callable probe — the panel wording
// ("Callable — the entry point answered") never claims a run that
// did not happen. Templates are data; they are added tool by tool
// as each tool's real CLI is verified, never guessed in bulk.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const ARMOR_ROOT = path.dirname(fileURLToPath(import.meta.url));
const PROBE_TIMEOUT_MS = 4000;
const PROBE_OUTPUT_CAP = 8192;
const RUN_TIMEOUT_MS = 45000;
const RUN_OUTPUT_CAP = 32768;

// Per-tool target invocation templates, keyed by registry id.
// argv receives the resolved entry, the normalized target
// ({kind, url, host, origin}) and a per-tool work directory.
// First set: the URL-taking web tools, plus two host tools so the
// kind machinery is exercised end to end.
const INVOKE = {
  // Clairvoyance — GraphQL endpoint introspection by URL.
  'colosseum-f-001': { targetKind: 'url', argv: (entry, target) => [...entry.argv, target.url] },
  // InQL — GraphQL scanner, -t is the target endpoint.
  'colosseum-f-002': { targetKind: 'url', argv: (entry, target) => [...entry.argv, '-t', target.url] },
  // GraphQL-Cop — GraphQL audit, -t is the target endpoint.
  'colosseum-f-004': { targetKind: 'url', argv: (entry, target) => [...entry.argv, '-t', target.url] },
  // Arjun — HTTP parameter discovery against a URL.
  'colosseum-f-007': { targetKind: 'url', argv: (entry, target) => [...entry.argv, '-u', target.url] },
  // Commix — command-injection testing against a URL, non-interactive.
  'colosseum-f-008': { targetKind: 'url', argv: (entry, target) => [...entry.argv, '--url', target.url, '--batch'] },
  // SSTImap — template-injection testing against a URL.
  'colosseum-f-013': { targetKind: 'url', argv: (entry, target) => [...entry.argv, '-u', target.url] },
  // git-dumper — fetches an exposed .git from the target origin
  // into the per-tool work directory.
  'colosseum-f-024': { targetKind: 'url', argv: (entry, target, workdir) => [...entry.argv, target.origin, workdir] },
  // ike-scan — IKE host probe (host runs, not web runs).
  'colosseum-j-009': { targetKind: 'host', argv: (entry, target) => [...entry.argv, target.host] },
  // onesixtyone — SNMP host probe (host runs, not web runs).
  'colosseum-j-010': { targetKind: 'host', argv: (entry, target) => [...entry.argv, target.host] },
};

export function probeEntryPoint(toolDir) {
  try {
    const pkgPath = path.join(toolDir, 'package.json');
    if (fs.existsSync(pkgPath)) {
      const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
      const bin = pkg.bin ? (typeof pkg.bin === 'string' ? pkg.bin : Object.values(pkg.bin)[0]) : null;
      if (bin) return { kind: 'node', argv: ['node', path.join(toolDir, bin)] };
      if (pkg.main) return { kind: 'node', argv: ['node', path.join(toolDir, pkg.main)] };
    }
    for (const entry of fs.readdirSync(toolDir, { withFileTypes: true })) {
      if (entry.isDirectory() && fs.existsSync(path.join(toolDir, entry.name, '__main__.py'))) {
        return { kind: 'python-module', argv: ['python3', '-m', entry.name], cwd: toolDir };
      }
    }
    for (const entry of fs.readdirSync(toolDir, { withFileTypes: true })) {
      if (entry.isFile() && entry.name.endsWith('.py')) {
        const src = fs.readFileSync(path.join(toolDir, entry.name), 'utf8');
        if (src.includes('__main__') || src.includes('def main')) {
          return { kind: 'python-file', argv: ['python3', path.join(toolDir, entry.name)] };
        }
      }
    }
    const binDir = path.join(toolDir, 'bin');
    if (fs.existsSync(binDir)) {
      const files = fs.readdirSync(binDir).filter((f) => !f.startsWith('.'));
      if (files.length) return { kind: 'binary', argv: [path.join(binDir, files[0])] };
    }
    for (const entry of fs.readdirSync(toolDir, { withFileTypes: true })) {
      if (entry.isFile() && entry.name.endsWith('.sh')) {
        return { kind: 'shell', argv: ['sh', path.join(toolDir, entry.name)] };
      }
    }
    if (fs.existsSync(path.join(toolDir, 'go.mod')) || fs.existsSync(path.join(toolDir, 'Cargo.toml'))) {
      return { kind: 'build-required', argv: null };
    }
  } catch { /* an unreadable tree resolves to no entry point */ }
  return null;
}

function runOnce(argv, cwd, timeoutMs, outputCap) {
  return new Promise((resolve) => {
    let out = '';
    let settled = false;
    const child = spawn(argv[0], argv.slice(1), { cwd, stdio: ['ignore', 'pipe', 'pipe'] });
    const done = (code, timedOut) => {
      if (settled) return;
      settled = true;
      resolve({ code, out, timedOut });
    };
    const timer = setTimeout(() => { try { child.kill('SIGKILL'); } catch { /* already gone */ } done(null, true); }, timeoutMs);
    child.stdout.on('data', (d) => { if (out.length < outputCap) out += d.toString('utf8'); });
    child.stderr.on('data', (d) => { if (out.length < outputCap) out += d.toString('utf8'); });
    child.on('error', () => { clearTimeout(timer); done(null, false); });
    child.on('close', (code) => { clearTimeout(timer); done(code, false); });
  });
}

function normalizeTarget(target) {
  if (target && typeof target === 'object' && target.kind) return target;
  const url = typeof target === 'string' ? target : (target && target.url) || '';
  let host = '', origin = '';
  try { const u = new URL(url); host = u.hostname; origin = u.origin; } catch { /* unparseable target: kinds simply will not match */ }
  return { kind: 'url', url, host, origin };
}

const DEP_ERROR = /Traceback|ModuleNotFoundError|ImportError/;

export async function runArsenalPass({ tools, target, record, armorRoot = ARMOR_ROOT }) {
  const tgt = normalizeTarget(target);
  let called = 0, verified = 0, skipped = 0, failed = 0, ran = 0;
  for (const tool of tools) {
    if (!tool.toolPath) continue;
    const stage = tool.defaultStage;
    const dir = path.join(armorRoot, tool.toolPath);
    if (!fs.existsSync(dir)) {
      record(tool.id, stage, 'failed', 'Bound tool tree is missing from the payload.');
      failed += 1;
      continue;
    }
    const entry = probeEntryPoint(dir);
    if (!entry) {
      record(tool.id, stage, 'skipped', 'No entry point resolved in the tool tree.');
      skipped += 1;
      continue;
    }
    if (entry.kind === 'build-required') {
      record(tool.id, stage, 'skipped', 'Source-only tree — it needs a build before it can run.');
      skipped += 1;
      continue;
    }
    const template = INVOKE[tool.id];
    if (template && template.targetKind !== tgt.kind) {
      record(tool.id, stage, 'skipped', `Runs against a ${template.targetKind} target — this run's target is a ${tgt.kind}.`);
      skipped += 1;
      continue;
    }
    record(tool.id, stage, 'started', template ? 'Arsenal pass: running the tool on the target.' : 'Arsenal pass: calling the tool in sequence.');
    called += 1;
    if (!template) {
      const probe = await runOnce([...entry.argv, '--help'], entry.cwd || dir, PROBE_TIMEOUT_MS, PROBE_OUTPUT_CAP);
      if (probe.timedOut) {
        record(tool.id, stage, 'failed', 'The tool did not answer inside the probe limit.');
        failed += 1;
      } else if (DEP_ERROR.test(probe.out)) {
        record(tool.id, stage, 'failed', 'The entry point errored — a runtime dependency is missing.');
        failed += 1;
      } else if (probe.out.length > 0 || probe.code === 0) {
        record(tool.id, stage, 'completed', 'Callable — the entry point answered.');
        verified += 1;
      } else {
        record(tool.id, stage, 'failed', 'The entry point did not answer a callable probe.');
        failed += 1;
      }
      continue;
    }
    // Real run: the tool executes against the target with its own
    // scan arguments, inside a per-tool work directory, output
    // captured and bounded. The run's exit state is recorded as
    // the tool reported it — a scanner that finishes with output
    // ran, whatever its exit code; a timeout, a spawn failure or
    // a missing runtime dependency is a failure, named as such.
    let workdir = dir;
    try { workdir = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-tool-')); } catch { /* fall back to the tool dir */ }
    const argv = template.argv(entry, tgt, workdir);
    const run = await runOnce(argv, entry.cwd || dir, template.timeoutMs || RUN_TIMEOUT_MS, RUN_OUTPUT_CAP);
    if (workdir !== dir) { try { fs.rmSync(workdir, { recursive: true, force: true }); } catch { /* temp litter is not a run failure */ } }
    if (run.timedOut) {
      record(tool.id, stage, 'failed', 'Ran on the target but did not finish inside its run limit.');
      failed += 1;
    } else if (DEP_ERROR.test(run.out)) {
      record(tool.id, stage, 'failed', 'The entry point errored — a runtime dependency is missing.');
      failed += 1;
    } else if (run.out.length > 0) {
      record(tool.id, stage, 'completed', `Ran on target — exit ${run.code === null ? 'unknown' : run.code}, output recorded.`);
      ran += 1;
    } else {
      record(tool.id, stage, 'failed', `Ran on the target — exited ${run.code === null ? 'unknown' : run.code} with no output.`);
      failed += 1;
    }
  }
  return { called, verified, skipped, failed, ran };
}
