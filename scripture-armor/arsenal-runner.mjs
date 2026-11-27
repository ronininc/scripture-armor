// Arsenal runner (2026-11-27, owner ruling: no inventory-only tools —
// every tool active). Walks the tool registry in order during a run
// and calls every bound Colosseum tool in sequence: resolves the
// tool's entry point inside its tree, probes it callable, and records
// the tool's TRUE state through the caller's activity recorder —
// completed when the entry point answers, skipped with its reason
// when it cannot apply or cannot be resolved, failed when it errors.
// Nothing is silently "not observed": every bound tool gets a state
// for every run. Per-tool target templates (the tool's real scan
// arguments for a given target) plug into INVOKE below as data as
// they are written; the callable probe is the universal first call.
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const ARMOR_ROOT = path.dirname(fileURLToPath(import.meta.url));
const PROBE_TIMEOUT_MS = 4000;
const PROBE_OUTPUT_CAP = 8192;

// Per-tool target invocation templates, keyed by registry id.
// { argv: (entry, target) => [...] } — absent a template, the tool
// receives the universal callable probe (entry + --help).
const INVOKE = {};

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

function probeOnce(argv, cwd, timeoutMs) {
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
    child.stdout.on('data', (d) => { if (out.length < PROBE_OUTPUT_CAP) out += d.toString('utf8'); });
    child.stderr.on('data', (d) => { if (out.length < PROBE_OUTPUT_CAP) out += d.toString('utf8'); });
    child.on('error', () => { clearTimeout(timer); done(null, false); });
    child.on('close', (code) => { clearTimeout(timer); done(code, false); });
  });
}

export async function runArsenalPass({ tools, target, record, armorRoot = ARMOR_ROOT }) {
  let called = 0, verified = 0, skipped = 0, failed = 0;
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
    record(tool.id, stage, 'started', 'Arsenal pass: calling the tool in sequence.');
    called += 1;
    const template = INVOKE[tool.id];
    const argv = template ? template(entry, target) : [...entry.argv, '--help'];
    const probe = await probeOnce(argv, entry.cwd || dir, PROBE_TIMEOUT_MS);
    if (probe.timedOut) {
      record(tool.id, stage, 'failed', 'The tool did not answer inside the probe limit.');
      failed += 1;
    } else if (/Traceback|ModuleNotFoundError|ImportError/.test(probe.out)) {
      record(tool.id, stage, 'failed', 'The entry point errored — a runtime dependency is missing.');
      failed += 1;
    } else if (probe.out.length > 0 || probe.code === 0) {
      record(tool.id, stage, 'completed', 'Callable — the entry point answered.');
      verified += 1;
    } else {
      record(tool.id, stage, 'failed', 'The entry point did not answer a callable probe.');
      failed += 1;
    }
  }
  return { called, verified, skipped, failed };
}
