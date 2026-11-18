#!/usr/bin/env node
// macOS pf anchor — PARSE-ONLY check. TEST / STAGING / NOT PRODUCTION.
//   node test/staging/pf-parse-check.mjs [--out <dir>]
// Compiles Armor's pf anchor (firewall/adapters/macos-pf.mjs) for the bundled baseline and for the demo's owner egress
// allowlist, writes the anchor files, and runs ONLY `/sbin/pfctl -n -v -f <file>` on each: -n parses and never loads
// anything into the kernel. No sudo is ever used; if pfctl needs privileges to parse, that is reported, not worked
// around. pf stays exactly as it was: the script records `pfctl -s info`-free evidence (no privileged query either).
// The macOS firewall stays NOT ENFORCED: enforcing needs an admin-approved anchor load or a signed Network Extension.
import '../release/lib/keychain-tripwire.mjs';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const LABEL = 'TEST / STAGING / NOT PRODUCTION';
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const PFCTL = '/sbin/pfctl';

/** The only pfctl invocation this file may make: parse-only. Throws on anything else. */
export function parseOnlyArgv(file) {
  const argv = ['-n', '-v', '-f', file];
  if (argv[0] !== '-n' || argv.some((a) => /^-(e|E|d|X|F|a|k|K)$/.test(a))) throw new Error('pf: only parse-only (-n) is allowed');
  return argv;
}

export async function pfParseCheck({ out, log = (s) => process.stdout.write(`${s}\n`) } = {}) {
  const say = (s) => log(`[${LABEL}] ${s}`);
  if (process.getuid?.() === 0) throw new Error('refusing to run as root: the parse-only check must not have the privilege to load anything');
  const { bundledBaseline } = await import(path.join(ROOT, 'firewall', 'baseline.mjs'));
  const { effectivePolicy } = await import(path.join(ROOT, 'firewall', 'policy-v2.mjs'));
  const { compilePfAnchor, pfLoadPlan, ANCHOR } = await import(path.join(ROOT, 'firewall', 'adapters', 'macos-pf.mjs'));
  const { demoAllowlist } = await import(path.join(ROOT, 'firewall', 'netns', 'demo-policies.mjs'));
  fs.mkdirSync(out, { recursive: true });
  const base = bundledBaseline();
  const results = [];
  for (const [name, p] of [['baseline', base], ['owner-allowlist-demo', demoAllowlist(base)]]) {
    const anchor = compilePfAnchor(effectivePolicy(p.policy, p.feed));
    const file = path.join(out, `armor-${name}.pf.conf`); fs.writeFileSync(file, anchor.text);
    if (process.platform !== 'darwin' || !fs.existsSync(PFCTL)) { results.push({ name, file, status: 'not-run', reason: 'pfctl is macOS-only' }); say(`${name}: pfctl not available here`); continue; }
    const argv = parseOnlyArgv(file);
    const r = spawnSync(PFCTL, argv, { encoding: 'utf8', timeout: 30_000, env: { PATH: '/usr/bin:/bin:/usr/sbin:/sbin', LANG: 'C' } });
    const needsRoot = /Permission denied|Operation not permitted|must be root/i.test(r.stderr ?? '');
    const res = { name, file, rules: anchor.text.split('\n').filter((l) => l && !l.startsWith('#')).length, command: `${PFCTL} ${argv.join(' ')}`, exit: r.status,
      status: r.status === 0 ? 'parsed' : needsRoot ? 'needs-root (not attempted with sudo)' : 'parse-error', parsedLines: (r.stdout ?? '').split('\n').filter(Boolean).length, stderr: (r.stderr ?? '').trim().slice(0, 600), loaded: false };
    results.push(res);
    fs.writeFileSync(path.join(out, `pfctl-nvf-${name}.txt`), `# ${new Date().toISOString()} ${res.command} (parse only, -n = never loaded; uid ${process.getuid?.()}, no sudo)\n# exit ${r.status}\n${r.stdout ?? ''}\n# stderr\n${r.stderr ?? ''}`);
    say(`${name}: ${res.command} -> exit ${r.status} (${res.status}); ${res.rules} anchor lines, ${res.parsedLines} parsed lines echoed; loaded: NO`);
  }
  const summary = { label: LABEL, anchor: ANCHOR, macosFirewall: 'NOT ENFORCED (parse-only; nothing loaded; pf state untouched)', results,
    enablingNeeds: ['an administrator-approved privileged helper that loads the anchor and references it from the main ruleset (pfLoadPlan below), on a DISPOSABLE Mac or macOS VM first', 'OR a Developer-ID-signed, notarized app with a Network Extension (content filter) and the com.apple.developer.networking.networkextension entitlement, approved by the user in System Settings', 'real-traffic probes on that machine before any class is reported as verified'],
    pfLoadPlan: pfLoadPlan('<anchor file>') };
  fs.writeFileSync(path.join(out, 'pf-parse-check.json'), `${JSON.stringify(summary, null, 1)}\n`);
  say(`macOS firewall: NOT ENFORCED. Enabling it is the owner's decision (admin-approved pf anchor load or a signed Network Extension, on a disposable Mac/VM first).`);
  return summary;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const argv = process.argv.slice(2); const out = argv.includes('--out') ? argv[argv.indexOf('--out') + 1] : fs.mkdtempSync(path.join(os.tmpdir(), 'pf-parse-'));
  pfParseCheck({ out: path.resolve(out) }).then((s) => { process.exitCode = s.results.every((r) => r.status === 'parsed' || r.status === 'not-run') ? 0 : 1; })
    .catch((e) => { console.error(`[${LABEL}] ${e.message}`); process.exitCode = 2; });
}
