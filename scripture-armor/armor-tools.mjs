#!/usr/bin/env node
// armor-tools.mjs — local tool calls for Scripture Armor's own tools, one at a time or as a group.
//
//   node armor-tools.mjs list                                   tools and groups (JSON)
//   node armor-tools.mjs describe <tool|group>                  one tool's input schema / one group's members
//   node armor-tools.mjs call <tool> [--input '<json>'] [--identity-dir D]
//   node armor-tools.mjs group <group> [--input '<json>'] [--identity-dir D] [--continue-on-failure]
//
// Every tool is an existing Armor command listed in armor-tools.json. The dispatcher builds an argument array from the
// declared template (never a shell string), accepts only the inputs a tool declares, refuses values that could be read
// as flags, requires absolute paths for path inputs, and runs the command with THIS node binary (the bundled runtime when
// run from the app or the card). Interactive tools inherit the terminal: passphrases and recovery words are typed into
// the Armor command itself and never pass through here. There is no network or remote interface.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { productPaths, assertProductIdentityDir } from './product-paths.mjs';
import { transportFor, sessionRuntimeDir } from './daemon-transport.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const MANIFEST = JSON.parse(fs.readFileSync(path.join(HERE, 'armor-tools.json'), 'utf8'));
const FLAG_LIKE = /^-/;

export class ToolCallError extends Error { constructor(code, message) { super(`${code}: ${message}`); this.code = code; } }

/** Validate `input` against a tool's declared schema. Returns a clean copy. Throws ToolCallError. */
export function validateInput(name, input = {}) {
  const tool = MANIFEST.tools[name];
  if (!tool) throw new ToolCallError('unknown-tool', `no tool named ${JSON.stringify(name)}`);
  if (input === null || typeof input !== 'object' || Array.isArray(input)) throw new ToolCallError('input-invalid', 'input must be a JSON object');
  const schema = tool.input ?? {};
  const out = {};
  for (const k of Object.keys(input)) if (!Object.hasOwn(schema, k)) throw new ToolCallError('input-invalid', `${name} does not take "${k}" (takes: ${Object.keys(schema).join(', ') || 'nothing'})`);
  for (const [k, spec] of Object.entries(schema)) {
    const v = input[k];
    if (v === undefined || v === null || v === '') { if (spec.required) throw new ToolCallError('input-invalid', `${name} needs "${k}"`); continue; }
    if (typeof v !== 'string') throw new ToolCallError('input-invalid', `"${k}" must be a string`);
    if (v.length > (spec.max ?? 4096) || /[\0\n\r]/.test(v)) throw new ToolCallError('input-invalid', `"${k}" is too long or has control characters`);
    if (FLAG_LIKE.test(v)) throw new ToolCallError('input-invalid', `"${k}" may not start with "-"`);
    if (spec.type === 'path' && !path.isAbsolute(v)) throw new ToolCallError('input-invalid', `"${k}" must be an absolute path`);
    if (spec.pattern && !new RegExp(spec.pattern).test(v)) throw new ToolCallError('input-invalid', `"${k}" does not match ${spec.pattern}`);
    if (spec.enum && !spec.enum.includes(v)) throw new ToolCallError('input-invalid', `"${k}" must be one of ${spec.enum.join(', ')}`);
    out[k] = v;
  }
  return out;
}

/** Build the argv for a tool. Optional groups (nested arrays) are kept only when every placeholder in them has a value. */
export function buildArgv(name, input, identityDir) {
  const tool = MANIFEST.tools[name];
  const vals = { ...input, identity_dir: identityDir };
  const fill = (tok) => tok.replace(/\{([a-z_]+)\}/g, (_, k) => { if (vals[k] === undefined) throw new ToolCallError('input-invalid', `missing ${k}`); return vals[k]; });
  const out = [];
  for (const t of tool.argv) {
    if (Array.isArray(t)) { if (t.every((x) => [...x.matchAll(/\{([a-z_]+)\}/g)].every((m) => vals[m[1]] !== undefined))) out.push(...t.map(fill)); }
    else out.push(fill(t));
  }
  const script = path.join(HERE, out[0]);
  if (!script.startsWith(HERE + path.sep) || !fs.existsSync(script)) throw new ToolCallError('tool-unavailable', `${out[0]} is not in this Armor bundle`);
  return [script, ...out.slice(1)];
}

// The pid file is runtime state: in session mode (ARMOR_RUNTIME_DIR, see daemon-transport.mjs) it lives in the session's
// private host runtime dir, never on the card; otherwise beside the identity as before.
const pidFile = (identityDir) => { const rt = sessionRuntimeDir(); return rt ? path.join(rt, 'armor-tools.vaultd.pid') : path.join(identityDir, 'armor-tools.vaultd.pid'); };

function runChild(argv, { interactive, timeoutMs }) {
  return new Promise((resolve) => {
    const p = spawn(process.execPath, argv, { stdio: interactive ? 'inherit' : ['ignore', 'pipe', 'pipe'], env: process.env });
    let stdout = '', stderr = '';
    if (!interactive) { p.stdout.on('data', (d) => { if (stdout.length < 1 << 20) stdout += d; }); p.stderr.on('data', (d) => { if (stderr.length < 1 << 16) stderr += d; }); }
    const to = interactive ? null : setTimeout(() => p.kill('SIGTERM'), timeoutMs);
    p.on('close', (code, signal) => { if (to) clearTimeout(to); resolve({ exitCode: code, signal, stdout, stderr }); });
    p.on('error', (e) => resolve({ exitCode: null, signal: null, stdout, stderr: String(e.message) }));
  });
}

async function startDaemon(argv, identityDir) {
  const pf = pidFile(identityDir);
  try { const pid = Number(fs.readFileSync(pf, 'utf8')); if (pid > 0) { process.kill(pid, 0); return { ok: true, alreadyRunning: true, pid }; } } catch { /* not running */ }
  fs.mkdirSync(identityDir, { recursive: true, mode: 0o700 });
  const log = fs.openSync(path.join(identityDir, 'armor-tools.vaultd.out'), 'a', 0o600);
  const p = spawn(process.execPath, argv, { detached: true, stdio: ['ignore', log, log], env: process.env });
  p.unref(); fs.closeSync(log);
  fs.writeFileSync(pf, String(p.pid), { mode: 0o600 });
  const sock = transportFor(identityDir).ownerSocket;
  for (let i = 0; i < 100 && !fs.existsSync(sock); i++) { await new Promise((r) => setTimeout(r, 100)); try { process.kill(p.pid, 0); } catch { break; } }
  const up = fs.existsSync(sock);
  return { ok: up, pid: p.pid, ...(up ? {} : { error: 'daemon did not open its owner socket; see armor-tools.vaultd.out in the identity directory' }) };
}

async function stopDaemon(identityDir) {
  const pf = pidFile(identityDir);
  let pid; try { pid = Number(fs.readFileSync(pf, 'utf8')); } catch { return { ok: true, running: false }; }
  try { process.kill(pid, 'SIGTERM'); } catch { fs.rmSync(pf, { force: true }); return { ok: true, running: false }; }
  for (let i = 0; i < 100; i++) { await new Promise((r) => setTimeout(r, 100)); try { process.kill(pid, 0); } catch { fs.rmSync(pf, { force: true }); return { ok: true, stopped: pid }; } }
  return { ok: false, error: `daemon ${pid} did not stop within 10 s` };
}

/** Call one tool. Returns a JSON-serialisable result; never throws for tool failures. */
export async function callTool(name, input = {}, { identityDir, timeoutMs = 300000 } = {}) {
  const started = new Date().toISOString();
  try {
    const clean = validateInput(name, input);
    const tool = MANIFEST.tools[name];
    if (tool.builtin === 'stop-daemon') return { tool: name, started, ...(await stopDaemon(identityDir)) };
    const argv = buildArgv(name, clean, identityDir);
    if (tool.daemon) return { tool: name, started, ...(await startDaemon(argv, identityDir)) };
    if (tool.interactive && !process.stdin.isTTY && !argv.includes('--passphrase-stdin')) {
      return { tool: name, started, ok: false, error: 'interactive-tool: run it in a terminal (it asks for the passphrase itself)' };
    }
    const r = await runChild(argv, { interactive: !!tool.interactive, timeoutMs });
    let output = r.stdout.trim(); try { output = JSON.parse(output); } catch { /* text */ }
    return { tool: name, started, ok: r.exitCode === 0, exitCode: r.exitCode, signal: r.signal, output, ...(r.stderr ? { stderr: r.stderr.trim().slice(-4000) } : {}) };
  } catch (e) {
    return { tool: name, started, ok: false, error: e instanceof ToolCallError ? e.message : `failed: ${String(e.message).slice(0, 300)}` };
  }
}

/** Call a group's tools in order. Stops at the first failure unless continueOnFailure. */
export async function callGroup(group, input = {}, opts = {}) {
  const g = MANIFEST.groups[group];
  if (!g) return { group, ok: false, error: `unknown-group: no group named ${JSON.stringify(group)}` };
  const results = [];
  for (const t of g.tools) {
    const schema = MANIFEST.tools[t].input ?? {};
    const own = Object.fromEntries(Object.entries(input).filter(([k]) => Object.hasOwn(schema, k)));
    const r = await callTool(t, own, opts);
    results.push(r);
    if (!r.ok && !opts.continueOnFailure) break;
  }
  return { group, ok: results.length === g.tools.length && results.every((r) => r.ok), results };
}

function parse(argv) {
  const pos = [], flags = {};
  for (let i = 0; i < argv.length; i++) {
    if (argv[i].startsWith('--')) { const k = argv[i].slice(2); flags[k] = argv[i + 1] !== undefined && !argv[i + 1].startsWith('--') ? argv[++i] : true; }
    else pos.push(argv[i]);
  }
  return { pos, flags };
}

async function main() {
  const { pos, flags } = parse(process.argv.slice(2));
  const [cmd, target] = pos;
  const print = (o) => process.stdout.write(`${JSON.stringify(o, null, 2)}\n`);
  if (cmd === 'list') { print({ schema: MANIFEST.schema, tools: Object.fromEntries(Object.entries(MANIFEST.tools).map(([k, t]) => [k, t.description])), groups: Object.fromEntries(Object.entries(MANIFEST.groups).map(([k, g]) => [k, g.tools])) }); return 0; }
  if (cmd === 'describe' && target) { const t = MANIFEST.tools[target] ?? MANIFEST.groups[target]; if (!t) { print({ ok: false, error: `unknown: ${target}` }); return 2; } print({ name: target, ...t }); return 0; }
  if ((cmd === 'call' || cmd === 'group') && target) {
    let input = {};
    if (typeof flags.input === 'string') { try { input = JSON.parse(flags.input); } catch { print({ ok: false, error: 'input-invalid: --input is not JSON' }); return 2; } }
    const identityDir = assertProductIdentityDir(typeof flags['identity-dir'] === 'string' ? path.resolve(flags['identity-dir']) : productPaths(os.homedir()).identityDir);
    const r = cmd === 'call' ? await callTool(target, input, { identityDir }) : await callGroup(target, input, { identityDir, continueOnFailure: flags['continue-on-failure'] === true });
    print(r); return r.ok ? 0 : 1;
  }
  process.stderr.write('usage: armor-tools.mjs list | describe <tool|group> | call <tool> [--input JSON] [--identity-dir D] | group <group> [--input JSON] [--identity-dir D] [--continue-on-failure]\n');
  return 2;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) process.exitCode = await main();
