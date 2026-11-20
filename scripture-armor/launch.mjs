#!/usr/bin/env node
// launch.mjs — THE launch command (distribution ruling, 2026-10-24:
// no installer; Scripture Armor ships through Kingmaker and comes up
// with a single copy-paste command). Brings the armor up from a
// bundled tree with sane defaults and no prior setup steps:
//
//     node launch.mjs [--identity-dir <dir>]
//
// Idempotent: if a daemon already answers on the socket, it reports
// the running state and exits 0. First run creates the identity,
// presents the ACTIVATION TERMS in the terminal (terms.mjs) and
// requires the operator to type ACCEPT — no silent setup; the
// acceptance is written to the installation's audit record — then
// serves the vault daemon in the foreground. No UI exists for this
// layer, by ruling; Kingmaker fronts the daemon's API/CLI surfaces.

import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import net from 'node:net';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { loadIdentity, createIdentity, publicBlock, defaultIdentityDir } from './armor.mjs';
import { assertProductIdentityDir } from './product-paths.mjs';
import { resolveEndpoint } from './daemon-transport.mjs';
import { TERMS_TEXT, hasCurrentAcceptance, recordAcceptance } from './terms.mjs';
import { assertBundledNodeRuntime, NODE_BIN_REL } from './node-runtime.mjs';
import { readPointer, confirmFirstStart } from './updater-rollback.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));

// ---------------------------------------------------------------------------
// Updates never brick — the launcher side (updater-rollback.mjs is the engine).
// After an update flip the pointer names the new build as firstStartPending. On
// boot the launcher SPAWNS that build and OBSERVES IT BIND/ANSWER (a real liveness
// probe, not a static check); confirmFirstStart commits on a clean start or rolls
// the pointer back on failure, and the launcher then runs the previous build. The
// verified bytes and the launched bytes are the same bytes: commitStagedBuild
// verifies <bundleRoot> and the launcher runs <bundleRoot>/vaultd.mjs on that bundle's
// own verified Node. Owner state (vault/seals/keys) lives outside every bundle and is
// never on the update path.

/** Spawn a build's daemon on its OWN verified bundled Node (the bytes commitStagedBuild verified). */
export function spawnVaultdBuild(bundleRoot, { identityDir, socketPath }) {
  return spawn(path.join(bundleRoot, NODE_BIN_REL),
    [path.join(bundleRoot, 'vaultd.mjs'), 'serve', '--identity-dir', identityDir, '--socket', socketPath],
    { stdio: 'inherit' });
}

/** Real liveness: poll the daemon's socket until it answers, the child dies, or time runs out. */
export async function observeBind(socketPath, { timeoutMs = 8000, pollMs = 150, child = null } = {}) {
  let exited = false; if (child) child.on('exit', () => { exited = true; });
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (exited) return false; // the new build died before it ever bound its socket
    const a = await daemonAnswers(socketPath);
    if (a && a.ok) return true;
    await new Promise((r) => setTimeout(r, pollMs));
  }
  return false;
}

/**
 * Launcher first-start gate. If an update is pending, spawn the new build, observe it
 * bind, and let confirmFirstStart commit it or roll the pointer back. On rollback the
 * previous build is spawned and runs. Returns the running build and its child.
 */
export async function updateAwareFirstStart({ pointerPath, reportPath = null, statePaths = [], identityDir, socketPath, spawnBuildDaemon = spawnVaultdBuild, timeoutMs = 8000 } = {}) {
  const cur = readPointer(pointerPath);
  if (!cur || !cur.firstStartPending) return { pending: false, bundleRoot: cur?.bundleRoot || null };
  let child = null;
  const startupProbe = async (bundleRoot) => {
    child = spawnBuildDaemon(bundleRoot, { identityDir, socketPath });
    const bound = await observeBind(socketPath, { timeoutMs, child });
    if (!bound) { try { child.kill('SIGKILL'); } catch {} child = null; return { ok: false, reason: `the new build did not bind its socket within ${timeoutMs}ms of first start` }; }
    return { ok: true };
  };
  const r = await confirmFirstStart({ pointerPath, reportPath, statePaths, startupProbe });
  if (r.rolledBack) {
    const back = readPointer(pointerPath);
    const prevChild = spawnBuildDaemon(back.bundleRoot, { identityDir, socketPath });
    await observeBind(socketPath, { timeoutMs, child: prevChild });
    return { pending: true, rolledBack: true, failedVersion: r.failedVersion, runningVersion: r.runningVersion, running: back.bundleRoot, child: prevChild };
  }
  return { pending: true, committed: true, version: r.version, running: cur.bundleRoot, child };
}

function superviseChild(child) {
  const forward = (sig) => { try { child.kill(sig); } catch {} };
  process.on('SIGINT', () => forward('SIGINT'));
  process.on('SIGTERM', () => forward('SIGTERM'));
  child.on('exit', (code) => process.exit(code ?? 0));
}

function parseFlags(args) {
  const flags = {};
  for (let i = 0; i < args.length; i++) {
    if (args[i].startsWith('--')) flags[args[i].slice(2)] = args[i + 1] && !args[i + 1].startsWith('--') ? args[++i] : true;
  }
  return flags;
}

function readStdinLine() {
  return new Promise((resolve) => {
    let buf = '';
    process.stdin.on('data', (d) => {
      buf += d.toString('utf8');
      const idx = buf.indexOf('\n');
      if (idx >= 0) resolve(buf.slice(0, idx).trim());
    });
    process.stdin.on('end', () => resolve(buf.trim()));
    process.stdin.resume();
  });
}

function daemonAnswers(socketPath) {
  return new Promise((resolve) => {
    const conn = net.createConnection(socketPath);
    let buf = '';
    conn.setTimeout(1500, () => { conn.destroy(); resolve(null); });
    conn.on('connect', () => conn.write(JSON.stringify({ cmd: 'status' }) + '\n'));
    conn.on('data', (d) => {
      buf += d.toString('utf8');
      const idx = buf.indexOf('\n');
      if (idx >= 0) { conn.end(); try { resolve(JSON.parse(buf.slice(0, idx))); } catch { resolve(null); } }
    });
    conn.on('error', () => resolve(null));
  });
}

async function main() {
  // From a packaged bundle, refuse any Node but the verified bundled runtime
  // (BUNDLE.json runtime.node); the daemon below inherits process.execPath.
  assertBundledNodeRuntime(HERE);
  const flags = parseFlags(process.argv.slice(2));
  const dir = assertProductIdentityDir(flags['identity-dir'] ? path.resolve(flags['identity-dir']) : defaultIdentityDir());
  const socketPath = resolveEndpoint(flags.socket, dir);

  // 4.4 PHASE-0 COEXISTENCE — ITEM 1 (deliberate, marked deviation from the
  // public line): this is Kingmaker's BUNDLED launch path. It issues the
  // daemon spawn below with explicit --identity-dir/--socket (never bare),
  // and it refuses outright to run against the STANDALONE product's store
  // (~/.scripture-armor) — design rule: Kingmaker never writes to, adopts,
  // or serves the standalone install's identity (COEXISTENCE-REPORT probes
  // 1+2). The bundled default (armor.mjs defaultIdentityDir, coexistence
  // item 2) is the Kingmaker-namespaced store, so a flagless launch is
  // already namespaced; this guard closes the explicit-flag path too.
  // Product policy above rejects the opposite product's store before any key read.

  const running = await daemonAnswers(socketPath);
  if (running && running.ok) {
    console.log(`scripture-armor: already running — ${running.label}, ${running.registry_issued} issued, ${running.pending} pending`);
    return;
  }

  let id = loadIdentity(dir);
  if (!id) {
    id = createIdentity(dir, flags.label || os.hostname());
    console.log('scripture-armor: identity created for this device.');
    console.log(`  label:   ${id.label}`);
    console.log(`  seal fp: ${id.sealFp}`);
    console.log(`  sign fp: ${id.signFp}`);
    console.log('  public block (share this with copies you want to exchange with):');
    console.log(`  ${publicBlock(id)}`);
  }

  if (!hasCurrentAcceptance(dir, 'owner')) {
    console.log('');
    console.log(TERMS_TEXT);
    console.log('Type ACCEPT to activate Scripture Armor under these terms:');
    const line = await readStdinLine();
    if (line !== 'ACCEPT') {
      console.error('scripture-armor: not activated (acceptance not given). Nothing was started.');
      process.exit(1);
    }
    const rec = recordAcceptance(dir, 'owner');
    console.log(`acceptance recorded: ${rec.terms_version} sha256 ${rec.terms_sha256.slice(0, 16)}… at ${rec.accepted_at}`);
  }

  // Updates never brick: if an update is pending, the launcher confirms the new build's
  // first start (spawn + observe bind) and rolls back to the last working build on failure.
  const updatePointer = flags['update-pointer'] ? path.resolve(flags['update-pointer']) : null;
  if (updatePointer && fs.existsSync(updatePointer) && readPointer(updatePointer)?.firstStartPending) {
    const gate = await updateAwareFirstStart({ pointerPath: updatePointer, reportPath: flags['update-report'] ? path.resolve(flags['update-report']) : null, statePaths: [dir], identityDir: dir, socketPath });
    if (gate.rolledBack) console.error(`scripture-armor: update ${gate.failedVersion} failed first start and was rolled back; running ${gate.runningVersion}.`);
    else console.log(`scripture-armor: update ${gate.version} started clean.`);
    superviseChild(gate.child);
    return;
  }
  console.log('scripture-armor: starting vault daemon…');
  superviseChild(spawn(process.execPath,
    [path.join(HERE, 'vaultd.mjs'), 'serve', '--identity-dir', dir, '--socket', socketPath],
    { stdio: 'inherit' }));
}

// Run main() only when launch.mjs is the entry point — importing it (for the exported
// first-start/rollback functions) must not boot the daemon.
const entryPath = (() => { try { return fs.realpathSync(process.argv[1] || ''); } catch { return path.resolve(process.argv[1] || ''); } })();
if (entryPath === fileURLToPath(import.meta.url)) {
  main().catch((err) => {
    console.error(`error: ${err.message}`);
    process.exit(1);
  });
}
