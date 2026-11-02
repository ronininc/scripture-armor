#!/usr/bin/env node
// A least-privilege, per-user logon task. This is not a Windows SCM service.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const COMMANDS = new Set(['install', 'uninstall', 'status', 'health']);
// Windows identity/IPC validation may run two 15s ACL checks plus a 5s TLS
// handshake before the health response. Bound the whole child, not just RPC.
const HEALTH_TIMEOUT_MS = 45_000;
const INSTALL_HEALTH_ATTEMPTS = 3;
const USAGE = `Scripture Armor Windows per-user vault task (not a boot-time SCM service)
usage: scripture-armor-service install|uninstall|status|health [--identity-dir <dir>] [--dry-run]

Requires Windows 10/11, Node.js >=24, Windows PowerShell 5.1 + ScheduledTasks,
and an existing local identity: scripture-armor identity --label <name>
Preview: protected operations require the separate native SCM approver and enrollment.
This task installer does not provision it. Native Windows acceptance remains pending.
Install runs only as the current user, starts now and at that user's logon.
Uninstall stops/removes only the matching task; all identity and vault data remain.
No elevation, credentials, execution-policy bypass, DNS, VPN, firewall or power changes.
Keep this npm package installed at the same path while the task is registered.
`;

export function parseArgs(args) {
  if (!args.length || args[0] === '--help' || args[0] === '-h') return { help: true };
  const command = args[0];
  if (!COMMANDS.has(command)) throw new Error(`unknown command: ${command}`);
  const result = { command, identityDir: path.join(os.homedir(), '.scripture-armor'), dryRun: false };
  for (let i = 1; i < args.length; i++) {
    if (args[i] === '--identity-dir') {
      if (!args[i + 1] || args[i + 1].startsWith('--')) throw new Error('--identity-dir requires a path');
      result.identityDir = args[++i];
    } else if (args[i] === '--dry-run') result.dryRun = true;
    else throw new Error(`unknown option: ${args[i]}`);
  }
  return result;
}

// Windows CommandLineToArgvW quoting, not cmd.exe/PowerShell source quoting.
export function quoteWindowsArgument(value) {
  if (typeof value !== 'string' || /[\0\r\n]/.test(value)) throw new Error('invalid command argument');
  return '"' + value.replace(/(\\*)"/g, '$1$1\\"').replace(/(\\+)$/g, '$1$1') + '"';
}

function localWindowsPath(value, label) {
  if (typeof value !== 'string' || /[\0\r\n"]/.test(value)) throw new Error(`${label}: invalid path`);
  const result = path.win32.resolve(value);
  if (!/^[A-Za-z]:\\/.test(result) || result.slice(2).includes(':')) {
    throw new Error(`${label}: use a local drive path, not UNC, device or alternate-stream paths`);
  }
  return result;
}

export function buildTaskSpec({ identityDir, nodePath, packageDir }) {
  identityDir = localWindowsPath(identityDir, 'identity directory');
  nodePath = localWindowsPath(nodePath, 'Node executable');
  packageDir = localWindowsPath(packageDir, 'package directory');
  const vaultPath = path.win32.join(packageDir, 'vaultd.mjs');
  const args = [vaultPath, 'serve', '--identity-dir', identityDir];
  const digest = (s) => crypto.createHash('sha256').update(s).digest('hex');
  const taskName = 'ScriptureArmorVault-' + digest(identityDir.toLowerCase()).slice(0, 16);
  const spec = { taskName, identityDir, nodePath, vaultPath, workingDirectory: packageDir,
    arguments: args.map(quoteWindowsArgument).join(' ') };
  spec.marker = 'Scripture Armor per-user vault v1:' + digest(JSON.stringify(spec));
  return spec;
}

export function taskRequest(command, spec, { systemRoot = process.env.SystemRoot || 'C:\\Windows' } = {}) {
  if (!['install', 'uninstall', 'status'].includes(command)) throw new Error('invalid task operation');
  const executable = path.win32.join(localWindowsPath(systemRoot, 'SystemRoot'), 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  return { executable, args: ['-NoLogo', '-NoProfile', '-NonInteractive', '-File', path.join(HERE, 'windows', 'manage-task.ps1')],
    options: { input: JSON.stringify({ command, ...spec }), encoding: 'utf8', windowsHide: true,
      timeout: 30000, maxBuffer: 1024 * 1024, shell: false } };
}

export function callTask(command, spec, { run = spawnSync, systemRoot } = {}) {
  const req = taskRequest(command, spec, { systemRoot });
  const result = run(req.executable, req.args, req.options);
  if (result.error) throw new Error(`Windows task operation failed: ${result.error.message}`);
  if (result.status !== 0) throw new Error((result.stderr || result.stdout || `PowerShell exited ${result.status}`).trim());
  try { return JSON.parse((result.stdout || '').replace(/^\uFEFF/, '').trim()); }
  catch { throw new Error('Windows task operation did not return valid JSON'); }
}

export function validateIdentityDocument(identity, identityTag) {
  const fields = ['seal_pub', 'seal_priv', 'sign_pub', 'sign_priv', 'kem_pub', 'kem_priv', 'mldsa_pub', 'mldsa_priv'];
  if (!identity || typeof identity !== 'object' || Array.isArray(identity) ||
      fields.some((key) => typeof identity[key] !== 'string' || !identity[key].length) ||
      typeof identity.integrity !== 'string' || !/^[a-f0-9]{64}$/.test(identity.integrity)) {
    throw new Error('Identity is incomplete or requires explicit migration; run scripture-armor identity with this identity directory first. No task was created.');
  }
  if (typeof identityTag !== 'function' || identityTag(identity) !== identity.integrity) throw new Error('Identity integrity check failed. No task was created.');
  try {
    for (const prefix of ['seal', 'sign']) {
      for (const suffix of ['pub', 'priv']) {
        const value = identity[`${prefix}_${suffix}`];
        if (!/^[A-Za-z0-9_-]{43}$/.test(value) || Buffer.from(value, 'base64url').length !== 32) throw new Error('invalid classical key encoding');
      }
    }
    const sealPriv = crypto.createPrivateKey({ key: { kty: 'OKP', crv: 'X25519', x: identity.seal_pub, d: identity.seal_priv }, format: 'jwk' });
    const sealPub = crypto.createPublicKey({ key: { kty: 'OKP', crv: 'X25519', x: identity.seal_pub }, format: 'jwk' });
    const probe = crypto.generateKeyPairSync('x25519');
    if (!crypto.timingSafeEqual(crypto.diffieHellman({ privateKey: sealPriv, publicKey: probe.publicKey }), crypto.diffieHellman({ privateKey: probe.privateKey, publicKey: sealPub }))) throw new Error('seal key pair mismatch');
    const signPriv = crypto.createPrivateKey({ key: { kty: 'OKP', crv: 'Ed25519', x: identity.sign_pub, d: identity.sign_priv }, format: 'jwk' });
    const signPub = crypto.createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: identity.sign_pub }, format: 'jwk' });
    const challenge = Buffer.from('Scripture Armor read-only installer identity check v1');
    if (!crypto.verify(null, challenge, signPub, crypto.sign(null, challenge, signPriv))) throw new Error('signing key pair mismatch');
    const pq = {};
    for (const [prefix, type] of [['kem', 'ml-kem-768'], ['mldsa', 'ml-dsa-65']]) {
      pq[prefix] = {};
      for (const [suffix, container] of [['pub', 'spki'], ['priv', 'pkcs8']]) {
        const value = identity[`${prefix}_${suffix}`];
        if (!/^[A-Za-z0-9+/]+={0,2}$/.test(value) || value.length % 4 !== 0) throw new Error('invalid PQ key encoding');
        const config = { key: Buffer.from(value, 'base64'), format: 'der', type: container };
        const key = suffix === 'pub' ? crypto.createPublicKey(config) : crypto.createPrivateKey(config);
        if (key.asymmetricKeyType !== type) throw new Error('PQ key type mismatch');
        pq[prefix][suffix] = key;
      }
    }
    const encapsulated = crypto.encapsulate(pq.kem.pub);
    if (!crypto.timingSafeEqual(encapsulated.sharedKey, crypto.decapsulate(pq.kem.priv, encapsulated.ciphertext))) throw new Error('KEM key pair mismatch');
    if (!crypto.verify(null, challenge, pq.mldsa.pub, crypto.sign(null, challenge, pq.mldsa.priv))) throw new Error('ML-DSA key pair mismatch');
  } catch (error) {
    throw new Error(`Identity key validation failed (${error.message}). No task was created.`);
  }
  return crypto.createHash('sha256').update(Buffer.from(identity.seal_pub, 'base64url')).digest('hex');
}

export function checkHealth(identityDir, { run = spawnSync, nodePath = process.execPath, vaultPath = path.join(HERE, 'vaultd.mjs'), expectedSealFingerprint } = {}) {
  const result = run(nodePath, [vaultPath, 'health', '--identity-dir', identityDir], {
    encoding: 'utf8', timeout: HEALTH_TIMEOUT_MS, maxBuffer: 1024 * 1024, windowsHide: true, shell: false,
  });
  if (result.error || result.status !== 0) return { healthy: false,
    reason: result.error?.code === 'ETIMEDOUT' ? 'daemon health timed out after 45 seconds, including Windows ACL and IPC checks' : (result.stderr || result.error?.message || 'daemon is not responding').trim() };
  let status;
  try { status = (result.stdout || '').trim().split(/\r?\n/).filter(Boolean).map((line) => JSON.parse(line)).find((v) => v.ok === true && typeof v.uptime_s === 'number' && typeof v.seal_fp === 'string' && v.platform === 'win32'); }
  catch { return { healthy: false, reason: 'daemon returned invalid status JSON' }; }
  if (!status) return { healthy: false, reason: 'daemon did not confirm its status' };
  if (expectedSealFingerprint && status.seal_fp !== expectedSealFingerprint) return { healthy: false, reason: 'daemon identity does not match the local store' };
  return { healthy: true, uptime_s: status.uptime_s, license_state: status.license_state,
    seal_fp: status.seal_fp, platform: status.platform,
    protected_operations_supported: status.protected_operations_supported,
    approver_integration: status.approver_integration,
    approver_error: status.approver_error,
    native_release_validation: status.native_release_validation,
    ...(status.protected_operations_supported === false ? { warning: 'Windows protected operations are unavailable: the native separate-account approver is missing, untrusted or not enrolled. This logon-task installer alone does not enable approve or unwrap.' } : {}),
    note: 'Preview liveness only; Windows ACL subprocess checks can be slow and are not production-validated. This does not prove approval setup, entitlement, file protection or device security.' };
}

export async function installAndVerify(spec, { manage = callTask, health = () => checkHealth(spec.identityDir), pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms)) } = {}) {
  const result = manage('install', spec);
  try {
    for (let n = 0; n < INSTALL_HEALTH_ATTEMPTS; n++) {
      result.health = health();
      if (result.health.healthy) break;
      if (n < INSTALL_HEALTH_ATTEMPTS - 1) await pause(500);
    }
    const state = manage('status', spec);
    result.state = state.state;
    if (!result.health.healthy || state.installed !== true || state.state !== 'Running') throw new Error('Task did not become both healthy and Running');
    return { ...result, success: true };
  } catch (error) {
    result.error = error.message;
    if (result.created === true) {
      try { result.rollback = manage('uninstall', spec); result.installed = false; }
      catch (rollbackError) { result.rollback_error = rollbackError.message; }
    }
    result.warning = result.created === true
      ? (result.rollback_error ? 'New task could not be verified and rollback failed. Inspect the named task manually. Identity/data were retained.' : 'New task was rolled back because startup could not be verified. Inspect vaultd.log. Identity/data were retained.')
      : 'Existing task could not be verified; it was not removed. Inspect vaultd.log, use status or uninstall. Identity/data were retained.';
    return { ...result, success: false };
  }
}

export async function main(args = process.argv.slice(2)) {
  const opts = parseArgs(args);
  if (opts.help) { console.log(USAGE); return 0; }
  if (process.platform !== 'win32') throw new Error('Windows task operations require Windows; use --help for requirements. No task was changed.');
  if (Number(process.versions.node.split('.')[0]) < 24) throw new Error('Node.js >=24 is required');
  const identityDir = path.resolve(opts.identityDir);
  const spec = buildTaskSpec({ identityDir, nodePath: process.execPath, packageDir: HERE });
  if (opts.dryRun) {
    console.log(JSON.stringify({ dry_run: true, command: opts.command, ...spec,
      changes: opts.command === 'install' ? 'Register and start one current-user logon task only' : opts.command === 'uninstall' ? 'Stop and remove only the matching task; retain all data' : 'Read-only' }, null, 2));
    return 0;
  }
  let expectedSealFingerprint;
  if (opts.command === 'install' || opts.command === 'health') {
    const identityFile = path.join(identityDir, 'identity.json');
    if (!fs.existsSync(identityFile)) throw new Error('No identity exists. First run: scripture-armor identity --label <name> (use the same --identity-dir if customized). No task was created.');
    if (!fs.lstatSync(identityFile).isFile()) throw new Error('identity.json must be a regular local file; no task was created');
    const { assertPrivateDirectory, assertPrivateFile } = await import('./platform.mjs');
    assertPrivateDirectory(identityDir);
    assertPrivateFile(identityFile);
    const identity = JSON.parse(fs.readFileSync(identityFile, 'utf8'));
    const { identityTag } = await import('./armor.mjs');
    expectedSealFingerprint = validateIdentityDocument(identity, identityTag);
  }
  if (opts.command === 'health') {
    const result = checkHealth(identityDir, { expectedSealFingerprint }); console.log(JSON.stringify(result, null, 2)); return result.healthy ? 0 : 1;
  }
  if (opts.command === 'install') {
    const result = await installAndVerify(spec, { health: () => checkHealth(identityDir, { expectedSealFingerprint }) });
    console.log(JSON.stringify(result, null, 2)); return result.success ? 0 : 1;
  }
  const result = callTask(opts.command, spec);
  console.log(JSON.stringify(result, null, 2)); return 0;
}

let isMain = false;
try { isMain = !!process.argv[1] && fs.realpathSync(process.argv[1]) === fileURLToPath(import.meta.url); } catch {}
if (isMain) {
  main().then((code) => { process.exitCode = code; }).catch((error) => { console.error(`error: ${error.message}`); process.exitCode = 1; });
}
