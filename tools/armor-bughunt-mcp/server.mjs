#!/usr/bin/env node
// Scripture Armor bug-hunt MCP server (stdio, newline-delimited JSON-RPC 2.0).
//
// Drives four things on the owner's machine:
//   1. Armor's Find Flaws loop (code-scan-loop.mjs) over one project folder.
//   2. Armor's single-file review interface (sandbox-review.mjs), in the OS sandbox.
//   3. The local small model CLI `augment` (review + judge), local only.
//   4. The local Gitleaks binary, offline and read-only, for secret scanning.
//
// It only reads the target. It never edits the target, never submits a report,
// never attacks a live address, and has no network code. Source stays local:
// Armor reads it in the sealed scanner box, `augment` keeps it on this Mac,
// and Gitleaks runs as a local process with a trusted config and redaction.

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';

export const MCP_PROTOCOL_VERSION = '2025-06-18';
export const SERVER_VERSION = '1.0.0';
const HERE = path.dirname(fileURLToPath(import.meta.url));
const MAX_STDOUT = 4 * 1024 * 1024;
const FILE_LIMIT = 16 * 1024 * 1024;
const SMALL_MODEL_FILE_LIMIT = 2 * 1024 * 1024;
const MAX_FINDINGS = 500;
const MAX_RUNNING_JOBS = 4;
const MAX_JOBS_KEPT = 20;
const STDOUT_CAP = 4 * 1024 * 1024;
const STDERR_CAP = 64 * 1024;
const GITLEAKS_DEFAULT_TIMEOUT_SECONDS = 120;
const GITLEAKS_MAX_TARGET_MEGABYTES = 10;
const GITLEAKS_MAX_ARCHIVE_DEPTH = 0;
const GITLEAKS_FIELDS = ['RuleID', 'Description', 'StartLine', 'EndLine', 'StartColumn', 'EndColumn', 'Match', 'Secret', 'File', 'SymlinkFile', 'Commit', 'Entropy', 'Author', 'Email', 'Date', 'Message', 'Tags', 'Fingerprint'];
const GUARDED_HOME_NAMES = ['.ssh', '.aws', '.gnupg', '.kube', '.docker', '.config', '.local', '.mozilla', '.cache', '.password-store', '.scripture-armor', '.scripture-armor.installation', '.kingmaker', 'Library', 'AppData'];
const jobs = new Map();

export function expandHome(value) {
  if (typeof value !== 'string' || !value.trim() || value.includes('\0')) throw new Error('A folder or file path is required.');
  const text = value.trim();
  if (text === '~') return os.homedir();
  if (text.startsWith('~/')) return path.join(os.homedir(), text.slice(2));
  return text;
}

export function resolveArmorRoot(deps = {}) {
  const raw = deps.armorRoot ?? process.env.ARMOR_ROOT;
  return raw ? path.resolve(expandHome(raw)) : path.resolve(HERE, '..', '..', 'scripture-armor');
}

function shellPath(bin) {
  const dirs = [path.dirname(bin), process.env.PATH || '', '/opt/homebrew/bin', '/usr/local/bin', '/usr/bin', '/bin'];
  return [...new Set(dirs.filter(Boolean).join(':').split(':').filter(Boolean))].join(':');
}

export function findAugment(deps = {}) {
  if (deps.augmentBin) return deps.augmentBin;
  if (process.env.AUGMENT_BIN) return process.env.AUGMENT_BIN;
  const dirs = [path.join(os.homedir(), '.local', 'bin'), path.join(os.homedir(), 'bin'), '/opt/homebrew/bin', '/usr/local/bin']
    .concat((process.env.PATH || '').split(':').filter(Boolean));
  for (const dir of new Set(dirs)) {
    const candidate = path.join(dir, 'augment');
    try {
      fs.accessSync(candidate, fs.constants.X_OK);
      if (fs.statSync(candidate).isFile()) return candidate;
    } catch { /* keep looking */ }
  }
  return null;
}

function findGitleaks(deps = {}) {
  const configured = deps.gitleaksBin ?? process.env.GITLEAKS_BIN;
  const bin = configured ? path.resolve(expandHome(configured)) : path.resolve(HERE, '..', 'blackhat-gitleaks', 'bin', 'gitleaks');
  try {
    fs.accessSync(bin, fs.constants.X_OK);
    if (fs.statSync(bin).isFile()) return bin;
  } catch { /* not installed here */ }
  return null;
}

function resolveGitleaksConfig(deps = {}) {
  const configured = deps.gitleaksConfig ?? process.env.GITLEAKS_CONFIG_FILE;
  const file = configured ? path.resolve(expandHome(configured)) : path.resolve(HERE, '..', 'blackhat-gitleaks', 'gitleaks.toml');
  let st;
  try { st = fs.statSync(file); } catch { throw new Error(`Trusted Gitleaks config is missing at ${file}. Copy config/gitleaks.toml from the Gitleaks room, or set GITLEAKS_CONFIG_FILE.`); }
  if (!st.isFile()) throw new Error(`Trusted Gitleaks config is not a file: ${file}`);
  return file;
}

function runCommand(bin, args, { cwd, env, timeoutMs, maxOutput = MAX_STDOUT } = {}) {
  return new Promise((resolve, reject) => {
    let stdout = '';
    let stderr = '';
    let timedOut = false;
    let child;
    try {
      child = spawn(bin, args, { cwd, env: env || process.env, stdio: ['ignore', 'pipe', 'pipe'] });
    } catch (error) {
      reject(error);
      return;
    }
    const timer = setTimeout(() => { timedOut = true; child.kill('SIGTERM'); setTimeout(() => child.kill('SIGKILL'), 5000).unref(); }, timeoutMs);
    timer.unref?.();
    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', (chunk) => { if (stdout.length < maxOutput) stdout += chunk; });
    child.stderr.on('data', (chunk) => { if (stderr.length < 64 * 1024) stderr += chunk; });
    child.on('error', (error) => { clearTimeout(timer); reject(error); });
    child.on('close', (code, signal) => { clearTimeout(timer); resolve({ code, signal, stdout, stderr, timedOut }); });
  });
}

function requireAbsolutePath(value, label) {
  const expanded = expandHome(value);
  if (!path.isAbsolute(expanded)) throw new Error(`${label} must be a full path that starts with / (or ~/).`);
  return expanded;
}

function statTarget(target, label) {
  let st;
  try { st = fs.statSync(target); } catch { throw new Error(`${label} was not found: ${target}`); }
  if (!st.isDirectory()) throw new Error(`${label} must be a folder: ${target}`);
  return target;
}

function readRegularFile(file, limit) {
  const target = requireAbsolutePath(file, 'file');
  let fd;
  try {
    fd = fs.openSync(target, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0) | (fs.constants.O_NONBLOCK || 0));
  } catch {
    throw new Error(`file could not be opened (missing, or a link, or not readable): ${target}`);
  }
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile()) throw new Error(`file is not an ordinary file: ${target}`);
    if (st.size <= 0) throw new Error(`file is empty: ${target}`);
    if (st.size > limit) throw new Error(`file is too large for this tool (${st.size} bytes, limit ${limit}): ${target}`);
    return { target, bytes: fs.readFileSync(fd) };
  } finally { fs.closeSync(fd); }
}

function clipList(list, limit) {
  const items = Array.isArray(list) ? list : [];
  return { items: items.slice(0, limit), total: items.length, truncated: items.length > limit };
}

function cleanJson(value) {
  return JSON.stringify(value, null, 2);
}

function realFolder(value, label) {
  const target = statTarget(requireAbsolutePath(value, label), label);
  try { return fs.realpathSync(target); } catch { throw new Error(`${label} could not be resolved: ${target}`); }
}

// Same filesystem scope rules as docs/BUG-HUNT-GITLEAKS.md: one project folder,
// never the filesystem root, the home folder, a folder above home, or private
// key / browser-profile folders under home.
function assertSafeScanFolder(folder) {
  const home = fs.realpathSync(os.homedir());
  if (folder === path.parse(folder).root) throw new Error('Refusing to scan the whole filesystem root. Choose one project folder.');
  if (folder === home || home.startsWith(folder + path.sep)) throw new Error('Refusing to scan the home folder or a folder above it. Choose one project folder.');
  for (const name of GUARDED_HOME_NAMES) {
    const guarded = path.join(home, name);
    if (folder === guarded || folder.startsWith(guarded + path.sep)) throw new Error(`Refusing to scan a private or browser-profile folder (${name}). Choose the project source folder itself.`);
  }
}

function resolveScopedFolder(folderValue, scopeValue) {
  const folder = realFolder(folderValue, 'folder');
  assertSafeScanFolder(folder);
  let scopeRoot = null;
  if (scopeValue !== undefined && scopeValue !== null && String(scopeValue).trim() !== '') {
    scopeRoot = realFolder(scopeValue, 'scopeRoot');
    assertSafeScanFolder(scopeRoot);
    if (folder !== scopeRoot && !folder.startsWith(scopeRoot + path.sep)) throw new Error(`folder must be inside scopeRoot (${scopeRoot}).`);
  }
  return { folder, scopeRoot };
}

function mapGitleaksFinding(finding) {
  const out = {};
  if (!finding || typeof finding !== 'object') return out;
  for (const key of GITLEAKS_FIELDS) if (Object.hasOwn(finding, key)) out[key] = finding[key];
  return out;
}

// ---------------------------------------------------------------- tools

export const TOOLS = Object.freeze([
  {
    name: 'armor_status',
    description: 'Show whether this Mac can run Scripture Armor scans and the local small model (augment). Run this first.',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
    annotations: { title: 'Scripture Armor plugin status', readOnlyHint: true, destructiveHint: false, openWorldHint: false },
  },
  {
    name: 'armor_scan_folder',
    description: 'Start a Scripture Armor Find Flaws scan on one project folder as a background job. Returns at once with a jobId; poll armor_scan_status until status is done or failed. It only reads the code: no attack, no change, no run of the target. Optional findingsDir writes one draft report per finding (Markdown + JSON + index); drafts never submit anything.',
    inputSchema: {
      type: 'object',
      properties: {
        folder: { type: 'string', description: 'Full path of the project folder to read (or ~/...).' },
        minutes: { type: 'number', description: 'Time limit in minutes, 1 to 60. Default 5.' },
        cleanPasses: { type: 'integer', description: 'Full passes with nothing new before it stops, 1 to 5. Default 2.' },
        boxes: { type: 'integer', description: 'Optional scanner boxes, 1 to 4. Default lets Armor size itself to memory.' },
        findingsDir: { type: 'string', description: 'Optional full path where draft finding reports are written.' },
      },
      required: ['folder'],
      additionalProperties: false,
    },
    annotations: { title: 'Armor Find Flaws: start a folder scan', readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: 'armor_scan_status',
    description: 'Poll a background Armor scan started by armor_scan_folder. Returns running with progress, done with the findings and coverage, or failed with the reason. Jobs live only while this MCP server runs.',
    inputSchema: {
      type: 'object',
      properties: {
        jobId: { type: 'string', description: 'The jobId returned by armor_scan_folder.' },
      },
      required: ['jobId'],
      additionalProperties: false,
    },
    annotations: { title: 'Armor Find Flaws: poll a scan', readOnlyHint: true, destructiveHint: false, openWorldHint: false },
  },
  {
    name: 'armor_review_file',
    description: 'Review one file inside Armor\'s sealed OS sandbox (macOS Seatbelt; Linux needs uidmap). Static review, format inspection and REA; binaries also get a bounded execution pass in the same sealed sandbox. Returns findings and limitations. Never means the file is safe.',
    inputSchema: {
      type: 'object',
      properties: {
        file: { type: 'string', description: 'Full path of one file, up to 16 MiB.' },
      },
      required: ['file'],
      additionalProperties: false,
    },
    annotations: { title: 'Armor sealed review: one file', readOnlyHint: true, destructiveHint: false, openWorldHint: false },
  },
  {
    name: 'local_review_file',
    description: 'Ask the local small model (augment review) for a bug/risk pass on one file. Runs local only; source never goes to a cloud tier. Treat the reply as a draft and verify it.',
    inputSchema: {
      type: 'object',
      properties: {
        file: { type: 'string', description: 'Full path of one file, up to 2 MiB.' },
      },
      required: ['file'],
      additionalProperties: false,
    },
    annotations: { title: 'Small model: review one file', readOnlyHint: true, destructiveHint: false, openWorldHint: false },
  },
  {
    name: 'local_judge',
    description: 'Ask the local small model for one typed decision (augment judge): true/false, one option, or a score. Returns the raw reply and parsed JSON when found. Small models can be confidently wrong: gate on confidence and verify.',
    inputSchema: {
      type: 'object',
      properties: {
        question: { type: 'string', description: 'One clear question about text you supply in the question itself.' },
        type: { type: 'string', enum: ['bool', 'choice', 'score'], description: 'Answer type.' },
        options: { type: 'array', items: { type: 'string' }, description: 'Choices for type=choice.' },
        levels: { type: 'integer', description: 'Score levels from 1 to 10 for type=score. Default 5.' },
      },
      required: ['question', 'type'],
      additionalProperties: false,
    },
    annotations: { title: 'Small model: typed decision', readOnlyHint: true, destructiveHint: false, openWorldHint: false },
  },
  {
    name: 'local_gitleaks_scan',
    description: 'Run the local Gitleaks binary offline on one approved project folder. Read-only secret scan with the trusted default rules, redacted output, 10 MB file cap, no archive traversal, and no symlink following. Returns the JSON findings. Findings are candidates, not confirmed bugs; nothing is submitted.',
    inputSchema: {
      type: 'object',
      properties: {
        folder: { type: 'string', description: 'Full path of one project folder to scan (or ~/...). Must not be the home folder, a folder above it, a key folder, or a browser profile.' },
        scopeRoot: { type: 'string', description: 'Optional full path of the approved program folder. When set, folder must be equal to or inside it.' },
        timeoutSeconds: { type: 'integer', description: 'Time limit in seconds, 1 to 120. Default 120.' },
      },
      required: ['folder'],
      additionalProperties: false,
    },
    annotations: { title: 'Local Gitleaks: offline secret scan', readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
]);

export async function armorStatus(args, deps = {}) {
  const armorRoot = resolveArmorRoot(deps);
  const loop = path.join(armorRoot, 'code-scan-loop.mjs');
  const review = path.join(armorRoot, 'sandbox-review.mjs');
  const augment = findAugment(deps);
  const gitleaks = findGitleaks(deps);
  let gitleaksConfig = null;
  try { gitleaksConfig = resolveGitleaksConfig(deps); } catch { /* report below */ }
  return {
    server: { name: 'scripture-armor-bughunt', version: SERVER_VERSION },
    platform: process.platform,
    node: process.version,
    armorRoot,
    armor: {
      findFlaws: fs.existsSync(loop),
      sealedReview: fs.existsSync(review),
    },
    augment: {
      path: augment,
      ready: Boolean(augment),
      note: augment ? 'Local only. Small model drafts; verify its work.' : 'augment CLI not found. Set AUGMENT_BIN to its full path, or put it on PATH.',
    },
    gitleaks: {
      path: gitleaks,
      config: gitleaksConfig,
      ready: Boolean(gitleaks && gitleaksConfig),
      note: gitleaks && gitleaksConfig ? 'Local Gitleaks ready: offline, redacted, trusted config.' : 'Gitleaks binary or trusted config not found. Build tools/blackhat-gitleaks/bin/gitleaks and keep gitleaks.toml beside it, or set GITLEAKS_BIN / GITLEAKS_CONFIG_FILE.',
    },
    sandbox: process.platform === 'darwin'
      ? 'macOS Seatbelt'
      : 'Linux namespaces (needs uidmap; otherwise scan and review refuse to run)',
    note: 'This plugin only reads the target. It never submits a report and never attacks a live address.',
  };
}

function finishJob(job, patch) {
  if (job.status !== 'running') return;
  Object.assign(job, patch);
  if (job.timer) { clearTimeout(job.timer); job.timer = null; }
  job.child = null;
}

function pruneJobs() {
  if (jobs.size < MAX_JOBS_KEPT) return;
  for (const [id, job] of jobs) {
    if (jobs.size < MAX_JOBS_KEPT) break;
    if (job.status !== 'running') jobs.delete(id);
  }
}

function summarizeScan(parsed, folder, findingsDir) {
  const findings = clipList(parsed.findings, MAX_FINDINGS);
  let reportFiles = null;
  if (findingsDir) {
    try { reportFiles = fs.readdirSync(findingsDir).sort(); } catch { reportFiles = []; }
  }
  return {
    tool: 'armor_scan_folder',
    target: parsed.target?.label ?? parsed.target ?? path.basename(folder),
    folder,
    summary: parsed.summary ?? null,
    passes: parsed.passes ?? null,
    coverage: parsed.coverage ?? null,
    findings: findings.items.map((f) => ({
      severity: f.severity, cls: f.cls, file: f.file, line: f.line, detail: f.detail, foundBy: f.foundBy,
    })),
    findingsTotal: findings.total,
    findingsTruncated: findings.truncated,
    ...(findingsDir ? { findingsDir, reportFiles } : {}),
    note: 'Only reads the target. "No more found" never means "no bugs exist". Each draft report is locked until a person records how they reproduced the bug. Armor never submits.',
  };
}

export async function armorScanFolder(args, deps = {}) {
  const armorRoot = resolveArmorRoot(deps);
  const loop = path.join(armorRoot, 'code-scan-loop.mjs');
  if (!fs.existsSync(loop)) throw new Error(`Armor Find Flaws is not at ${loop}. Clone the repo or set ARMOR_ROOT.`);
  const folder = statTarget(requireAbsolutePath(args?.folder, 'folder'), 'folder');
  const minutes = args?.minutes === undefined ? 5 : Number(args.minutes);
  if (!Number.isFinite(minutes) || minutes < 1 || minutes > 60) throw new Error('minutes must be a number from 1 to 60.');
  const clean = args?.cleanPasses === undefined ? 2 : Number(args.cleanPasses);
  if (!Number.isInteger(clean) || clean < 1 || clean > 5) throw new Error('cleanPasses must be a whole number from 1 to 5.');
  let boxes = null;
  if (args?.boxes !== undefined) {
    boxes = Number(args.boxes);
    if (!Number.isInteger(boxes) || boxes < 1 || boxes > 4) throw new Error('boxes must be a whole number from 1 to 4.');
  }
  let findingsDir = null;
  if (args?.findingsDir !== undefined && args.findingsDir !== null && String(args.findingsDir).trim() !== '') {
    findingsDir = requireAbsolutePath(args.findingsDir, 'findingsDir');
    fs.mkdirSync(findingsDir, { recursive: true, mode: 0o700 });
  }
  let running = 0;
  for (const job of jobs.values()) if (job.status === 'running') running += 1;
  if (running >= MAX_RUNNING_JOBS) throw new Error(`${MAX_RUNNING_JOBS} scans are already running. Wait for one to finish with armor_scan_status before you start another.`);
  pruneJobs();
  const argv = [loop, folder, '--minutes', String(minutes), '--clean', String(clean), '--json'];
  if (boxes !== null) argv.push('--boxes', String(boxes));
  if (findingsDir) argv.push('--findings-dir', findingsDir);
  const timeoutMs = Math.ceil(minutes * 60_000 + 120_000);
  const job = {
    id: crypto.randomUUID(),
    status: 'running',
    startedAt: Date.now(),
    folder, minutes, cleanPasses: clean, findingsDir,
    stdout: '', stderr: '', progress: '',
    child: null, timer: null, result: null, error: null,
  };
  jobs.set(job.id, job);
  let child;
  try {
    child = spawn(process.execPath, argv, { cwd: armorRoot, env: process.env, stdio: ['ignore', 'pipe', 'pipe'] });
  } catch (error) {
    finishJob(job, { status: 'failed', error: `Armor scan could not start: ${error?.message || error}` });
    throw new Error(job.error);
  }
  job.child = child;
  child.stdout.setEncoding('utf8');
  child.stderr.setEncoding('utf8');
  child.stdout.on('data', (chunk) => { if (job.stdout.length < STDOUT_CAP) job.stdout += chunk; });
  child.stderr.on('data', (chunk) => {
    if (job.stderr.length < STDERR_CAP) job.stderr += chunk;
    const last = job.stderr.split(/[\r\n]+/).map((line) => line.trim()).filter(Boolean).pop();
    if (last) job.progress = last.slice(0, 500);
  });
  job.timer = setTimeout(() => {
    const message = `Armor scan did not finish within ${minutes} minute(s) plus 2 minutes of grace, so it was stopped. Nothing is reported as clean.`;
    const proc = job.child;
    finishJob(job, { status: 'failed', error: message });
    try { proc?.kill('SIGTERM'); setTimeout(() => { try { proc?.kill('SIGKILL'); } catch {} }, 5000).unref(); } catch {}
  }, timeoutMs);
  job.timer.unref?.();
  child.on('error', (error) => {
    finishJob(job, { status: 'failed', error: `Armor scan could not start: ${error?.message || error}` });
  });
  child.on('close', (code) => {
    if (job.status !== 'running') return;
    if (code !== 0) {
      const detail = (job.stderr || job.stdout || '').trim().slice(-4000);
      finishJob(job, { status: 'failed', error: `Armor scan refused or failed (exit ${code}). Nothing was read as clean.\n${detail}` });
      return;
    }
    let parsed;
    try { parsed = JSON.parse(job.stdout); } catch {
      finishJob(job, { status: 'failed', error: 'Armor scan returned output that was not JSON. It was not read as a result.' });
      return;
    }
    if (!parsed || typeof parsed !== 'object') {
      finishJob(job, { status: 'failed', error: 'Armor scan returned an empty result.' });
      return;
    }
    finishJob(job, { status: 'done', result: summarizeScan(parsed, folder, findingsDir), stdout: '', stderr: '' });
  });
  return {
    tool: 'armor_scan_folder',
    jobId: job.id,
    status: 'running',
    folder,
    minutes,
    cleanPasses: clean,
    ...(findingsDir ? { findingsDir } : {}),
    startedAt: new Date(job.startedAt).toISOString(),
    note: 'Scan started in the background. Poll armor_scan_status with this jobId until status is done or failed. Only reads the target; never submits.',
  };
}

export async function armorScanStatus(args, deps = {}) {
  const jobId = typeof args?.jobId === 'string' ? args.jobId.trim() : '';
  if (!jobId) throw new Error('jobId is required.');
  const job = jobs.get(jobId);
  if (!job) throw new Error(`No scan job with id ${jobId}. Jobs live only while this MCP server runs.`);
  const base = { tool: 'armor_scan_status', jobId, status: job.status };
  if (job.status === 'running') {
    return {
      ...base,
      folder: job.folder,
      startedAt: new Date(job.startedAt).toISOString(),
      elapsedSeconds: Math.round((Date.now() - job.startedAt) / 1000),
      progress: job.progress || null,
      note: 'Scan is still running. Poll again.',
    };
  }
  if (job.status === 'done') return { ...base, result: job.result };
  return { ...base, error: job.error, note: 'The scan did not finish. Nothing is reported as clean.' };
}

function stopAllJobs() {
  for (const job of jobs.values()) {
    if (job.status !== 'running') continue;
    const proc = job.child;
    finishJob(job, { status: 'failed', error: 'The MCP server stopped before the scan finished. Nothing is reported as clean.' });
    try { proc?.kill('SIGTERM'); } catch {}
  }
}

export async function armorReviewFile(args, deps = {}) {
  const armorRoot = resolveArmorRoot(deps);
  const reviewModule = path.join(armorRoot, 'sandbox-review.mjs');
  if (!fs.existsSync(reviewModule)) throw new Error(`Armor sealed review is not at ${reviewModule}. Clone the repo or set ARMOR_ROOT.`);
  const { target, bytes } = readRegularFile(args?.file, FILE_LIMIT);
  const { reviewUploadedFile } = await import(pathToFileURL(reviewModule).href);
  if (typeof reviewUploadedFile !== 'function') throw new Error('Armor sealed review interface is unavailable.');
  let result;
  try {
    result = await reviewUploadedFile(bytes, path.basename(target), { readRoots: [], retentionIdentityDir: null });
  } catch (error) {
    throw new Error(`Armor sealed review did not complete (so nothing is marked clean): ${error?.message || error}`);
  } finally { bytes.fill?.(0); }
  if (!result || result.schema !== 'scripture-armor.file-review/1') throw new Error('Armor sealed review returned an invalid result.');
  const findings = clipList(result.findings, MAX_FINDINGS);
  const execution = result.execution && typeof result.execution === 'object'
    ? { attempted: result.execution.attempted === true, exitCode: result.execution.exitCode ?? null, signal: result.execution.signal ?? null, timedOut: result.execution.timedOut === true, durationMs: result.execution.durationMs ?? null }
    : null;
  return {
    tool: 'armor_review_file',
    file: target,
    format: result.format ?? null,
    kind: result.kind ?? null,
    status: result.status ?? null,
    limitations: result.limitations ?? [],
    findings: findings.items.map((f) => ({ rule: f.rule, severity: f.severity, title: f.title, basis: f.basis, location: f.location, detail: f.detail })),
    findingsTotal: findings.total,
    findingsTruncated: findings.truncated,
    ...(result.shortfalls ? { shortfalls: result.shortfalls } : {}),
    rea: result.rea ?? null,
    binary: result.binary ?? null,
    ...(execution ? { execution } : {}),
    sandbox: result.sandbox ?? null,
    isolation: result.isolation ?? null,
    note: 'Reviewed inside the sealed OS sandbox. The target was not changed. "No finding" never means safe.',
  };
}

function requireAugment(deps) {
  const bin = findAugment(deps);
  if (!bin) throw new Error('The local small model CLI `augment` was not found. Install it, or set AUGMENT_BIN to its full path, then run armor_status again.');
  return bin;
}

export async function localReviewFile(args, deps = {}) {
  const bin = requireAugment(deps);
  const { target, bytes } = readRegularFile(args?.file, SMALL_MODEL_FILE_LIMIT);
  bytes.fill?.(0);
  const timeoutMs = Number(process.env.AUGMENT_TIMEOUT_MS) > 0 ? Number(process.env.AUGMENT_TIMEOUT_MS) : 300_000;
  const run = await runCommand(bin, ['review', target], { cwd: path.dirname(target), timeoutMs, env: { ...process.env, PATH: shellPath(bin) }, maxOutput: 1024 * 1024 });
  if (run.timedOut) throw new Error(`The local small model did not finish within ${Math.round(timeoutMs / 1000)} seconds. Try a smaller file or check that ollama is up.`);
  if (run.code !== 0) {
    const detail = (run.stderr || run.stdout || '').trim().slice(-2000);
    throw new Error(`augment review failed (exit ${run.code}).\n${detail}`);
  }
  return {
    tool: 'local_review_file',
    file: target,
    model: 'local (augment)',
    review: run.stdout.trim().slice(0, 200_000),
    note: 'Small model draft. Verify every claim against the code before trusting it.',
  };
}

function parseJudge(text) {
  const trimmed = String(text || '').trim();
  try { return JSON.parse(trimmed); } catch { /* try the last object in the text */ }
  const start = trimmed.lastIndexOf('{');
  if (start >= 0) { try { return JSON.parse(trimmed.slice(start)); } catch { /* no JSON */ } }
  return null;
}

export async function localJudge(args, deps = {}) {
  const bin = requireAugment(deps);
  const question = typeof args?.question === 'string' ? args.question.trim() : '';
  if (!question) throw new Error('question must be a non-empty string.');
  if (question.length > 12_000) throw new Error('question is too long for the small model (limit 12000 characters). Put only the needed code excerpt in it.');
  const type = args?.type;
  if (!['bool', 'choice', 'score'].includes(type)) throw new Error('type must be bool, choice or score.');
  const argv = ['judge', question, '--type', type];
  if (type === 'choice') {
    const options = Array.isArray(args?.options) ? args.options.map(String).filter(Boolean) : [];
    if (options.length < 2) throw new Error('type=choice needs at least 2 options.');
    argv.push('--options', options.join(','));
  }
  if (type === 'score') {
    const levels = args?.levels === undefined ? 5 : Number(args.levels);
    if (!Number.isInteger(levels) || levels < 1 || levels > 10) throw new Error('levels must be a whole number from 1 to 10.');
    argv.push('--levels', String(levels));
  }
  const timeoutMs = Number(process.env.AUGMENT_TIMEOUT_MS) > 0 ? Number(process.env.AUGMENT_TIMEOUT_MS) : 120_000;
  const run = await runCommand(bin, argv, { cwd: os.homedir(), timeoutMs, env: { ...process.env, PATH: shellPath(bin) }, maxOutput: 256 * 1024 });
  if (run.timedOut) throw new Error(`The local small model did not finish within ${Math.round(timeoutMs / 1000)} seconds. Check that ollama is up (ollama serve).`);
  if (run.code !== 0) {
    const detail = (run.stderr || run.stdout || '').trim().slice(-2000);
    throw new Error(`augment judge failed (exit ${run.code}).\n${detail}`);
  }
  return {
    tool: 'local_judge',
    type,
    raw: run.stdout.trim().slice(0, 64 * 1024),
    parsed: parseJudge(run.stdout),
    note: 'Calibration is not correctness. Gate on confidence; verify security claims against the code.',
  };
}

export async function gitleaksScan(args, deps = {}) {
  const bin = findGitleaks(deps);
  if (!bin) throw new Error('The local Gitleaks binary was not found. Build it or set GITLEAKS_BIN to its full path, then run armor_status again.');
  const config = resolveGitleaksConfig(deps);
  const { folder, scopeRoot } = resolveScopedFolder(args?.folder, args?.scopeRoot);
  const timeoutSeconds = args?.timeoutSeconds === undefined ? GITLEAKS_DEFAULT_TIMEOUT_SECONDS : Number(args.timeoutSeconds);
  if (!Number.isInteger(timeoutSeconds) || timeoutSeconds < 1 || timeoutSeconds > GITLEAKS_DEFAULT_TIMEOUT_SECONDS) throw new Error(`timeoutSeconds must be a whole number from 1 to ${GITLEAKS_DEFAULT_TIMEOUT_SECONDS}.`);
  const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-gitleaks-'));
  fs.chmodSync(scratch, 0o700);
  const reportPath = path.join(scratch, 'gitleaks.json');
  const argv = [
    'dir', folder,
    '--report-format', 'json',
    '--report-path', reportPath,
    '--exit-code', '0',
    '--no-banner',
    '--redact',
    '--timeout', String(timeoutSeconds),
    '--max-target-megabytes', String(GITLEAKS_MAX_TARGET_MEGABYTES),
    '--max-archive-depth', String(GITLEAKS_MAX_ARCHIVE_DEPTH),
    '--config', config,
  ];
  try {
    const run = await runCommand(bin, argv, {
      cwd: scratch,
      env: { PATH: shellPath(bin), HOME: scratch, TMPDIR: scratch, LANG: 'C.UTF-8' },
      timeoutMs: timeoutSeconds * 1000,
      maxOutput: 1024 * 1024,
    });
    if (run.timedOut) throw new Error(`Gitleaks did not finish within ${timeoutSeconds} second(s), so it was stopped. Nothing is reported as clean.`);
    if (run.code !== 0) {
      const detail = (run.stderr || run.stdout || '').trim().slice(-2000);
      throw new Error(`Gitleaks failed (exit ${run.code}). Nothing is reported as clean.\n${detail}`);
    }
    let raw;
    try {
      const st = fs.statSync(reportPath);
      if (!st.isFile() || st.size <= 0 || st.size > FILE_LIMIT) throw new Error('bad report');
      raw = fs.readFileSync(reportPath, 'utf8');
    } catch {
      throw new Error('Gitleaks did not write a valid JSON report. Nothing is reported as clean.');
    }
    let parsed;
    try { parsed = JSON.parse(raw); } catch { throw new Error('Gitleaks returned output that was not JSON. Nothing is reported as clean.'); }
    if (!Array.isArray(parsed)) throw new Error('Gitleaks returned a report that was not a JSON array. Nothing is reported as clean.');
    const findings = clipList(parsed, MAX_FINDINGS);
    return {
      tool: 'local_gitleaks_scan',
      folder,
      ...(scopeRoot ? { scopeRoot } : {}),
      redacted: true,
      timeoutSeconds,
      limits: { maxTargetMegabytes: GITLEAKS_MAX_TARGET_MEGABYTES, maxArchiveDepth: GITLEAKS_MAX_ARCHIVE_DEPTH, followSymlinks: false, trustedConfig: true },
      findings: findings.items.map(mapGitleaksFinding),
      findingsTotal: findings.total,
      findingsTruncated: findings.truncated,
      note: 'Offline read-only secret scan with trusted Gitleaks default rules. Secrets are redacted. Findings are candidates, not confirmed bugs: verify the secret is real and in scope before reporting. No findings only means no rule matched, not that no secret exists. Nothing was submitted.',
    };
  } finally { fs.rmSync(scratch, { recursive: true, force: true }); }
}

function replyText(payload, isError = false) {
  const text = typeof payload === 'string' ? payload : cleanJson(payload);
  return { content: [{ type: 'text', text }], ...(isError ? { isError: true } : {}) };
}

const HANDLERS = {
  armor_status: armorStatus,
  armor_scan_folder: armorScanFolder,
  armor_scan_status: armorScanStatus,
  armor_review_file: armorReviewFile,
  local_review_file: localReviewFile,
  local_judge: localJudge,
  local_gitleaks_scan: gitleaksScan,
};

export async function callTool(name, args, deps = {}) {
  const handler = HANDLERS[name];
  if (!handler) return replyText(`unknown tool: ${name}`, true);
  try {
    return replyText(await handler(args ?? {}, deps));
  } catch (error) {
    return replyText(String(error?.message || error), true);
  }
}

export async function handleMessage(msg, deps = {}) {
  const { id, method, params } = msg ?? {};
  const reply = (result) => ({ jsonrpc: '2.0', id, result });
  const fail = (code, message) => ({ jsonrpc: '2.0', id, error: { code, message } });
  if (id === undefined || id === null) return null; // notification
  switch (method) {
    case 'initialize':
      return reply({
        protocolVersion: typeof params?.protocolVersion === 'string' ? params.protocolVersion : MCP_PROTOCOL_VERSION,
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: 'scripture-armor-bughunt', version: SERVER_VERSION },
        instructions: 'Scripture Armor bug-hunt driver on this Mac. Run armor_status first. Use armor_scan_folder to start a Find Flaws scan, then poll armor_scan_status with the jobId until done or failed. Use armor_review_file for one file in the sealed sandbox. Use local_review_file and local_judge for the local small model (augment). Use local_gitleaks_scan for an offline redacted secret scan of one approved folder (returns JSON findings). Everything only reads the target; nothing submits a report; no tool attacks a live address. Treat small-model output and findings as candidates; verify security claims in the code.',
      });
    case 'ping':
      return reply({});
    case 'tools/list':
      return reply({ tools: TOOLS });
    case 'tools/call':
      return reply(await callTool(params?.name, params?.arguments ?? {}, deps));
    default:
      return fail(-32601, `method not found: ${method}`);
  }
}

export function serveStdio(deps = {}, { input = process.stdin, output = process.stdout } = {}) {
  let buffer = '';
  const inFlight = new Set();
  input.setEncoding('utf8');
  input.on('data', (chunk) => {
    const work = handleChunk(chunk);
    inFlight.add(work);
    void work.finally(() => inFlight.delete(work));
  });
  async function handleChunk(chunk) {
    buffer += chunk;
    if (buffer.length > 10 * 1024 * 1024) {
      output.write(`${JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'message too large' } })}\n`);
      buffer = '';
      return;
    }
    let cut;
    while ((cut = buffer.indexOf('\n')) >= 0) {
      const line = buffer.slice(0, cut).trim();
      buffer = buffer.slice(cut + 1);
      if (!line) continue;
      let msg;
      try { msg = JSON.parse(line); } catch {
        output.write(`${JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'parse error' } })}\n`);
        continue;
      }
      const res = await handleMessage(msg, deps);
      if (res) output.write(`${JSON.stringify(res)}\n`);
    }
  }
  return new Promise((resolve) => input.once('end', () => { stopAllJobs(); void Promise.allSettled([...inFlight]).then(() => resolve()); }));
}

if (process.argv[1] && fs.realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  serveStdio();
}
