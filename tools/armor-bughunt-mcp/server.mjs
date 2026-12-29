#!/usr/bin/env node
// Scripture Armor bug-hunt MCP server (stdio, newline-delimited JSON-RPC 2.0).
//
// Drives five things on the owner's machine:
//   1. Armor's Find Flaws loop (code-scan-loop.mjs) over one project folder.
//   2. Armor's single-file review interface (sandbox-review.mjs), in the OS sandbox.
//   3. The local small model: `augment` when present, else local Ollama
//      (default model zefancai/open-jev-2b:merged-abliterated, loopback only).
//   4. The local Gitleaks binary, offline and read-only, for secret scanning.
//   5. The Intigriti researcher API (api.intigriti.com only) to read program
//      scope, plus a git clone of an exact in-scope repository URL.
//
// It only reads the target. It never edits the target, never submits a report,
// and never attacks a live address. Source stays local: Armor reads it in the
// sealed scanner box, the small model stays on this Mac, and Gitleaks runs as a
// local process with a trusted config and redaction.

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
const GITLEAKS_BASELINE_FILE_LIMIT = 4 * 1024 * 1024;
const GITLEAKS_BASELINE_MAX_ENTRIES = 2000;
const REPORT_PROOF_REQUIRES = ['reproduced', 'understood', 'steps', 'observed', 'impact'];
const UNLOCK_AUDIT_FILE = 'unlock-audit.jsonl';
const UNLOCK_AUDIT_HEAD_FILE = 'unlock-audit.head.json';
const DRAFT_LOCK_FILE = '.armor-draft.lock';
const DRAFT_LOCK_STALE_MS = 10 * 60_000;
const AUDIT_GENESIS_HASH = '0'.repeat(64);
const PROOF_SECRET_PATTERNS = Object.freeze([
  { label: 'private key block', pattern: /-----BEGIN [A-Z ]*PRIVATE KEY-----/ },
  { label: 'AWS access key', pattern: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/ },
  { label: 'GitHub token', pattern: /\b(?:gh[pousr]|github_pat)_[A-Za-z0-9_]{20,}\b/ },
  { label: 'Slack token', pattern: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/ },
  { label: 'Google API key', pattern: /\bAIza[0-9A-Za-z_-]{35}\b/ },
  { label: 'Stripe key', pattern: /\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}\b/ },
  { label: 'secret assignment', pattern: /\b(?:api[_-]?key|secret|token|password|passwd|pwd)\s*[:=]\s*["']?[A-Za-z0-9_\-./+=]{12,}/i },
]);
const GITLEAKS_FIELDS = ['RuleID', 'Description', 'StartLine', 'EndLine', 'StartColumn', 'EndColumn', 'Match', 'Secret', 'File', 'SymlinkFile', 'Commit', 'Entropy', 'Author', 'Email', 'Date', 'Message', 'Tags', 'Fingerprint'];
const GUARDED_HOME_NAMES = ['.ssh', '.aws', '.gnupg', '.kube', '.docker', '.config', '.local', '.mozilla', '.cache', '.password-store', '.scripture-armor', '.scripture-armor.installation', '.kingmaker', 'Library', 'AppData'];
const OLLAMA_DEFAULT_URL = 'http://127.0.0.1:11434';
const OLLAMA_DEFAULT_MODEL = 'zefancai/open-jev-2b:merged-abliterated';
const SMALL_MODEL_TEXT_CAP = 24000;
const INTIGRITI_DEFAULT_BASE = 'https://api.intigriti.com/external/researcher';
const INTIGRITI_TIMEOUT_MS = 20000;
const GIT_CLONE_TIMEOUT_MS = 180000;
const SCOPE_TARGETS_DIR = 'armor-scope-targets';
const jobs = new Map();

export function expandHome(value) {
  if (typeof value !== 'string' || !value.trim() || value.includes('\0')) throw new Error('A folder or file path is required.');
  const text = value.trim();
  if (text === '~') return os.homedir();
  if (text.startsWith('~/')) return path.join(os.homedir(), text.slice(2));
  return text;
}

export function resolveArmorRoot(deps = {}, here = HERE) {
  const raw = deps.armorRoot ?? process.env.ARMOR_ROOT;
  if (raw) return path.resolve(expandHome(raw));
  const repoSibling = path.resolve(here, '..', '..', 'scripture-armor');
  if (fs.existsSync(path.join(repoSibling, 'armor.mjs'))) return repoSibling;
  const bundleRoot = path.resolve(here, '..', '..');
  if (fs.existsSync(path.join(bundleRoot, 'armor.mjs'))) return bundleRoot;
  return repoSibling;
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
    name: 'armor_bughunt_folder',
    description: 'Start one background bug-hunt job on one approved project folder. It runs Scripture Armor Find Flaws and local Gitleaks together, then returns merged findings grouped and sorted by file and line. Returns at once with a jobId; poll armor_scan_status until status is done or failed. It only reads the code: no attack, no change, no run of the target, and nothing is submitted.',
    inputSchema: {
      type: 'object',
      properties: {
        folder: { type: 'string', description: 'Full path of the project folder to read (or ~/...). Must not be the home folder, a folder above it, a key folder, or a browser profile.' },
        scopeRoot: { type: 'string', description: 'Optional full path of the approved program folder. When set, folder must be equal to or inside it.' },
        minutes: { type: 'number', description: 'Find Flaws time limit in minutes, 1 to 60. Default 5.' },
        cleanPasses: { type: 'integer', description: 'Find Flaws full passes with nothing new before it stops, 1 to 5. Default 2.' },
        boxes: { type: 'integer', description: 'Optional scanner boxes for Find Flaws, 1 to 4. Default lets Armor size itself to memory.' },
        timeoutSeconds: { type: 'integer', description: 'Gitleaks time limit in seconds, 1 to 120. Default 120.' },
        baseline: { type: 'string', description: 'Optional reviewed Gitleaks baseline file name inside the trusted baseline folder (tools/blackhat-gitleaks/baselines by default, or GITLEAKS_BASELINE_DIR).' },
        findingsDir: { type: 'string', description: 'Optional full path where Find Flaws draft finding reports are written.' },
      },
      required: ['folder'],
      additionalProperties: false,
    },
    annotations: { title: 'Armor bug-hunt: Find Flaws + Gitleaks', readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: 'armor_scan_status',
    description: 'Poll a background Armor job started by armor_scan_folder or armor_bughunt_folder. Returns running with progress, done with the result, or failed with the reason. Jobs live only while this MCP server runs.',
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
    description: 'Run the local Gitleaks binary offline on one approved project folder. Read-only secret scan with the trusted default rules, redacted output, 10 MB file cap, no archive traversal, and no symlink following. Optional gitHistory scans the folder Git history (requires .git directly in the folder). Optional baseline skips findings in a reviewed baseline file inside the trusted baseline folder. Returns the JSON findings. Findings are candidates, not confirmed bugs; nothing is submitted.',
    inputSchema: {
      type: 'object',
      properties: {
        folder: { type: 'string', description: 'Full path of one project folder to scan (or ~/...). Must not be the home folder, a folder above it, a key folder, or a browser profile.' },
        scopeRoot: { type: 'string', description: 'Optional full path of the approved program folder. When set, folder must be equal to or inside it.' },
        timeoutSeconds: { type: 'integer', description: 'Time limit in seconds, 1 to 120. Default 120.' },
        gitHistory: { type: 'boolean', description: 'When true, scan the Git history instead of the working files. The folder must contain .git directly. Default false.' },
        baseline: { type: 'string', description: 'Optional reviewed Gitleaks baseline file name inside the trusted baseline folder (tools/blackhat-gitleaks/baselines by default, or GITLEAKS_BASELINE_DIR).' },
      },
      required: ['folder'],
      additionalProperties: false,
    },
    annotations: { title: 'Local Gitleaks: offline secret scan', readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: 'local_gitleaks_draft_reports',
    description: 'Turn confirmed Gitleaks findings into one Scripture Armor draft report per bug: one Markdown file, one JSON file and an index. Each report is a locked draft; a person must record how they reproduced the bug before submission. Requires confirmed:true, so a person confirms the findings first. It never copies secret values and never submits.',
    inputSchema: {
      type: 'object',
      properties: {
        findings: { type: 'array', items: { type: 'object' }, description: 'Confirmed findings from local_gitleaks_scan or armor_bughunt_folder. Each needs RuleID and File.' },
        findingsDir: { type: 'string', description: 'Full path of the folder where the draft reports are written.' },
        confirmed: { type: 'boolean', description: 'Must be true. Confirms a person reviewed these findings.' },
        target: { type: 'string', description: 'Optional label for the scanned target.' },
      },
      required: ['findings', 'findingsDir', 'confirmed'],
      additionalProperties: false,
    },
    annotations: { title: 'Local Gitleaks: locked draft reports', readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: 'local_gitleaks_draft_unlock_check',
    description: 'Check whether a locked Gitleaks draft report has a complete reproduction record ready to unlock. Give file (one draft JSON report) or findingsDir (checks every report in index.json). Requires reproduced, understood, at least two steps, an observed result and an impact. Read-only: it never changes files, never unlocks, and never submits.',
    inputSchema: {
      type: 'object',
      properties: {
        file: { type: 'string', description: 'Full path of one locked draft JSON report.' },
        findingsDir: { type: 'string', description: 'Full path of a drafts folder with index.json; checks every report.' },
      },
      additionalProperties: false,
    },
    annotations: { title: 'Local Gitleaks: draft unlock check', readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: 'local_gitleaks_draft_unlock',
    description: 'Unlock one locked Gitleaks draft report after a person records complete reproduction proof. Requires file and confirmed:true. Runs the same proof check; if anything is missing it refuses and changes nothing. On success it sets status to ready, locked to false, and updates the JSON, Markdown and index. It never submits.',
    inputSchema: {
      type: 'object',
      properties: {
        file: { type: 'string', description: 'Full path of one locked draft JSON report.' },
        confirmed: { type: 'boolean', description: 'Must be true. Confirms a person recorded the proof and wants to unlock this draft.' },
      },
      required: ['file', 'confirmed'],
      additionalProperties: false,
    },
    annotations: { title: 'Local Gitleaks: unlock one draft', readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  },
  {
    name: 'local_gitleaks_draft_relock',
    description: 'Lock an unlocked Gitleaks draft report again (undo unlock). Requires file and confirmed:true. It keeps the recorded proof, sets status back to locked, updates the JSON, Markdown and index, appends a relock line to unlock-audit.jsonl, and never submits.',
    inputSchema: {
      type: 'object',
      properties: {
        file: { type: 'string', description: 'Full path of one unlocked draft JSON report.' },
        confirmed: { type: 'boolean', description: 'Must be true. Confirms a person wants to lock this draft again.' },
      },
      required: ['file', 'confirmed'],
      additionalProperties: false,
    },
    annotations: { title: 'Local Gitleaks: lock a draft again', readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  },
  {
    name: 'armor_cancel_job',
    description: 'Cancel one running background job started by armor_scan_folder or armor_bughunt_folder. Stops its child processes, removes temporary files, and reports failed with cancelled:true. Nothing is reported as clean.',
    inputSchema: {
      type: 'object',
      properties: {
        jobId: { type: 'string', description: 'The jobId returned by armor_scan_folder or armor_bughunt_folder.' },
      },
      required: ['jobId'],
      additionalProperties: false,
    },
    annotations: { title: 'Armor bug-hunt: cancel a job', readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  },
  {
    name: 'local_gitleaks_draft_export',
    description: 'Export one unlocked (ready) Gitleaks draft report as HackerOne, Bugcrowd or Intigriti Markdown. The Intigriti format lists the Intigriti form fields: submission title, asset, endpoint, vulnerability type, severity, steps to reproduce, impact, recommended solution, tested IP and evidence. Optional asset, endpoint, vulnType and ipAddress fill those fields. Requires complete proof; refuses locked drafts. Runs a secret check on the final export before saving. Writes an export file beside the draft or to output. It never submits.',
    inputSchema: {
      type: 'object',
      properties: {
        file: { type: 'string', description: 'Full path of one unlocked draft JSON report.' },
        format: { type: 'string', enum: ['hackerone', 'bugcrowd', 'intigriti'], description: 'Export format. Default hackerone.' },
        output: { type: 'string', description: 'Optional full path of the export Markdown file.' },
        asset: { type: 'string', description: 'Optional Intigriti asset name from the program scope.' },
        endpoint: { type: 'string', description: 'Optional Intigriti endpoint or vulnerable component.' },
        vulnType: { type: 'string', description: 'Optional Intigriti vulnerability type from the dropdown.' },
        ipAddress: { type: 'string', description: 'Optional IP address used during testing.' },
      },
      required: ['file'],
      additionalProperties: false,
    },
    annotations: { title: 'Local Gitleaks: export a draft report', readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: 'local_gitleaks_draft_unlock_batch',
    description: 'Unlock all ready locked draft reports in findingsDir after a person reviews the proofs, or run with dryRun:true to preview without changes. Requires findingsDir and confirmed:true. Complete proofs are unlocked, missing proofs are skipped, and bad reports are errors; the check continues after bad drafts. Appends audit lines and never submits.',
    inputSchema: {
      type: 'object',
      properties: {
        findingsDir: { type: 'string', description: 'Full path of a drafts folder with index.json.' },
        confirmed: { type: 'boolean', description: 'Must be true. Confirms a person reviewed the proofs and wants to unlock all ready drafts.' },
        dryRun: { type: 'boolean', description: 'Optional. When true, show what would unlock, skip or fail without changing files.' },
      },
      required: ['findingsDir', 'confirmed'],
      additionalProperties: false,
    },
    annotations: { title: 'Local Gitleaks: unlock ready drafts', readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  },
  {
    name: 'local_gitleaks_draft_export_batch',
    description: 'Export all unlocked draft reports in findingsDir as Markdown files (hackerone, bugcrowd or intigriti), and write one CSV summary file for tracking. Skips locked drafts and incomplete proofs, reports bad files as errors, and continues after bad reports. Refuses secret-like export text. Never submits.',
    inputSchema: {
      type: 'object',
      properties: {
        findingsDir: { type: 'string', description: 'Full path of a drafts folder with index.json.' },
        format: { type: 'string', enum: ['hackerone', 'bugcrowd', 'intigriti'], description: 'Export format. Default hackerone.' },
      },
      required: ['findingsDir'],
      additionalProperties: false,
    },
    annotations: { title: 'Local Gitleaks: export all unlocked drafts', readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: 'local_gitleaks_draft_relock_batch',
    description: 'Lock unlocked drafts again after review. Give findingsDir for the whole folder, or files with full paths for a list of drafts; give only one. Requires confirmed:true. Already locked drafts are skipped, bad drafts are errors, and the check continues. Appends audit lines and never submits.',
    inputSchema: {
      type: 'object',
      properties: {
        findingsDir: { type: 'string', description: 'Full path of a drafts folder with index.json.' },
        files: { type: 'array', items: { type: 'string' }, description: 'List of full paths of draft JSON reports.' },
        confirmed: { type: 'boolean', description: 'Must be true. Confirms a person wants to lock these drafts again.' },
      },
      required: ['confirmed'],
      additionalProperties: false,
    },
    annotations: { title: 'Local Gitleaks: relock drafts', readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  },
  {
    name: 'local_gitleaks_draft_status',
    description: 'Read-only draft status report for findingsDir. Lists every draft with its state: locked (no proof yet), ready (complete proof), unlocked, missing proof or bad file, with counts. Never changes files, unlocks or submits.',
    inputSchema: {
      type: 'object',
      properties: { findingsDir: { type: 'string', description: 'Full path of a drafts folder with index.json.' } },
      required: ['findingsDir'],
      additionalProperties: false,
    },
    annotations: { title: 'Local Gitleaks: draft status report', readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: 'local_gitleaks_draft_audit',
    description: 'Read-only view of unlock-audit.jsonl for findingsDir. Shows unlock and relock history with proof lengths only, never proof text. Good and bad audit lines are reported. Never changes files or submits.',
    inputSchema: {
      type: 'object',
      properties: { findingsDir: { type: 'string', description: 'Full path of a drafts folder with unlock-audit.jsonl.' } },
      required: ['findingsDir'],
      additionalProperties: false,
    },
    annotations: { title: 'Local Gitleaks: view audit log', readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: 'local_gitleaks_draft_audit_verify',
    description: 'Read-only check of the unlock-audit.jsonl hash chain for findingsDir. Each new audit line stores the hash of the line before it and its own hash. Reports ok, counts, and each line that breaks the chain. Never shows proof text, changes files or submits.',
    inputSchema: {
      type: 'object',
      properties: { findingsDir: { type: 'string', description: 'Full path of a drafts folder with unlock-audit.jsonl.' } },
      required: ['findingsDir'],
      additionalProperties: false,
    },
    annotations: { title: 'Local Gitleaks: verify audit log chain', readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: 'local_gitleaks_draft_proof_gaps',
    description: 'Read-only proof gap helper for findingsDir. Returns a short table and rows with only the missing proof items for each draft. It never suggests or writes proof, changes files, unlocks or submits.',
    inputSchema: {
      type: 'object',
      properties: { findingsDir: { type: 'string', description: 'Full path of a drafts folder with index.json.' } },
      required: ['findingsDir'],
      additionalProperties: false,
    },
    annotations: { title: 'Local Gitleaks: list proof gaps', readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: 'armor_list_jobs',
    description: 'List running and finished bug-hunt jobs in memory: jobId, tool, status, folder, times, progress, cancelled flag and error. Does not include large results. Jobs live only while the MCP server runs.',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
    annotations: { title: 'Armor bug-hunt: list jobs', readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: 'armor_cleanup_jobs',
    description: 'Remove finished job results from memory. Running jobs are never removed. Optional olderThanMinutes (0-1440, default 0 = all finished jobs) keeps newer finished jobs. It does not touch files on disk.',
    inputSchema: {
      type: 'object',
      properties: { olderThanMinutes: { type: 'number', description: 'Optional. Remove finished jobs older than this many minutes (0-1440, default 0 = all finished).' } },
      additionalProperties: false,
    },
    annotations: { title: 'Armor bug-hunt: clean up job results', readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: false },
  },
  {
    name: 'intigriti_status',
    description: 'Check that the Intigriti researcher API key works and show how many programs the key can see. Read-only: one API call to api.intigriti.com. It never tests a target and never submits.',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
    annotations: { title: 'Intigriti: check API key', readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  },
  {
    name: 'intigriti_programs',
    description: 'List the Intigriti programs your researcher API key can see (job board). Optional limit, offset, statusId, typeId, following and a short query filter on name, handle or industry. Read-only API call; it never tests a target and never submits.',
    inputSchema: {
      type: 'object',
      properties: {
        limit: { type: 'integer', description: 'Programs per page, 1 to 100. Default 50.' },
        offset: { type: 'integer', description: 'Start position, 0 or more. Default 0.' },
        statusId: { type: 'integer', description: 'Optional Intigriti status id filter.' },
        typeId: { type: 'integer', description: 'Optional Intigriti program type id filter (1 bug bounty, 2 hybrid).' },
        following: { type: 'boolean', description: 'Optional: true lists only programs you follow.' },
        query: { type: 'string', description: 'Optional text filter on this page: name, handle or industry.' },
      },
      additionalProperties: false,
    },
    annotations: { title: 'Intigriti: list programs', readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  },
  {
    name: 'intigriti_program_scope',
    description: 'Read one Intigriti program scope and rules: in-scope assets, out-of-scope flags, tiers, rules of engagement and testing requirements. Read-only API call; it never tests a target and never submits.',
    inputSchema: {
      type: 'object',
      properties: { programId: { type: 'string', description: 'Intigriti program id from intigriti_programs.' } },
      required: ['programId'],
      additionalProperties: false,
    },
    annotations: { title: 'Intigriti: read program scope', readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  },
  {
    name: 'intigriti_scope_repos',
    description: 'List the in-scope source code repositories of one Intigriti program: scope entries that look like a Git URL or say source code or repository, and are not marked out of scope. Read-only API call; nothing is cloned or tested. Armor can scan these; live web scope needs other tools.',
    inputSchema: {
      type: 'object',
      properties: { programId: { type: 'string', description: 'Intigriti program id from intigriti_programs.' } },
      required: ['programId'],
      additionalProperties: false,
    },
    annotations: { title: 'Intigriti: list in-scope source repositories', readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  },
  {
    name: 'intigriti_fetch_repo',
    description: 'Clone one public source repository that is listed in the in-scope assets of an Intigriti program into a local read-only target folder, then report the folder path for armor_bughunt_folder or local_gitleaks_scan. The URL must be an https Git URL from that program scope. Requires confirmed:true, so a person confirms the scope and wants a local copy. It never tests a live address and never submits.',
    inputSchema: {
      type: 'object',
      properties: {
        programId: { type: 'string', description: 'Intigriti program id from intigriti_programs.' },
        url: { type: 'string', description: 'Exact https Git repository URL from the program scope.' },
        confirmed: { type: 'boolean', description: 'Must be true. Confirms the repository is in the program scope and a local copy is wanted.' },
        destRoot: { type: 'string', description: 'Optional full path of the parent folder for clones. Default ~/armor-scope-targets.' },
      },
      required: ['programId', 'url', 'confirmed'],
      additionalProperties: false,
    },
    annotations: { title: 'Intigriti: clone in-scope repository', readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
  },
]);

// App version from the bundle manifest (BUNDLE.json), or null in a checkout.
function readBundleVersion(armorRoot) {
  try {
    const file = path.join(armorRoot, 'BUNDLE.json');
    const st = fs.lstatSync(file);
    if (st.isSymbolicLink() || !st.isFile() || st.size <= 0 || st.size > FILE_LIMIT) return null;
    const parsed = JSON.parse(fs.readFileSync(file, 'utf8'));
    return typeof parsed?.version === 'string' && parsed.version ? parsed.version : null;
  } catch { return null; }
}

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
    appVersion: readBundleVersion(armorRoot),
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
      note: augment ? 'Local only. Small model drafts; verify its work.' : 'augment CLI not found. Small-model tools fall back to local Ollama when it answers. Set AUGMENT_BIN to use augment.',
    },
    ollama: ollamaStatus(deps),
    intigriti: intigritiStatusInfo(deps),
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
  job.endedAt = Date.now();
  if (job.timer) { clearTimeout(job.timer); job.timer = null; }
  if (Array.isArray(job.timers)) { for (const timer of job.timers) clearTimeout(timer); job.timers = null; }
  const procs = Array.isArray(job.children) ? job.children : (job.child ? [job.child] : []);
  job.child = null;
  job.children = null;
  for (const proc of procs) {
    if (proc.exitCode !== null || proc.signalCode !== null) continue;
    try {
      // SIGINT lets the Find Flaws driver abort its sealed box workers and remove
      // its temp folders before it exits. Escalate only if it is still running.
      proc.kill('SIGINT');
      setTimeout(() => {
        if (proc.exitCode !== null || proc.signalCode !== null) return;
        try { proc.kill('SIGTERM'); } catch {}
        setTimeout(() => {
          if (proc.exitCode !== null || proc.signalCode !== null) return;
          try { proc.kill('SIGKILL'); } catch {}
        }, 4000).unref?.();
      }, 1000).unref?.();
    } catch {}
  }
  if (typeof job.cleanup === 'function') {
    try { job.cleanup(); } catch {}
    job.cleanup = null;
  }
}

function pruneJobs() {
  if (jobs.size < MAX_JOBS_KEPT) return;
  for (const [id, job] of jobs) {
    if (jobs.size < MAX_JOBS_KEPT) break;
    if (job.status !== 'running') jobs.delete(id);
  }
}

function readScanOptions(args) {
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
  }
  return { minutes, clean, boxes, findingsDir };
}

function ensureFindingsDir(findingsDir) {
  if (!findingsDir) return null;
  try {
    if (!fs.statSync(findingsDir).isDirectory()) throw new Error(`findingsDir must be a folder: ${findingsDir}`);
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
  fs.mkdirSync(findingsDir, { recursive: true, mode: 0o700 });
  return findingsDir;
}

function requireJobCapacity() {
  let running = 0;
  for (const job of jobs.values()) if (job.status === 'running') running += 1;
  if (running >= MAX_RUNNING_JOBS) throw new Error(`${MAX_RUNNING_JOBS} scans are already running. Wait for one to finish with armor_scan_status before you start another.`);
  pruneJobs();
}

function findFlawsArgv(loop, folder, { minutes, clean, boxes, findingsDir }) {
  const argv = [loop, folder, '--minutes', String(minutes), '--clean', String(clean), '--json'];
  if (boxes !== null) argv.push('--boxes', String(boxes));
  if (findingsDir) argv.push('--findings-dir', findingsDir);
  return argv;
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
  const { minutes, clean, boxes, findingsDir } = readScanOptions(args);
  requireJobCapacity();
  ensureFindingsDir(findingsDir);
  const argv = findFlawsArgv(loop, folder, { minutes, clean, boxes, findingsDir });
  const timeoutMs = Math.ceil(minutes * 60_000 + 120_000);
  const job = {
    id: crypto.randomUUID(),
    tool: 'armor_scan_folder',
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
    finishJob(job, { status: 'failed', error: message });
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

function normalizeFindingFile(file, folder) {
  let text = String(file ?? '').trim().replace(/\\/g, '/');
  if (!text) return '(unknown file)';
  if (path.isAbsolute(text)) {
    const rel = path.relative(folder, text).split(path.sep).join('/');
    if (rel && !rel.startsWith('..') && !path.isAbsolute(rel)) text = rel;
  }
  return text.replace(/^\.\//, '');
}

function mergeBugHuntFindings(findFlawsFindings, gitleaksFindings) {
  const groups = new Map();
  const add = (file, line, finding) => {
    const key = `${file}\u0000${line ?? ''}`;
    if (!groups.has(key)) groups.set(key, { file, line, findings: [] });
    groups.get(key).findings.push(finding);
  };
  for (const f of findFlawsFindings) {
    add(f.file, f.line, {
      source: 'find-flaws',
      severity: f.severity ?? null,
      cls: f.cls ?? null,
      detail: f.detail ?? '',
      foundBy: Array.isArray(f.foundBy) ? f.foundBy : [],
    });
  }
  for (const f of gitleaksFindings) {
    add(f.File || '(unknown file)', f.StartLine ?? null, {
      source: 'gitleaks',
      ruleId: f.RuleID ?? null,
      description: f.Description ?? null,
      detail: `Gitleaks rule ${f.RuleID ?? 'unknown'}: ${f.Description ?? 'secret detected'}.`,
      fingerprint: f.Fingerprint ?? null,
      redacted: true,
    });
  }
  return [...groups.values()].sort((a, b) => a.file.localeCompare(b.file)
    || ((a.line ?? Number.MAX_SAFE_INTEGER) - (b.line ?? Number.MAX_SAFE_INTEGER)));
}

function summarizeBugHunt(parsed, gitleaksRaw, folder, { scopeRoot, findingsDir, timeoutSeconds, baseline }) {
  const ff = clipList(parsed.findings, MAX_FINDINGS);
  const findFlawsFindings = ff.items.map((f) => ({
    severity: f.severity,
    cls: f.cls,
    file: normalizeFindingFile(f.file, folder),
    line: Number.isInteger(f.line) && f.line > 0 ? f.line : null,
    detail: f.detail,
    foundBy: f.foundBy,
  }));
  const gl = clipList(gitleaksRaw, MAX_FINDINGS);
  const gitleaksFindings = gl.items.map(mapGitleaksFinding).map((f) => ({
    ...f,
    ...(typeof f.File === 'string' && f.File ? { File: normalizeFindingFile(f.File, folder) } : {}),
  }));
  const merged = mergeBugHuntFindings(findFlawsFindings, gitleaksFindings);
  let reportFiles = null;
  if (findingsDir) {
    try { reportFiles = fs.readdirSync(findingsDir).sort(); } catch { reportFiles = []; }
  }
  return {
    tool: 'armor_bughunt_folder',
    target: parsed.target?.label ?? parsed.target ?? path.basename(folder),
    folder,
    ...(scopeRoot ? { scopeRoot } : {}),
    summary: parsed.summary ?? null,
    passes: parsed.passes ?? null,
    coverage: parsed.coverage ?? null,
    findFlaws: {
      findings: findFlawsFindings,
      findingsTotal: ff.total,
      findingsTruncated: ff.truncated,
    },
    gitleaks: {
      redacted: true,
      timeoutSeconds,
      limits: gitleaksLimits(),
      ...(baseline ? { baseline: { name: baseline.name, entries: baseline.entries } } : {}),
      findings: gitleaksFindings,
      findingsTotal: gl.total,
      findingsTruncated: gl.truncated,
    },
    merged,
    mergedGroups: merged.length,
    mergedFindingsTotal: findFlawsFindings.length + gitleaksFindings.length,
    ...(findingsDir ? { findingsDir, reportFiles } : {}),
    note: 'Ran Find Flaws and Gitleaks together in one background job. Merged findings are grouped and sorted by file and line. Findings are candidates, not confirmed bugs: verify each one in the code. No findings only means no rule matched, not that no bug or secret exists. Only reads the target; nothing was submitted.',
  };
}

export async function armorBughuntFolder(args, deps = {}) {
  const armorRoot = resolveArmorRoot(deps);
  const loop = path.join(armorRoot, 'code-scan-loop.mjs');
  if (!fs.existsSync(loop)) throw new Error(`Armor Find Flaws is not at ${loop}. Clone the repo or set ARMOR_ROOT.`);
  const bin = findGitleaks(deps);
  if (!bin) throw new Error('The local Gitleaks binary was not found. Build it or set GITLEAKS_BIN to its full path, then run armor_status again.');
  const config = resolveGitleaksConfig(deps);
  const { folder, scopeRoot } = resolveScopedFolder(args?.folder, args?.scopeRoot);
  const { minutes, clean, boxes, findingsDir } = readScanOptions(args);
  const timeoutSeconds = gitleaksTimeoutSeconds(args);
  const baseline = resolveGitleaksBaseline(args, deps);
  requireJobCapacity();
  ensureFindingsDir(findingsDir);
  const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-bughunt-'));
  fs.chmodSync(scratch, 0o700);
  const reportPath = path.join(scratch, 'gitleaks.json');
  const ffArgv = findFlawsArgv(loop, folder, { minutes, clean, boxes, findingsDir });
  const glArgv = gitleaksArgv(folder, reportPath, timeoutSeconds, config, { baselinePath: baseline?.path });
  const job = {
    id: crypto.randomUUID(),
    tool: 'armor_bughunt_folder',
    status: 'running',
    startedAt: Date.now(),
    folder, scopeRoot, minutes, cleanPasses: clean, timeoutSeconds, findingsDir,
    progress: 'Find Flaws and Gitleaks are starting.',
    child: null, children: [], timer: null, timers: [], result: null, error: null,
    cleanup: () => fs.rmSync(scratch, { recursive: true, force: true }),
  };
  jobs.set(job.id, job);
  const parts = {
    ff: { stdout: '', stderr: '', done: false },
    gl: { stdout: '', stderr: '', done: false },
  };
  function failJob(message) {
    if (job.status !== 'running') return;
    finishJob(job, { status: 'failed', error: message });
  }
  function maybeFinish() {
    if (job.status !== 'running' || !parts.ff.done || !parts.gl.done) return;
    try {
      let parsed;
      try { parsed = JSON.parse(parts.ff.stdout); } catch { throw new Error('Armor Find Flaws returned output that was not JSON. It was not read as a result. Nothing was reported as clean.'); }
      if (!parsed || typeof parsed !== 'object') throw new Error('Armor Find Flaws returned an empty result. Nothing was reported as clean.');
      let raw;
      try {
        const st = fs.statSync(reportPath);
        if (!st.isFile() || st.size <= 0 || st.size > FILE_LIMIT) throw new Error('bad report');
        raw = fs.readFileSync(reportPath, 'utf8');
      } catch { throw new Error('Gitleaks did not write a valid JSON report. Nothing was reported as clean.'); }
      let glParsed;
      try { glParsed = JSON.parse(raw); } catch { throw new Error('Gitleaks returned output that was not JSON. Nothing was reported as clean.'); }
      if (!Array.isArray(glParsed)) throw new Error('Gitleaks returned a report that was not a JSON array. Nothing was reported as clean.');
      finishJob(job, { status: 'done', result: summarizeBugHunt(parsed, glParsed, folder, { scopeRoot, findingsDir, timeoutSeconds, baseline }) });
    } catch (error) { failJob(String(error?.message || error)); }
  }
  let ffChild;
  let glChild;
  try {
    ffChild = spawn(process.execPath, ffArgv, { cwd: armorRoot, env: process.env, stdio: ['ignore', 'pipe', 'pipe'] });
    job.children.push(ffChild);
    glChild = spawn(bin, glArgv, { cwd: scratch, env: { PATH: shellPath(bin), HOME: scratch, TMPDIR: scratch, LANG: 'C.UTF-8' }, stdio: ['ignore', 'pipe', 'pipe'] });
    job.children.push(glChild);
  } catch (error) {
    failJob(`Bug-hunt job could not start: ${error?.message || error}`);
    throw new Error(job.error);
  }
  ffChild.stdout.setEncoding('utf8');
  ffChild.stderr.setEncoding('utf8');
  ffChild.stdout.on('data', (chunk) => { if (parts.ff.stdout.length < STDOUT_CAP) parts.ff.stdout += chunk; });
  ffChild.stderr.on('data', (chunk) => {
    if (parts.ff.stderr.length < STDERR_CAP) parts.ff.stderr += chunk;
    const last = parts.ff.stderr.split(/[\r\n]+/).map((line) => line.trim()).filter(Boolean).pop();
    if (last && job.status === 'running') job.progress = `Find Flaws: ${last.slice(0, 480)}`;
  });
  let ffTimer = null;
  let glTimer = null;
  ffChild.on('error', (error) => failJob(`Armor Find Flaws could not start: ${error?.message || error}`));
  ffChild.on('close', (code) => {
    if (ffTimer) { clearTimeout(ffTimer); ffTimer = null; }
    if (job.status !== 'running') return;
    if (code !== 0) {
      const detail = (parts.ff.stderr || parts.ff.stdout || '').trim().slice(-4000);
      failJob(`Armor Find Flaws refused or failed (exit ${code}). Nothing was reported as clean.\n${detail}`);
      return;
    }
    parts.ff.done = true;
    maybeFinish();
  });
  glChild.stdout.setEncoding('utf8');
  glChild.stderr.setEncoding('utf8');
  glChild.stdout.on('data', (chunk) => { if (parts.gl.stdout.length < 1024 * 1024) parts.gl.stdout += chunk; });
  glChild.stderr.on('data', (chunk) => { if (parts.gl.stderr.length < 64 * 1024) parts.gl.stderr += chunk; });
  glChild.on('error', (error) => failJob(`Gitleaks could not start: ${error?.message || error}`));
  glChild.on('close', (code) => {
    if (glTimer) { clearTimeout(glTimer); glTimer = null; }
    if (job.status !== 'running') return;
    if (code !== 0) {
      const detail = (parts.gl.stderr || parts.gl.stdout || '').trim().slice(-4000);
      failJob(`Gitleaks failed (exit ${code}). Nothing was reported as clean.\n${detail}`);
      return;
    }
    parts.gl.done = true;
    maybeFinish();
  });
  ffTimer = setTimeout(() => failJob(`Find Flaws did not finish within ${minutes} minute(s) plus 2 minutes of grace, so the job was stopped. Nothing is reported as clean.`), Math.ceil(minutes * 60_000 + 120_000));
  glTimer = setTimeout(() => failJob(`Gitleaks did not finish within ${timeoutSeconds} second(s), so the job was stopped. Nothing is reported as clean.`), timeoutSeconds * 1000);
  ffTimer.unref?.();
  glTimer.unref?.();
  const guardMs = Math.max(Math.ceil(minutes * 60_000 + 120_000), timeoutSeconds * 1000) + 30_000;
  job.timer = setTimeout(() => failJob('Bug-hunt job did not finish within its time limit, so it was stopped. Nothing is reported as clean.'), guardMs);
  job.timer.unref?.();
  job.timers = [ffTimer, glTimer];
  return {
    tool: 'armor_bughunt_folder',
    jobId: job.id,
    status: 'running',
    folder,
    ...(scopeRoot ? { scopeRoot } : {}),
    minutes,
    cleanPasses: clean,
    timeoutSeconds,
    ...(findingsDir ? { findingsDir } : {}),
    startedAt: new Date(job.startedAt).toISOString(),
    note: 'Bug-hunt job started in the background: Find Flaws and Gitleaks run together. Poll armor_scan_status with this jobId until status is done or failed. Only reads the target; never submits.',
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
  return { ...base, ...(job.cancelled ? { cancelled: true } : {}), error: job.error, note: 'The scan did not finish. Nothing is reported as clean.' };
}

export async function armorCancelJob(args) {
  const jobId = typeof args?.jobId === 'string' ? args.jobId.trim() : '';
  if (!jobId) throw new Error('jobId is required.');
  const job = jobs.get(jobId);
  if (!job) throw new Error(`No scan job with id ${jobId}. Jobs live only while this MCP server runs.`);
  if (job.status !== 'running') throw new Error(`Job ${jobId} is not running (status: ${job.status}).`);
  finishJob(job, { status: 'failed', cancelled: true, error: 'Job was cancelled by the user. Nothing is reported as clean.' });
  return { tool: 'armor_cancel_job', jobId, status: 'failed', cancelled: true, folder: job.folder, note: 'Job cancelled and its processes were stopped. Nothing is reported as clean.' };
}

export async function armorListJobs() {
  const list = [...jobs.values()].sort((a, b) => b.startedAt - a.startedAt).map((job) => {
    const end = job.endedAt ?? Date.now();
    return {
      jobId: job.id,
      tool: job.tool || 'armor_scan_folder',
      status: job.status,
      folder: job.folder,
      startedAt: new Date(job.startedAt).toISOString(),
      ...(job.endedAt ? { endedAt: new Date(job.endedAt).toISOString() } : {}),
      elapsedSeconds: Math.round((end - job.startedAt) / 1000),
      ...(job.cancelled ? { cancelled: true } : {}),
      ...(job.progress ? { progress: job.progress } : {}),
      ...(job.error ? { error: job.error } : {}),
      ...(job.findingsDir ? { findingsDir: job.findingsDir } : {}),
    };
  });
  return {
    tool: 'armor_list_jobs',
    count: list.length,
    runningCount: list.filter((job) => job.status === 'running').length,
    finishedCount: list.filter((job) => job.status !== 'running').length,
    jobs: list,
    note: 'Jobs live only while the MCP server runs. Large results stay with armor_scan_status.',
  };
}

export async function armorCleanupJobs(args) {
  let olderThanMinutes = 0;
  if (args?.olderThanMinutes !== undefined) {
    olderThanMinutes = Number(args.olderThanMinutes);
    if (!Number.isFinite(olderThanMinutes) || olderThanMinutes < 0 || olderThanMinutes > 1440) throw new Error('olderThanMinutes must be a number from 0 to 1440.');
  }
  const cutoff = Date.now() - olderThanMinutes * 60_000;
  const removed = [];
  for (const [id, job] of jobs) {
    if (job.status === 'running') continue;
    const ended = Number.isFinite(job.endedAt) ? job.endedAt : job.startedAt;
    if (olderThanMinutes > 0 && ended > cutoff) continue;
    jobs.delete(id);
    removed.push(id);
  }
  return {
    tool: 'armor_cleanup_jobs',
    removedCount: removed.length,
    removed,
    remainingCount: jobs.size,
    olderThanMinutes,
    note: 'Removed finished job results from memory only. Running jobs and files on disk were not changed.',
  };
}

function stopAllJobs() {
  for (const job of jobs.values()) {
    if (job.status !== 'running') continue;
    finishJob(job, { status: 'failed', error: 'The MCP server stopped before the scan finished. Nothing is reported as clean.' });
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

function isLoopbackHost(hostname) {
  return ['127.0.0.1', 'localhost', '::1', '[::1]'].includes(String(hostname || '').toLowerCase());
}

// Local Ollama for the small-model tools. Loopback only, so source never leaves
// this Mac. Default model is the 2B JEV pin: zefancai/open-jev-2b:merged-abliterated.
export function ollamaTarget(deps = {}) {
  const rawUrl = String(deps.ollamaUrl ?? process.env.ARMOR_OLLAMA_URL ?? OLLAMA_DEFAULT_URL).trim() || OLLAMA_DEFAULT_URL;
  let parsed;
  try { parsed = new URL(rawUrl); } catch { throw new Error('ARMOR_OLLAMA_URL is not a valid URL.'); }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') throw new Error('ARMOR_OLLAMA_URL must start with http:// or https://.');
  if (!isLoopbackHost(parsed.hostname)) throw new Error('ARMOR_OLLAMA_URL must be a loopback address (127.0.0.1 or localhost). The small model stays on this Mac.');
  const model = String(deps.ollamaModel ?? process.env.ARMOR_OLLAMA_MODEL ?? OLLAMA_DEFAULT_MODEL).trim().replace(/^\s+|\s+$/g, '') || OLLAMA_DEFAULT_MODEL;
  if (model.length > 200 || /\s/.test(model)) throw new Error('ARMOR_OLLAMA_MODEL is not a valid Ollama model name.');
  return { url: `${parsed.protocol}//${parsed.host}`, model };
}

function ollamaStatus(deps = {}) {
  try {
    const target = ollamaTarget(deps);
    return { url: target.url, model: target.model, note: `Small-model fallback when augment is absent: local Ollama at ${target.url} with ${target.model}.` };
  } catch (error) {
    return { url: null, model: null, note: String(error?.message || error) };
  }
}

async function ollamaGenerate(prompt, { timeoutMs, system } = {}) {
  const target = ollamaTarget();
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), timeoutMs);
  timer.unref?.();
  try {
    const res = await fetch(`${target.url}/api/generate`, {
      method: 'POST',
      signal: ac.signal,
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ model: target.model, prompt, ...(system ? { system } : {}), stream: false, options: { temperature: 0.1 } }),
    });
    if (!res.ok) {
      const detail = await res.text().catch(() => '');
      throw new Error(`Ollama returned HTTP ${res.status}: ${detail.slice(0, 300)}`);
    }
    const data = await res.json();
    return { text: String(data?.response ?? ''), model: String(data?.model || target.model), url: target.url };
  } catch (error) {
    if (error?.name === 'AbortError') throw new Error(`Ollama did not answer within ${Math.round(timeoutMs / 1000)} seconds.`);
    throw error;
  } finally { clearTimeout(timer); }
}

function smallModelReviewPrompt(target, text, truncated) {
  return [
    'Review this source file for security bugs and risky code.',
    'Return a short list. For each item give severity (low, medium, high), the line or function, the flaw, and why an attacker can use it.',
    'If you see no clear flaw, say so. Do not invent code that is not shown.',
    'This is a draft. A person will check every claim.',
    '',
    `File: ${target}${truncated ? ` (first ${SMALL_MODEL_TEXT_CAP} characters only)` : ''}`,
    '```',
    text,
    '```',
  ].join('\n');
}

function smallModelJudgePrompt(question, type, { options, levels } = {}) {
  const lines = [`Question: ${question}`, `Answer type: ${type}`];
  if (type === 'bool') lines.push('Set value to true or false.');
  if (type === 'choice') lines.push(`Options: ${(options || []).join(' | ')}`, 'Set value to exactly one of the options.');
  if (type === 'score') lines.push(`Set value to a whole number from 1 to ${levels || 5}.`);
  lines.push('Reply with strict JSON only, no markdown: {"value": ..., "confidence": 0.0 to 1.0, "reason": "short why"}');
  return lines.join('\n');
}

export async function localReviewFile(args, deps = {}) {
  const bin = findAugment(deps);
  const { target, bytes } = readRegularFile(args?.file, SMALL_MODEL_FILE_LIMIT);
  const timeoutMs = Number(process.env.AUGMENT_TIMEOUT_MS) > 0 ? Number(process.env.AUGMENT_TIMEOUT_MS) : 300_000;
  if (bin) {
    bytes.fill?.(0);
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
  const text = bytes.toString('utf8');
  bytes.fill?.(0);
  const truncated = text.length > SMALL_MODEL_TEXT_CAP;
  try {
    const out = await ollamaGenerate(smallModelReviewPrompt(target, text.slice(0, SMALL_MODEL_TEXT_CAP), truncated), { timeoutMs });
    return {
      tool: 'local_review_file',
      file: target,
      model: `local (ollama ${out.model})`,
      review: out.text.trim().slice(0, 200_000),
      ...(truncated ? { truncated: true, limitCharacters: SMALL_MODEL_TEXT_CAP } : {}),
      note: 'Small model draft from local Ollama. Verify every claim against the code before trusting it.',
    };
  } catch (error) {
    throw new Error(`The local small model CLI \`augment\` was not found, and the local Ollama model ${OLLAMA_DEFAULT_MODEL} did not answer: ${error?.message || error} Set AUGMENT_BIN, or start Ollama (ollama serve) with the pinned model, then run armor_status again.`);
  }
}

function parseJudge(text) {
  const trimmed = String(text || '').trim();
  try { return JSON.parse(trimmed); } catch { /* try the last object in the text */ }
  const start = trimmed.lastIndexOf('{');
  if (start >= 0) { try { return JSON.parse(trimmed.slice(start)); } catch { /* no JSON */ } }
  return null;
}

export async function localJudge(args, deps = {}) {
  const bin = findAugment(deps);
  const question = typeof args?.question === 'string' ? args.question.trim() : '';
  if (!question) throw new Error('question must be a non-empty string.');
  if (question.length > 12_000) throw new Error('question is too long for the small model (limit 12000 characters). Put only the needed code excerpt in it.');
  const type = args?.type;
  if (!['bool', 'choice', 'score'].includes(type)) throw new Error('type must be bool, choice or score.');
  const argv = ['judge', question, '--type', type];
  let options = null;
  let levels = 5;
  if (type === 'choice') {
    options = Array.isArray(args?.options) ? args.options.map(String).filter(Boolean) : [];
    if (options.length < 2) throw new Error('type=choice needs at least 2 options.');
    argv.push('--options', options.join(','));
  }
  if (type === 'score') {
    levels = args?.levels === undefined ? 5 : Number(args.levels);
    if (!Number.isInteger(levels) || levels < 1 || levels > 10) throw new Error('levels must be a whole number from 1 to 10.');
    argv.push('--levels', String(levels));
  }
  const timeoutMs = Number(process.env.AUGMENT_TIMEOUT_MS) > 0 ? Number(process.env.AUGMENT_TIMEOUT_MS) : 120_000;
  if (!bin) {
    try {
      const out = await ollamaGenerate(smallModelJudgePrompt(question, type, { options, levels }), { timeoutMs });
      return {
        tool: 'local_judge',
        type,
        model: `local (ollama ${out.model})`,
        raw: out.text.trim().slice(0, 64 * 1024),
        parsed: parseJudge(out.text),
        note: 'Calibration is not correctness. Gate on confidence; verify security claims against the code.',
      };
    } catch (error) {
      throw new Error(`The local small model CLI \`augment\` was not found, and the local Ollama model ${OLLAMA_DEFAULT_MODEL} did not answer: ${error?.message || error} Set AUGMENT_BIN, or start Ollama (ollama serve) with the pinned model, then run armor_status again.`);
    }
  }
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

// ---------------------------------------------------------------- Intigriti

function intigritiKey(deps = {}) {
  const envKey = [process.env.INTIGRITI_API_KEY, process.env.INTIGRITI_TOKEN].find((value) => typeof value === 'string' && value.trim());
  const key = deps.intigritiKey ?? envKey;
  if (typeof key !== 'string' || !key.trim()) throw new Error('INTIGRITI_API_KEY or INTIGRITI_TOKEN is not set. Save your Intigriti researcher API key as a project secret named INTIGRITI_API_KEY or INTIGRITI_TOKEN, then try again.');
  const trimmed = key.trim();
  if (/\s/.test(trimmed) || trimmed.length > 4096) throw new Error('The Intigriti API key has whitespace or bad characters. Save the key again.');
  return trimmed;
}

function intigritiBase(deps = {}) {
  const raw = String(deps.intigritiBase ?? process.env.INTIGRITI_API_BASE ?? INTIGRITI_DEFAULT_BASE).trim().replace(/\/+$/, '');
  let parsed;
  try { parsed = new URL(raw); } catch { throw new Error('INTIGRITI_API_BASE is not a valid URL.'); }
  const loop = isLoopbackHost(parsed.hostname);
  if (parsed.protocol !== 'https:' && !(loop && parsed.protocol === 'http:')) throw new Error('INTIGRITI_API_BASE must use https (http is allowed only on loopback for tests).');
  return raw;
}

function intigritiStatusInfo(deps = {}) {
  let keySet = false;
  let base = INTIGRITI_DEFAULT_BASE;
  try { intigritiKey(deps); keySet = true; } catch { /* note below */ }
  try { base = intigritiBase(deps); } catch { /* note below */ }
  return {
    keySet,
    base,
    note: keySet ? 'Intigriti researcher API key is set. Run intigriti_status to test it.' : 'INTIGRITI_API_KEY or INTIGRITI_TOKEN is not set. Save it as a project secret to read Intigriti programs and scope.',
  };
}

async function intigritiGet(apiPath, deps = {}) {
  const key = intigritiKey(deps);
  const base = intigritiBase(deps);
  const timeoutMs = Number(process.env.INTIGRITI_TIMEOUT_MS) > 0 ? Number(process.env.INTIGRITI_TIMEOUT_MS) : INTIGRITI_TIMEOUT_MS;
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), timeoutMs);
  timer.unref?.();
  const unreachable = (error) => new Error(`Could not reach the Intigriti researcher API: ${error?.name === 'AbortError' ? `timed out after ${Math.round(timeoutMs / 1000)} seconds` : (error?.message || error)}`);
  let res;
  try {
    res = await fetch(`${base}${apiPath}`, {
      signal: ac.signal,
      headers: { authorization: `Bearer ${key}`, accept: 'application/json', 'user-agent': 'ScriptureArmor-BugHunt/1.0' },
    });
  } catch (error) {
    clearTimeout(timer);
    throw unreachable(error);
  }
  // Keep the timer active until the body is fully read, so a stalled body still times out.
  try {
    if (res.status === 401 || res.status === 403) throw new Error(`Intigriti rejected the API key (HTTP ${res.status}). Check INTIGRITI_API_KEY or INTIGRITI_TOKEN and that it is still valid.`);
    if (!res.ok) throw new Error(`Intigriti researcher API returned HTTP ${res.status}.`);
    try { return await res.json(); } catch (error) {
      if (error?.name === 'AbortError') throw unreachable(error);
      throw new Error('Intigriti researcher API returned a reply that was not JSON.');
    }
  } finally { clearTimeout(timer); }
}

function requireProgramId(value) {
  const id = typeof value === 'string' ? value.trim() : '';
  if (!id) throw new Error('programId is required.');
  if (!/^[A-Za-z0-9_-]{1,80}$/.test(id)) throw new Error('programId has unexpected characters.');
  return id;
}

const enumLabel = (value) => (value && typeof value === 'object' ? String(value.value ?? '') : String(value ?? ''));
const enumId = (value) => (value && typeof value === 'object' && Number.isInteger(value.id) ? value.id : null);
const moneyOut = (value) => (value && typeof value === 'object' && Number.isFinite(Number(value.value)) ? { value: Number(value.value), currency: String(value.currency ?? '') } : null);

function gitEndpointInfo(endpoint) {
  if (typeof endpoint !== 'string') return { ok: false };
  const text = endpoint.trim();
  let parsed;
  try { parsed = new URL(text); } catch { return { ok: false }; }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return { ok: false };
  if (parsed.username || parsed.password) return { ok: false, credentials: true };
  const host = parsed.hostname.toLowerCase();
  const pathname = parsed.pathname.replace(/\/+$/, '');
  const knownHost = ['github.com', 'gitlab.com', 'bitbucket.org', 'codeberg.org', 'dev.azure.com', 'git.sr.ht', 'gitea.com'].some((h) => host === h || host.endsWith(`.${h}`));
  const gitSuffix = pathname.endsWith('.git');
  const twoSegments = pathname.split('/').filter(Boolean).length >= 2;
  return { ok: gitSuffix || (knownHost && twoSegments), https: parsed.protocol === 'https:', host, pathname };
}

function isPrivateHost(hostname) {
  const h = String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '');
  if (!h || h === 'localhost' || h.endsWith('.local') || h.endsWith('.internal')) return true;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(h)) {
    const [a, b] = h.split('.').map(Number);
    return a === 10 || a === 127 || a === 0 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
  }
  return h === '::1' || h.startsWith('fc') || h.startsWith('fd') || h.startsWith('fe80');
}

function mapScopeDomains(program) {
  const domains = Array.isArray(program?.domains?.content) ? program.domains.content : [];
  return domains.map((d) => {
    const endpoint = typeof d?.endpoint === 'string' ? d.endpoint.trim() : '';
    const type = enumLabel(d?.type);
    const tier = enumLabel(d?.tier);
    const description = typeof d?.description === 'string' ? d.description.trim().slice(0, 1000) : '';
    const git = gitEndpointInfo(endpoint);
    const hint = /source\s*code|repositor|\bgit\b/i.test(`${type} ${description}`);
    const outOfScope = /out[-_\s]*of[-_\s]*scope|not[-_\s]*in[-_\s]*scope/i.test(`${type} ${tier} ${description}`);
    return {
      type, typeId: enumId(d?.type), endpoint, tier, tierId: enumId(d?.tier), description,
      gitUrl: git.ok, httpsGit: Boolean(git.ok && git.https), sourceRepo: Boolean((git.ok || hint) && endpoint), outOfScope,
    };
  });
}

function rulesOut(data) {
  const raw = data?.rulesOfEngagement?.content ?? null;
  if (!raw || typeof raw !== 'object') return null;
  const req = raw.testingRequirements && typeof raw.testingRequirements === 'object' ? raw.testingRequirements : null;
  return {
    description: typeof raw.description === 'string' ? raw.description.slice(0, 20000) : '',
    safeHarbour: raw.safeHarbour === true,
    ...(req ? { testingRequirements: {
      intigritiMe: req.intigritiMe === true,
      automatedTooling: req.automatedTooling ?? null,
      userAgent: req.userAgent ?? null,
      requestHeader: req.requestHeader ?? null,
    } } : {}),
    attachments: Array.isArray(data?.rulesOfEngagement?.attachments) ? data.rulesOfEngagement.attachments.slice(0, 20).map((a) => ({ url: String(a?.url ?? ''), code: a?.code ?? null })) : [],
  };
}

export async function intigritiStatus(args, deps = {}) {
  const data = await intigritiGet('/v1/programs?limit=1&offset=0', deps);
  const maxCount = Number.isInteger(data?.maxCount) ? data.maxCount : null;
  return {
    tool: 'intigriti_status',
    ready: true,
    base: intigritiBase(deps),
    programCount: maxCount,
    note: 'Intigriti researcher API key works. Read-only: this only lists programs and scope; it never tests a target or submits a report.',
  };
}

export async function intigritiPrograms(args, deps = {}) {
  const limit = args?.limit === undefined ? 50 : Number(args.limit);
  if (!Number.isInteger(limit) || limit < 1 || limit > 100) throw new Error('limit must be a whole number from 1 to 100.');
  const offset = args?.offset === undefined ? 0 : Number(args.offset);
  if (!Number.isInteger(offset) || offset < 0 || offset > 100000) throw new Error('offset must be a whole number from 0 to 100000.');
  const q = new URLSearchParams({ limit: String(limit), offset: String(offset) });
  for (const name of ['statusId', 'typeId']) {
    if (args?.[name] === undefined) continue;
    const value = Number(args[name]);
    if (!Number.isInteger(value) || value < 0) throw new Error(`${name} must be a whole number.`);
    q.set(name, String(value));
  }
  if (args?.following !== undefined) {
    if (typeof args.following !== 'boolean') throw new Error('following must be true or false.');
    q.set('following', String(args.following));
  }
  let query = '';
  if (args?.query !== undefined) {
    if (typeof args.query !== 'string' || args.query.length > 100) throw new Error('query must be text of 100 characters or less.');
    query = args.query.trim().toLowerCase();
  }
  const data = await intigritiGet(`/v1/programs?${q.toString()}`, deps);
  const records = Array.isArray(data?.records) ? data.records : [];
  const mapped = records.map((p) => ({
    id: String(p?.id ?? ''), handle: String(p?.handle ?? ''), name: String(p?.name ?? ''),
    type: enumLabel(p?.type), status: enumLabel(p?.status), confidentialityLevel: enumLabel(p?.confidentialityLevel),
    following: p?.following === true, minBounty: moneyOut(p?.minBounty), maxBounty: moneyOut(p?.maxBounty),
    industry: p?.industry ?? null, webLinks: p?.webLinks?.detail ? { detail: String(p.webLinks.detail) } : null,
  }));
  const filtered = query ? mapped.filter((p) => `${p.name} ${p.handle} ${p.industry ?? ''}`.toLowerCase().includes(query)) : mapped;
  return {
    tool: 'intigriti_programs',
    maxCount: Number.isInteger(data?.maxCount) ? data.maxCount : null,
    offset, limit, count: filtered.length,
    ...(query ? { query, noteOnQuery: 'query filters this page only.' } : {}),
    programs: filtered,
    note: 'Read-only program list from the Intigriti researcher API. Use intigriti_program_scope or intigriti_scope_repos with a program id. Nothing was tested or submitted.',
  };
}

export async function intigritiProgramScope(args, deps = {}) {
  const programId = requireProgramId(args?.programId);
  const data = await intigritiGet(`/v1/programs/${encodeURIComponent(programId)}`, deps);
  const scope = mapScopeDomains(data);
  const inScope = scope.filter((entry) => !entry.outOfScope && entry.endpoint);
  return {
    tool: 'intigriti_program_scope',
    program: {
      id: String(data?.id ?? programId), handle: String(data?.handle ?? ''), name: String(data?.name ?? ''),
      type: enumLabel(data?.type), status: enumLabel(data?.status), confidentialityLevel: enumLabel(data?.confidentialityLevel),
      following: data?.following === true, industry: data?.industry ?? null,
      webLinks: data?.webLinks?.detail ? { detail: String(data.webLinks.detail) } : null,
    },
    scope,
    inScopeCount: inScope.length,
    sourceRepos: inScope.filter((entry) => entry.sourceRepo).map((entry) => entry.endpoint),
    rules: rulesOut(data),
    note: 'Read-only scope from the Intigriti researcher API. Follow the program rules. Source repositories in scope can be cloned with intigriti_fetch_repo and scanned with Armor. Live web scope needs separate testing; Armor does not test live addresses.',
  };
}

export async function intigritiScopeRepos(args, deps = {}) {
  const programId = requireProgramId(args?.programId);
  const data = await intigritiGet(`/v1/programs/${encodeURIComponent(programId)}`, deps);
  const scope = mapScopeDomains(data);
  const inScope = scope.filter((entry) => !entry.outOfScope && entry.endpoint);
  const repos = inScope.filter((entry) => entry.sourceRepo).map((entry) => ({
    url: entry.endpoint, type: entry.type, tier: entry.tier, description: entry.description,
    cloneable: entry.httpsGit && !isPrivateHost(new URL(entry.endpoint).hostname),
  }));
  const webCount = inScope.filter((entry) => !entry.sourceRepo).length;
  return {
    tool: 'intigriti_scope_repos',
    program: { id: String(data?.id ?? programId), handle: String(data?.handle ?? ''), name: String(data?.name ?? '') },
    repoCount: repos.length,
    repos,
    otherInScopeAssets: webCount,
    note: 'Read-only list of in-scope source repositories. Nothing was cloned, scanned or submitted. Armor cannot test live web assets. Confirm the program rules before any scan.',
  };
}

function normalizeRepoUrl(value) {
  let parsed;
  try { parsed = new URL(String(value).trim()); } catch { return null; }
  if (parsed.protocol !== 'https:' || parsed.username || parsed.password) return null;
  const pathname = parsed.pathname.replace(/\/+$/, '').replace(/\.git$/i, '');
  if (!pathname) return null;
  return `${parsed.protocol}//${parsed.hostname.toLowerCase()}${parsed.port ? `:${parsed.port}` : ''}${pathname}`;
}

export async function intigritiFetchRepo(args, deps = {}) {
  if (args?.confirmed !== true) throw new Error('confirmed must be true. Confirm the repository is listed in the program scope and a local read-only copy is wanted.');
  const programId = requireProgramId(args?.programId);
  const requested = typeof args?.url === 'string' ? args.url.trim() : '';
  if (!requested) throw new Error('url is required. Use an https Git URL from intigriti_scope_repos.');
  if (!/^https:\/\//i.test(requested)) throw new Error('url must be an https Git repository URL.');
  const wanted = normalizeRepoUrl(requested);
  if (!wanted) throw new Error('url must be an https Git repository URL without a username or password.');
  const data = await intigritiGet(`/v1/programs/${encodeURIComponent(programId)}`, deps);
  const scope = mapScopeDomains(data);
  const entry = scope.find((item) => !item.outOfScope && item.endpoint && normalizeRepoUrl(item.endpoint) === wanted);
  if (!entry) throw new Error('That URL is not in the in-scope assets of this Intigriti program, so it will not be cloned.');
  if (!entry.httpsGit) throw new Error('That in-scope asset is not an https Git repository URL, so it cannot be cloned.');
  const repoUrl = entry.endpoint;
  if (isPrivateHost(new URL(repoUrl).hostname)) throw new Error('That in-scope repository URL points at a private or local host, so it will not be cloned.');
  const argRoot = typeof args?.destRoot === 'string' && args.destRoot.trim() ? args.destRoot.trim() : null;
  const rootValue = argRoot ?? deps.targetsDir ?? process.env.ARMOR_SCOPE_TARGETS_DIR ?? path.join(os.homedir(), SCOPE_TARGETS_DIR);
  const destRoot = path.resolve(expandHome(String(rootValue)));
  const home = path.resolve(os.homedir());
  if (destRoot === path.parse(destRoot).root || destRoot === home) throw new Error('destRoot must be a folder below the home folder, not the root or the home folder.');
  const safeName = (text) => String(text || '').replace(/[^A-Za-z0-9._-]+/g, '-').replace(/^[.-]+/, '').slice(0, 60) || 'target';
  const programName = safeName(data?.handle || programId);
  // Key the folder by the full repository identity (host plus every path segment),
  // so acme/shop and other-org/shop on the same host never share one folder.
  const repoParts = new URL(repoUrl);
  const repoSegments = repoParts.pathname.replace(/\.git$/i, '').split('/').filter(Boolean);
  const repoName = safeName(`${repoParts.hostname.toLowerCase()}-${repoSegments.join('-')}`);
  const dest = path.join(destRoot, programName, repoName);
  if (!dest.startsWith(destRoot + path.sep)) throw new Error('Refusing to clone outside destRoot.');
  if (fs.existsSync(dest)) {
    const isGit = fs.statSync(dest).isDirectory() && fs.existsSync(path.join(dest, '.git'));
    if (isGit) {
      let origin = '';
      try {
        const check = await runCommand(deps.gitBin ?? 'git', ['-C', dest, 'remote', 'get-url', 'origin'], { timeoutMs: 10000, maxOutput: 8192 });
        if (check.code === 0) origin = String(check.stdout || '').trim();
      } catch { /* treat as unknown origin */ }
      if (normalizeRepoUrl(origin) !== wanted) {
        throw new Error(`Target folder already holds a clone of a different repository: ${dest}. Set destRoot to another folder.`);
      }
      return {
        tool: 'intigriti_fetch_repo', programId, handle: String(data?.handle ?? ''), url: repoUrl,
        folder: dest, cloned: false, reused: true,
        note: 'A Git clone of this in-scope repository already exists here; reusing it. Scan it with armor_bughunt_folder or local_gitleaks_scan. Nothing was submitted.',
      };
    }
    throw new Error(`Target folder already exists and is not a Git clone: ${dest}. Move it away or set destRoot.`);
  }
  fs.mkdirSync(path.dirname(dest), { recursive: true, mode: 0o700 });
  const timeoutMs = Number(process.env.ARMOR_GIT_TIMEOUT_MS) > 0 ? Number(process.env.ARMOR_GIT_TIMEOUT_MS) : GIT_CLONE_TIMEOUT_MS;
  let run;
  try {
    run = await runCommand(deps.gitBin ?? 'git', ['clone', '--depth', '1', '--no-tags', '--single-branch', repoUrl, dest], {
      cwd: path.dirname(dest), env: { ...process.env, GIT_TERMINAL_PROMPT: '0' }, timeoutMs, maxOutput: 1024 * 1024,
    });
  } catch (error) {
    throw new Error(`git could not start: ${error?.message || error}. Install Git and try again.`);
  }
  if (run.timedOut) {
    fs.rmSync(dest, { recursive: true, force: true });
    throw new Error(`git clone did not finish within ${Math.round(timeoutMs / 1000)} seconds. Nothing is ready to scan.`);
  }
  if (run.code !== 0) {
    fs.rmSync(dest, { recursive: true, force: true });
    const detail = (run.stderr || run.stdout || '').trim().slice(-1200);
    throw new Error(`git clone failed (exit ${run.code}). Check that the repository is public.\n${detail}`);
  }
  return {
    tool: 'intigriti_fetch_repo', programId, handle: String(data?.handle ?? ''), url: repoUrl,
    folder: dest, cloned: true, reused: false,
    note: 'Cloned the in-scope repository into a local read-only target folder. Scan it with armor_bughunt_folder (scopeRoot: the parent folder) or local_gitleaks_scan. Nothing was tested live or submitted.',
  };
}

function gitleaksLimits() {
  return { maxTargetMegabytes: GITLEAKS_MAX_TARGET_MEGABYTES, maxArchiveDepth: GITLEAKS_MAX_ARCHIVE_DEPTH, followSymlinks: false, trustedConfig: true };
}

function gitleaksTimeoutSeconds(args) {
  const timeoutSeconds = args?.timeoutSeconds === undefined ? GITLEAKS_DEFAULT_TIMEOUT_SECONDS : Number(args.timeoutSeconds);
  if (!Number.isInteger(timeoutSeconds) || timeoutSeconds < 1 || timeoutSeconds > GITLEAKS_DEFAULT_TIMEOUT_SECONDS) throw new Error(`timeoutSeconds must be a whole number from 1 to ${GITLEAKS_DEFAULT_TIMEOUT_SECONDS}.`);
  return timeoutSeconds;
}

function resolveGitleaksBaseline(args, deps = {}) {
  const raw = args?.baseline;
  if (raw === undefined || raw === null || raw === '') return null;
  if (typeof raw !== 'string' || !raw.trim() || raw.includes('\0')) throw new Error('baseline must be a file name or path inside the reviewed baseline folder.');
  const configuredDir = deps.baselineDir ?? process.env.GITLEAKS_BASELINE_DIR;
  const dir = configuredDir ? path.resolve(expandHome(configuredDir)) : path.resolve(HERE, '..', 'blackhat-gitleaks', 'baselines');
  let dirReal;
  try { dirReal = fs.realpathSync(dir); } catch { throw new Error(`Reviewed Gitleaks baseline folder was not found: ${dir}. Create it or set GITLEAKS_BASELINE_DIR.`); }
  if (!fs.statSync(dirReal).isDirectory()) throw new Error(`Reviewed Gitleaks baseline folder is not a folder: ${dirReal}`);
  const requested = path.resolve(dirReal, raw.trim());
  if (requested !== dirReal && !requested.startsWith(dirReal + path.sep)) throw new Error(`baseline must be inside the reviewed baseline folder (${dirReal}).`);
  let real;
  try { real = fs.realpathSync(requested); } catch { throw new Error(`Reviewed Gitleaks baseline was not found in ${dirReal}: ${raw.trim()}`); }
  if (real !== dirReal && !real.startsWith(dirReal + path.sep)) throw new Error(`baseline must be inside the reviewed baseline folder (${dirReal}).`);
  const st = fs.statSync(real);
  if (!st.isFile()) throw new Error(`Reviewed Gitleaks baseline is not a file: ${raw.trim()}`);
  if (st.size <= 0 || st.size > GITLEAKS_BASELINE_FILE_LIMIT) throw new Error(`Reviewed Gitleaks baseline is empty or too large (limit ${GITLEAKS_BASELINE_FILE_LIMIT} bytes): ${raw.trim()}`);
  let parsed;
  try { parsed = JSON.parse(fs.readFileSync(real, 'utf8')); } catch { throw new Error(`Reviewed Gitleaks baseline is not valid JSON: ${raw.trim()}`); }
  if (!Array.isArray(parsed)) throw new Error(`Reviewed Gitleaks baseline must be a JSON array of findings: ${raw.trim()}`);
  if (parsed.length > GITLEAKS_BASELINE_MAX_ENTRIES) throw new Error(`Reviewed Gitleaks baseline has too many entries (${parsed.length}, limit ${GITLEAKS_BASELINE_MAX_ENTRIES}).`);
  if (parsed.some((entry) => !entry || typeof entry !== 'object' || Array.isArray(entry))) throw new Error(`Reviewed Gitleaks baseline entries must be JSON objects: ${raw.trim()}`);
  const name = path.relative(dirReal, real).split(path.sep).join('/');
  return { name, path: real, entries: parsed.length };
}

function gitleaksArgv(folder, reportPath, timeoutSeconds, config, { gitHistory = false, baselinePath = null } = {}) {
  const argv = [
    gitHistory ? 'git' : 'dir', folder,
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
  if (baselinePath) argv.push('--baseline-path', baselinePath);
  return argv;
}

export async function gitleaksScan(args, deps = {}) {
  const bin = findGitleaks(deps);
  if (!bin) throw new Error('The local Gitleaks binary was not found. Build it or set GITLEAKS_BIN to its full path, then run armor_status again.');
  const config = resolveGitleaksConfig(deps);
  const { folder, scopeRoot } = resolveScopedFolder(args?.folder, args?.scopeRoot);
  if (args?.gitHistory !== undefined && typeof args.gitHistory !== 'boolean') throw new Error('gitHistory must be true or false.');
  const gitHistory = args?.gitHistory === true;
  if (gitHistory) {
    let gitStat;
    try { gitStat = fs.lstatSync(path.join(folder, '.git')); } catch { throw new Error(`gitHistory requires a Git repository folder: .git must be directly inside ${folder}.`); }
    if (gitStat.isSymbolicLink() || !(gitStat.isDirectory() || gitStat.isFile())) throw new Error(`gitHistory requires .git to be a real folder or file directly inside ${folder}.`);
  }
  const timeoutSeconds = gitleaksTimeoutSeconds(args);
  const baseline = resolveGitleaksBaseline(args, deps);
  const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-gitleaks-'));
  fs.chmodSync(scratch, 0o700);
  const reportPath = path.join(scratch, 'gitleaks.json');
  const argv = gitleaksArgv(folder, reportPath, timeoutSeconds, config, { gitHistory, baselinePath: baseline?.path });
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
      mode: gitHistory ? 'git-history' : 'directory',
      redacted: true,
      timeoutSeconds,
      limits: gitleaksLimits(),
      ...(baseline ? { baseline: { name: baseline.name, entries: baseline.entries } } : {}),
      findings: findings.items.map((f) => {
        const out = mapGitleaksFinding(f);
        if (typeof out.File === 'string' && out.File) out.File = normalizeFindingFile(out.File, folder);
        return out;
      }),
      findingsTotal: findings.total,
      findingsTruncated: findings.truncated,
      note: 'Offline read-only secret scan with trusted Gitleaks default rules. Secrets are redacted. Findings are candidates, not confirmed bugs: verify the secret is real and in scope before reporting. No findings only means no rule matched, not that no secret exists. Nothing was submitted.',
    };
  } finally { fs.rmSync(scratch, { recursive: true, force: true }); }
}

function reportFindingFile(file) {
  let text = String(file ?? '').trim().replace(/\\/g, '/');
  if (!text) return '(unknown file)';
  return text.replace(/^\.\//, '').slice(0, 300);
}

function writeAtomicPrivate(file, text) {
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  const tmp = `${file}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  fs.writeFileSync(tmp, text, { mode: 0o600 });
  fs.renameSync(tmp, file);
}

function draftLockTimeoutMs() {
  const raw = Number(process.env.ARMOR_DRAFT_LOCK_TIMEOUT_MS);
  return Number.isFinite(raw) && raw >= 0 ? raw : 5000;
}

function waitMs(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function withDraftLock(dir, action, fn) {
  let realDir;
  try { realDir = fs.realpathSync(dir); } catch { return fn(); }
  const lockFile = path.join(realDir, DRAFT_LOCK_FILE);
  const deadline = Date.now() + draftLockTimeoutMs();
  for (;;) {
    try {
      const fd = fs.openSync(lockFile, fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY | (fs.constants.O_NOFOLLOW || 0), 0o600);
      try { fs.writeSync(fd, `${JSON.stringify({ pid: process.pid, action, at: new Date().toISOString() })}\n`); } finally { fs.closeSync(fd); }
      break;
    } catch (error) {
      if (error.code !== 'EEXIST') throw error;
      try {
        const st = fs.lstatSync(lockFile);
        if (Date.now() - st.mtimeMs > DRAFT_LOCK_STALE_MS) { fs.unlinkSync(lockFile); continue; }
      } catch { continue; }
      if (Date.now() >= deadline) throw new Error(`Drafts folder is busy (${action}). Another draft tool holds ${DRAFT_LOCK_FILE}. Wait and try again.`);
      await waitMs(25);
    }
  }
  try { return await fn(); } finally { try { fs.unlinkSync(lockFile); } catch { /* already removed */ } }
}

function lockedDraftBanner() {
  return [
    '> **LOCKED DRAFT — do not submit.** A person must record how they reproduced this bug before submission.',
    '',
    '## Reproduction (required to unlock)',
    '',
    'Record how you reproduced this bug yourself. Use only your own test accounts or a safe local copy.',
    '',
    '- [ ] I reproduced this bug myself.',
    '- [ ] I understand the bug well enough to answer questions about it.',
    '- [ ] Steps (at least two):',
    '- [ ] What I observed:',
    '- [ ] Impact:',
    '',
  ].join('\n');
}

function lockedDraftMarkdown(report) {
  return `${lockedDraftBanner()}\n${report.markdown}`;
}

function unlockedDraftMarkdown(armorReports, report) {
  const proof = report.proof;
  const top = [
    '> **UNLOCKED DRAFT — ready for review.** A person recorded the reproduction proof below. Submit by hand only; this tool never submits.',
    '',
    '## Reproduction proof',
    '',
    ...proof.steps.map((step, index) => `${index + 1}. ${step}`),
    '',
    `**Observed:** ${proof.observed}`,
    '',
    `**Impact:** ${proof.impact}`,
    '',
  ].join('\n');
  return `${top}\n${armorReports.renderFindingMarkdown(report)}`;
}

async function loadArmorReports(deps = {}) {
  const armorRoot = resolveArmorRoot(deps);
  const reportsModule = path.join(armorRoot, 'finding-reports.mjs');
  if (!fs.existsSync(reportsModule)) throw new Error(`Armor finding reports are not at ${reportsModule}. Clone the repo or set ARMOR_ROOT.`);
  const armorReports = await import(pathToFileURL(reportsModule).href);
  for (const fn of ['collectFindings', 'buildFindingReport', 'safeReportBasename', 'renderFindingMarkdown']) {
    if (typeof armorReports[fn] !== 'function') throw new Error('Armor finding report interface is unavailable.');
  }
  return armorReports;
}

export async function gitleaksDraftReports(args, deps = {}) {
  if (args?.confirmed !== true) throw new Error('confirmed must be true. Confirm each finding yourself before creating draft reports.');
  if (!Array.isArray(args?.findings) || args.findings.length === 0) throw new Error('findings must be a non-empty array of confirmed Gitleaks findings.');
  if (args.findings.length > MAX_FINDINGS) throw new Error(`findings has too many entries (${args.findings.length}, limit ${MAX_FINDINGS}).`);
  const dir = path.resolve(requireAbsolutePath(args?.findingsDir, 'findingsDir'));
  if (dir === path.parse(dir).root) throw new Error('findingsDir cannot be the filesystem root.');
  const targetLabel = typeof args?.target === 'string' && args.target.trim() ? args.target.trim().slice(0, 200) : 'gitleaks';
  const armorReports = await loadArmorReports(deps);
  const source = armorReports.FINDING_SOURCES?.probe ?? 'static-security-probe';
  const rawFindings = args.findings.map((f, index) => {
    if (!f || typeof f !== 'object' || Array.isArray(f)) throw new Error(`findings[${index}] must be an object.`);
    const ruleId = typeof f.RuleID === 'string' ? f.RuleID.trim() : '';
    const file = typeof f.File === 'string' ? f.File.trim() : '';
    if (!ruleId || ruleId.length > 200 || ruleId.includes('\0')) throw new Error(`findings[${index}].RuleID must be a non-empty string.`);
    if (!file || file.length > 1000 || file.includes('\0')) throw new Error(`findings[${index}].File must be a non-empty string.`);
    const line = Number.isInteger(f.StartLine) && f.StartLine > 0 ? f.StartLine : null;
    const shownFile = reportFindingFile(file);
    const description = typeof f.Description === 'string' ? f.Description.trim().slice(0, 400) : '';
    const fingerprint = typeof f.Fingerprint === 'string' ? f.Fingerprint.trim().slice(0, 300) : '';
    return {
      cls: ruleId,
      severity: 'High',
      source,
      file: shownFile,
      line,
      detail: `Gitleaks rule ${ruleId}: ${description || 'secret detected'}. Redacted evidence at ${shownFile}${line ? `:${line}` : ''}.${fingerprint ? ` Fingerprint ${fingerprint}.` : ''}`,
      fix: 'Remove the secret from the code and its history, rotate it, and load the new value from a secret store.',
      foundBy: ['gitleaks'],
      tools: ['gitleaks'],
    };
  });
  try {
    if (!fs.statSync(dir).isDirectory()) throw new Error(`findingsDir must be a folder: ${dir}`);
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  return withDraftLock(dir, 'draft reports', async () => {
  const items = armorReports.collectFindings(rawFindings, { target: targetLabel });
  if (!items.length) throw new Error('No valid findings to write.');
  const generatedAt = new Date().toISOString();
  const used = new Set();
  const written = [];
  for (const item of items) {
    const report = armorReports.buildFindingReport(item, { generatedAt });
    const locked = {
      ...report,
      status: 'locked',
      locked: true,
      proof: null,
      unlock: {
        reason: 'A person must record how they reproduced this bug before submission.',
        requires: REPORT_PROOF_REQUIRES,
        note: 'Edit this JSON only after you reproduce the bug yourself with your own test accounts or a safe local copy. This tool never unlocks or submits.',
      },
    };
    delete locked.markdown;
    let base = armorReports.safeReportBasename(report.id, report.title);
    if (used.has(base)) base = `${base}-${used.size}`;
    used.add(base);
    const mdName = `${base}.md`;
    const jsonName = `${base}.json`;
    const mdPath = path.join(dir, mdName);
    const jsonPath = path.join(dir, jsonName);
    if (!mdPath.startsWith(dir + path.sep) || !jsonPath.startsWith(dir + path.sep)) throw new Error('Refusing to write a finding report outside findingsDir.');
    writeAtomicPrivate(mdPath, lockedDraftMarkdown(report));
    writeAtomicPrivate(jsonPath, `${JSON.stringify(locked, null, 2)}\n`);
    written.push({ id: report.id, title: report.title, severity: report.severity, status: 'locked', locked: true, markdown: mdName, json: jsonName });
  }
  let previous = [];
  try {
    const prior = JSON.parse(fs.readFileSync(path.join(dir, 'index.json'), 'utf8'));
    for (const row of prior.reports || []) {
      if (row.markdown) previous.push(row.markdown);
      if (row.json) previous.push(row.json);
    }
  } catch { /* first export into this folder */ }
  const keep = new Set(['index.json', 'index.md', ...written.flatMap((r) => [r.markdown, r.json])]);
  for (const name of previous) {
    if (keep.has(name)) continue;
    const stale = path.join(dir, path.basename(String(name)));
    if (stale.startsWith(dir + path.sep) && fs.existsSync(stale)) fs.unlinkSync(stale);
  }
  const index = {
    schema: armorReports.FINDING_INDEX_SCHEMA || 'scripture-armor.finding-index/1',
    generatedAt,
    sourceLabel: 'gitleaks-secret-scan',
    locked: true,
    count: written.length,
    reports: written,
  };
  writeAtomicPrivate(path.join(dir, 'index.json'), `${JSON.stringify(index, null, 2)}\n`);
  writeAtomicPrivate(path.join(dir, 'index.md'), [
    '# Individual finding reports (locked drafts)',
    '',
    `${written.length} standalone report${written.length === 1 ? '' : 's'}. Each report is locked until a person records how they reproduced the bug.`,
    '',
    ...written.map((r) => `- \`${r.id}\` · ${r.severity} · ${r.title} — [${r.markdown}](${r.markdown}) · [${r.json}](${r.json})`),
    '',
  ].join('\n'));
  return {
    tool: 'local_gitleaks_draft_reports',
    findingsDir: dir,
    target: targetLabel,
    count: written.length,
    locked: true,
    reports: written,
    index: { json: 'index.json', markdown: 'index.md' },
    note: 'Each report is a locked draft. A person must record how they reproduced the bug before submission. Secret values were not copied. Nothing was unlocked or submitted.',
  };
  });
}

function readJsonReport(file, label) {
  const { target, bytes } = readRegularFile(file, FILE_LIMIT);
  let parsed;
  try { parsed = JSON.parse(bytes.toString('utf8')); } catch { throw new Error(`${label} is not valid JSON: ${target}`); }
  return { target, parsed };
}

function proofMissing(proof) {
  const missing = [];
  if (!proof || typeof proof !== 'object' || Array.isArray(proof)) {
    missing.push('proof is empty: record reproduced, understood, steps, observed and impact.');
  } else {
    if (proof.reproduced !== true) missing.push('reproduced must be true.');
    if (proof.understood !== true) missing.push('understood must be true.');
    const steps = Array.isArray(proof.steps) ? proof.steps.map((step) => String(step ?? '').trim()).filter((step) => step.length > 5) : [];
    if (steps.length < 2) missing.push('steps must list at least two steps (more than 5 characters each).');
    const observed = typeof proof.observed === 'string' ? proof.observed.trim() : '';
    if (observed.length < 30) missing.push('observed must describe what you saw (at least 30 characters).');
    const impact = typeof proof.impact === 'string' ? proof.impact.trim() : '';
    if (impact.length < 15) missing.push('impact must describe the effect (at least 15 characters).');
    const proofText = [
      ...(Array.isArray(proof.steps) ? proof.steps.map((step) => String(step ?? '')) : []),
      typeof proof.observed === 'string' ? proof.observed : '',
      typeof proof.impact === 'string' ? proof.impact : '',
    ].join('\n');
    const secretLabels = secretLabelsIn(proofText);
    if (secretLabels.length) missing.push(`proof text looks like it contains a secret (${secretLabels.join(', ')}); remove it before unlock.`);
  }
  return missing;
}

function checkLockedDraft(report) {
  if (!report || typeof report !== 'object' || Array.isArray(report)) throw new Error('Draft report is not a JSON object.');
  if (report.schema !== 'scripture-armor.finding-report/1') throw new Error('Draft report is not a Scripture Armor finding report.');
  if (report.locked !== true || report.status !== 'locked') throw new Error('Draft report is not locked.');
  const missing = proofMissing(report.proof);
  return { readyToUnlock: missing.length === 0, missing };
}

function auditProofSummary(proof) {
  if (!proof || typeof proof !== 'object' || Array.isArray(proof)) return null;
  const steps = Array.isArray(proof.steps) ? proof.steps.map((step) => String(step ?? '').trim()).filter((step) => step.length > 5).length : 0;
  return {
    reproduced: proof.reproduced === true,
    understood: proof.understood === true,
    steps,
    observedLength: typeof proof.observed === 'string' ? proof.observed.trim().length : 0,
    impactLength: typeof proof.impact === 'string' ? proof.impact.trim().length : 0,
  };
}

function auditViewProof(proof) {
  if (!proof || typeof proof !== 'object' || Array.isArray(proof)) return null;
  const summary = auditProofSummary(proof);
  return {
    reproduced: proof.reproduced === true,
    understood: proof.understood === true,
    steps: Number.isInteger(proof.steps) && proof.steps >= 0 ? proof.steps : summary.steps,
    observedLength: Number.isInteger(proof.observedLength) && proof.observedLength >= 0 ? proof.observedLength : summary.observedLength,
    impactLength: Number.isInteger(proof.impactLength) && proof.impactLength >= 0 ? proof.impactLength : summary.impactLength,
  };
}

function draftCheckSummary(file, report) {
  if (report && typeof report === 'object' && !Array.isArray(report) && report.schema === 'scripture-armor.finding-report/1' && report.status === 'ready' && report.locked === false) {
    return { file, id: report.id ?? null, title: report.title ?? null, locked: false, alreadyUnlocked: true, readyToUnlock: false, missing: [] };
  }
  const check = checkLockedDraft(report);
  return { file, id: report.id ?? null, title: report.title ?? null, locked: true, readyToUnlock: check.readyToUnlock, missing: check.missing };
}

export async function gitleaksDraftUnlockCheck(args) {
  const hasFile = typeof args?.file === 'string' && args.file.trim() !== '';
  const hasDir = typeof args?.findingsDir === 'string' && args.findingsDir.trim() !== '';
  if (hasFile === hasDir) throw new Error('Give either file or findingsDir, not both.');
  const note = 'Read-only check. This tool never changes files, never unlocks a draft, and never submits. A person must still record the proof and unlock it by hand.';
  if (hasFile) {
    const { target, parsed } = readJsonReport(args.file, 'file');
    return { tool: 'local_gitleaks_draft_unlock_check', ...draftCheckSummary(target, parsed), changed: false, note };
  }
  const folder = statTarget(requireAbsolutePath(args.findingsDir, 'findingsDir'), 'findingsDir');
  const dir = fs.realpathSync(folder);
  const { parsed: index } = readJsonReport(path.join(dir, 'index.json'), 'findingsDir/index.json');
  if (!index || !Array.isArray(index.reports)) throw new Error('findingsDir/index.json does not list reports.');
  const reports = index.reports.map((entry, position) => {
    const name = entry && typeof entry.json === 'string' ? path.basename(entry.json) : '';
    const label = name || `reports[${position}]`;
    let target = null;
    try {
      if (!name) throw new Error('report entry has no json file.');
      target = path.join(dir, name);
      if (!target.startsWith(dir + path.sep)) throw new Error('Refusing to read a report outside findingsDir.');
      const { parsed } = readJsonReport(target, 'report');
      return draftCheckSummary(target, parsed);
    } catch (error) {
      return { file: target, id: null, title: null, locked: false, readyToUnlock: false, missing: [], error: `${label}: ${error?.message || error}` };
    }
  });
  const readyCount = reports.filter((report) => report.readyToUnlock).length;
  const errorCount = reports.filter((report) => report.error).length;
  return { tool: 'local_gitleaks_draft_unlock_check', findingsDir: dir, count: reports.length, readyCount, errorCount, readyToUnlock: reports.length > 0 && readyCount === reports.length, reports, changed: false, note };
}

function canonicalJson(value) {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  if (value && typeof value === 'object') {
    return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(',')}}`;
  }
  return JSON.stringify(value ?? null);
}

function sha256Hex(text) {
  return crypto.createHash('sha256').update(text).digest('hex');
}

function auditEntryHash(entry) {
  const { hash: _hash, ...rest } = entry;
  return sha256Hex(canonicalJson(rest));
}

function readAuditText(file) {
  let st;
  try { st = fs.lstatSync(file); } catch (error) { if (error.code === 'ENOENT') return null; throw error; }
  if (st.isSymbolicLink() || !st.isFile()) throw new Error(`Audit log is not an ordinary file: ${file}`);
  return st.size === 0 ? '' : readRegularFile(file, FILE_LIMIT).bytes.toString('utf8');
}

// The saved head keeps the line count and last hash outside the log, so a
// removed line at the end of the log can be detected.
function readAuditHead(dir) {
  const file = path.join(dir, UNLOCK_AUDIT_HEAD_FILE);
  let st;
  try { st = fs.lstatSync(file); } catch (error) { if (error.code === 'ENOENT') return { file, head: null }; throw error; }
  if (st.isSymbolicLink() || !st.isFile()) throw new Error(`Audit head is not an ordinary file: ${file}`);
  let parsed;
  try { parsed = JSON.parse(readRegularFile(file, FILE_LIMIT).bytes.toString('utf8')); } catch { parsed = null; }
  if (!parsed || typeof parsed !== 'object' || parsed.schema !== 'scripture-armor.unlock-audit-head/1'
    || !Number.isInteger(parsed.count) || parsed.count < 1 || typeof parsed.hash !== 'string' || !/^[0-9a-f]{64}$/.test(parsed.hash)) {
    throw new Error(`Audit head file is not valid: ${file}. Fix or archive it before more unlock changes.`);
  }
  return { file, head: parsed };
}

// Lines without a hash are legacy lines. They count as sealed once the next
// hashed line stores their hash in prevHash.
function checkAuditChain(text, head = null) {
  const errors = [];
  let running = AUDIT_GENESIS_HASH;
  let chainStarted = false;
  let total = 0;
  let hashedLines = 0;
  let legacyLines = 0;
  const lines = text.split(/\r?\n/);
  for (let index = 0; index < lines.length; index += 1) {
    const raw = lines[index];
    if (!raw.trim()) continue;
    total += 1;
    let item;
    try { item = JSON.parse(raw); } catch { item = null; }
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      errors.push({ line: index + 1, error: 'audit line is not a JSON object.' });
      running = sha256Hex(raw);
      continue;
    }
    if (!Object.hasOwn(item, 'hash')) {
      if (chainStarted) errors.push({ line: index + 1, error: 'missing hash after the hash chain started.' });
      else legacyLines += 1;
      running = sha256Hex(raw);
      continue;
    }
    chainStarted = true;
    hashedLines += 1;
    if (item.prevHash !== running) errors.push({ line: index + 1, error: 'prevHash does not match the previous line.' });
    const expected = auditEntryHash(item);
    if (item.hash !== expected) errors.push({ line: index + 1, error: 'hash does not match the line content.' });
    running = expected;
  }
  if (head) {
    if (total < head.count) errors.push({ line: total + 1, error: `audit log has ${total} lines but the saved head records ${head.count}: lines were removed from the end.` });
    else if (total > head.count) errors.push({ line: total, error: `audit log has ${total} lines but the saved head records ${head.count}: lines were added without updating the head.` });
    else if (running !== head.hash) errors.push({ line: total, error: 'last line hash does not match the saved head.' });
  }
  return { running, errors, total, hashedLines, legacyLines };
}

// Check the chain before the caller changes draft files. Returns the log file
// and the hash the next line must use as prevHash.
function assertAuditChainWritable(dir) {
  const file = path.join(dir, UNLOCK_AUDIT_FILE);
  const { file: headFile, head } = readAuditHead(dir);
  const text = readAuditText(file);
  if (text === null) return { file, headFile, previous: AUDIT_GENESIS_HASH, count: 0 };
  const chain = checkAuditChain(text, head);
  if (chain.errors.length) {
    throw new Error(`Audit log hash chain is broken at line ${chain.errors[0].line}: ${chain.errors[0].error} Fix or archive the log before more unlock changes.`);
  }
  return { file, headFile, previous: chain.running, count: chain.total };
}

function appendUnlockAudit(audit, entry) {
  const chained = { ...entry, prevHash: audit.previous };
  chained.hash = auditEntryHash(chained);
  const fd = fs.openSync(audit.file, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_APPEND | (fs.constants.O_NOFOLLOW || 0), 0o600);
  try { fs.writeSync(fd, `${JSON.stringify(chained)}\n`); } finally { fs.closeSync(fd); }
  writeAtomicPrivate(audit.headFile, `${JSON.stringify({ schema: 'scripture-armor.unlock-audit-head/1', count: audit.count + 1, hash: chained.hash, at: entry.at })}\n`);
  return audit.file;
}

async function gitleaksDraftUnlockCore(args, deps = {}) {
  const { target, parsed } = readJsonReport(args?.file, 'file');
  const check = checkLockedDraft(parsed);
  if (!check.readyToUnlock) throw new Error(`Draft cannot unlock yet: ${check.missing.join(' ')}`);
  if (!target.endsWith('.json')) throw new Error(`Draft report must be a .json file: ${target}`);
  const dir = path.dirname(target);
  const mdPath = path.join(dir, `${path.basename(target, '.json')}.md`);
  const { target: mdTarget, bytes: mdBytes } = readRegularFile(mdPath, FILE_LIMIT);
  if (!/LOCKED DRAFT/.test(mdBytes.toString('utf8'))) throw new Error(`Draft Markdown does not show the locked banner: ${mdTarget}`);
  const indexFile = path.join(dir, 'index.json');
  let index = null;
  if (fs.existsSync(indexFile)) {
    const { parsed: parsedIndex } = readJsonReport(indexFile, 'index.json');
    if (!parsedIndex || !Array.isArray(parsedIndex.reports)) throw new Error(`index.json does not list reports: ${indexFile}`);
    const match = parsedIndex.reports.find((entry) => entry && typeof entry.json === 'string' && path.basename(entry.json) === path.basename(target));
    if (!match) throw new Error(`index.json has no entry for this draft: ${path.basename(target)}`);
    match.status = 'ready';
    match.locked = false;
    index = parsedIndex;
  }
  const armorReports = await loadArmorReports(deps);
  const unlockedAt = new Date().toISOString();
  const proof = {
    reproduced: true,
    understood: true,
    steps: parsed.proof.steps.map((step) => String(step ?? '').trim()).filter((step) => step.length > 5),
    observed: parsed.proof.observed.trim(),
    impact: parsed.proof.impact.trim(),
  };
  const unlocked = { ...parsed, status: 'ready', locked: false, proof, unlockedAt };
  delete unlocked.unlock;
  const audit = assertAuditChainWritable(dir);
  const unlockedJson = `${JSON.stringify(unlocked, null, 2)}\n`;
  const unlockedMarkdown = unlockedDraftMarkdown(armorReports, unlocked);
  const indexJson = index ? `${JSON.stringify(index, null, 2)}\n` : null;
  writeAtomicPrivate(target, unlockedJson);
  writeAtomicPrivate(mdTarget, unlockedMarkdown);
  if (index) writeAtomicPrivate(indexFile, indexJson);
  const auditLog = appendUnlockAudit(audit, {
    at: unlockedAt,
    action: 'unlock',
    result: 'unlocked',
    file: path.basename(target),
    markdown: path.basename(mdTarget),
    id: parsed.id ?? null,
    title: parsed.title ?? null,
    confirmed: true,
    indexUpdated: Boolean(index),
    proof: auditProofSummary(proof),
  });
  return {
    tool: 'local_gitleaks_draft_unlock',
    file: target,
    markdownFile: mdTarget,
    auditLog,
    ...(index ? { indexFile } : {}),
    id: parsed.id ?? null,
    title: parsed.title ?? null,
    status: 'ready',
    locked: false,
    proof,
    unlockedAt,
    changed: true,
    note: 'Draft unlocked for review. Nothing was submitted; submit by hand only inside the program rules.',
  };
}

export async function gitleaksDraftUnlock(args, deps = {}) {
  if (args?.confirmed !== true) throw new Error('confirmed must be true. Confirm a person recorded the proof and wants to unlock this draft.');
  const requested = path.resolve(requireAbsolutePath(args?.file, 'file'));
  return withDraftLock(path.dirname(requested), 'draft unlock', () => gitleaksDraftUnlockCore(args, deps));
}

async function gitleaksDraftRelockCore(args, deps = {}) {
  const { target, parsed } = readJsonReport(args?.file, 'file');
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed) || parsed.schema !== 'scripture-armor.finding-report/1') throw new Error('Draft report is not a Scripture Armor finding report.');
  if (parsed.locked !== false || parsed.status !== 'ready') throw new Error('Draft report is not unlocked.');
  if (!target.endsWith('.json')) throw new Error(`Draft report must be a .json file: ${target}`);
  const dir = path.dirname(target);
  const mdPath = path.join(dir, `${path.basename(target, '.json')}.md`);
  const { target: mdTarget, bytes: mdBytes } = readRegularFile(mdPath, FILE_LIMIT);
  if (!/UNLOCKED DRAFT/.test(mdBytes.toString('utf8'))) throw new Error(`Draft Markdown does not show the unlocked banner: ${mdTarget}`);
  const indexFile = path.join(dir, 'index.json');
  let index = null;
  if (fs.existsSync(indexFile)) {
    const { parsed: parsedIndex } = readJsonReport(indexFile, 'index.json');
    if (!parsedIndex || !Array.isArray(parsedIndex.reports)) throw new Error(`index.json does not list reports: ${indexFile}`);
    const match = parsedIndex.reports.find((entry) => entry && typeof entry.json === 'string' && path.basename(entry.json) === path.basename(target));
    if (!match) throw new Error(`index.json has no entry for this draft: ${path.basename(target)}`);
    match.status = 'locked';
    match.locked = true;
    index = parsedIndex;
  }
  const armorReports = await loadArmorReports(deps);
  const relockedAt = new Date().toISOString();
  const relocked = {
    ...parsed,
    status: 'locked',
    locked: true,
    relockedAt,
    unlock: {
      reason: 'A person must record how they reproduced this bug before submission.',
      requires: REPORT_PROOF_REQUIRES,
      note: 'Edit this JSON only after you reproduce the bug yourself with your own test accounts or a safe local copy. This tool never unlocks or submits.',
    },
  };
  delete relocked.unlockedAt;
  const audit = assertAuditChainWritable(dir);
  const relockedJson = `${JSON.stringify(relocked, null, 2)}\n`;
  const relockedMarkdown = `${lockedDraftBanner()}\n${armorReports.renderFindingMarkdown(relocked)}`;
  const indexJson = index ? `${JSON.stringify(index, null, 2)}\n` : null;
  writeAtomicPrivate(target, relockedJson);
  writeAtomicPrivate(mdTarget, relockedMarkdown);
  if (index) writeAtomicPrivate(indexFile, indexJson);
  const auditLog = appendUnlockAudit(audit, {
    at: relockedAt,
    action: 'relock',
    result: 'locked',
    file: path.basename(target),
    markdown: path.basename(mdTarget),
    id: parsed.id ?? null,
    title: parsed.title ?? null,
    confirmed: true,
    indexUpdated: Boolean(index),
    proof: auditProofSummary(relocked.proof),
  });
  return {
    tool: 'local_gitleaks_draft_relock',
    file: target,
    markdownFile: mdTarget,
    auditLog,
    ...(index ? { indexFile } : {}),
    id: parsed.id ?? null,
    title: parsed.title ?? null,
    status: 'locked',
    locked: true,
    proofPreserved: Boolean(relocked.proof),
    relockedAt,
    changed: true,
    note: 'Draft locked again. Nothing was submitted.',
  };
}

export async function gitleaksDraftRelock(args, deps = {}) {
  if (args?.confirmed !== true) throw new Error('confirmed must be true. Confirm a person wants to lock this draft again.');
  const requested = path.resolve(requireAbsolutePath(args?.file, 'file'));
  return withDraftLock(path.dirname(requested), 'draft relock', () => gitleaksDraftRelockCore(args, deps));
}

const EXPORT_FORMATS = Object.freeze(['hackerone', 'bugcrowd', 'intigriti']);

function secretLabelsIn(text) {
  return PROOF_SECRET_PATTERNS.filter(({ pattern }) => pattern.test(text)).map(({ label }) => label);
}

function exportFormat(args) {
  const format = args?.format === undefined ? 'hackerone' : String(args.format);
  if (!EXPORT_FORMATS.includes(format)) throw new Error(`format must be one of: ${EXPORT_FORMATS.join(', ')}.`);
  return format;
}

function cleanExportField(value) {
  if (typeof value !== 'string') return '';
  return value.replace(/\s+/g, ' ').trim().slice(0, 200);
}

function exportMarkdown(format, report, extras = {}) {
  const proof = report.proof;
  const steps = Array.isArray(proof.steps) ? proof.steps.map((step) => String(step ?? '').trim()).filter((step) => step.length > 5) : [];
  const component = report.component?.label || report.component?.file || 'unspecified component';
  const observed = typeof proof.observed === 'string' ? proof.observed.trim() : '';
  const impact = typeof proof.impact === 'string' ? proof.impact.trim() : '';
  const evidence = report.evidence?.text || '';
  const remediation = report.remediation || '';
  const notes = 'Generated from an unlocked Scripture Armor draft. Submit by hand only inside the program rules; this tool never submits.';
  if (format === 'bugcrowd') {
    return [
      `# ${report.title}`, '',
      '## Summary', '', `${report.title}. ${report.severity} finding at ${component}.`, '',
      '## Steps to Reproduce', '', ...steps.map((step, index) => `${index + 1}. ${step}`), '',
      '## Impact', '', impact, '',
      '## What I Observed', '', observed, '',
      '## Affected Component', '', component, '',
      '## Evidence', '', '```', evidence, '```', '',
      '## Recommended Fix', '', remediation, '',
      '## Notes', '', notes, '',
    ].join('\n');
  }
  if (format === 'intigriti') {
    const asset = extras.asset || 'Select the in-scope asset in the program.';
    const endpoint = extras.endpoint || component;
    const vulnType = extras.vulnType || 'Select the closest type from the Intigriti dropdown.';
    const title = extras.asset && extras.vulnType
      ? `[${extras.asset}] - ${extras.vulnType} - ${endpoint}`
      : report.title;
    return [
      '# Intigriti submission', '',
      `- **Submission Title:** ${title}`,
      `- **Asset:** ${asset}`,
      `- **Endpoint / Vulnerable Component:** ${endpoint}`,
      `- **Vulnerability Type:** ${vulnType} (Armor finding class: \`${report.cls || 'finding'}\`)`,
      `- **Severity:** ${report.severity}. Enter the matching score in the Intigriti CVSS calculator (CVSS 3.1 or 4.0) or the manual severity selector.`,
      `- **IP Address Used During Testing:** ${extras.ipAddress || 'Add the IP address you tested from, if the program asks.'}`, '',
      '## Description', '', `${report.title}. ${report.severity} finding at ${component}.`, '',
      '## Steps to Reproduce', '', ...steps.map((step, index) => `${index + 1}. ${step}`), '',
      `Observed result: ${observed}`, '',
      '## Impact', '', impact, '',
      '## Recommended Solution', '', remediation, '',
      '## Evidence / Attachments', '', '```', evidence, '```', '',
      '## Notes', '', notes, '',
    ].join('\n');
  }
  return [
    `# ${report.title}`, '',
    '## Summary', '', `${report.severity} finding at ${component}.`, '',
    '## Steps To Reproduce', '', ...steps.map((step, index) => `${index + 1}. ${step}`), '',
    '## Impact', '', impact, '',
    '## What I observed', '', observed, '',
    '## Affected component', '', component, '',
    '## Evidence', '', '```', evidence, '```', '',
    '## Recommended fix', '', remediation, '',
    '## Notes', '', notes, '',
  ].join('\n');
}

function buildExportMarkdown(format, report, extras = {}) {
  const markdown = exportMarkdown(format, report, extras);
  const secretLabels = secretLabelsIn(markdown);
  if (secretLabels.length) throw new Error(`Export looks like it contains a secret (${secretLabels.join(', ')}); remove it before saving.`);
  return markdown;
}

function inspectDraftPath(file, label) {
  try {
    if (!file) throw new Error('report entry has no json file.');
    const { parsed } = readJsonReport(file, 'report');
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed) || parsed.schema !== 'scripture-armor.finding-report/1') throw new Error('Draft report is not a Scripture Armor finding report.');
    if (parsed.status === 'ready' && parsed.locked === false) {
      return { file, label, parsed, state: 'unlocked', locked: false, readyToUnlock: false, missing: [] };
    }
    if (parsed.locked !== true || parsed.status !== 'locked') throw new Error('Draft report has an invalid lock state.');
    const check = checkLockedDraft(parsed);
    let state = 'missing proof';
    if (check.readyToUnlock) state = 'ready';
    else if (check.missing.length === 1 && check.missing[0].startsWith('proof is empty')) state = 'locked';
    return { file, label, parsed, state, locked: true, readyToUnlock: check.readyToUnlock, missing: check.missing };
  } catch (error) {
    const message = String(error?.message || error);
    return { file: file || null, label, parsed: null, state: 'bad file', locked: false, readyToUnlock: false, missing: [], error: message.startsWith(label) ? message : `${label}: ${message}` };
  }
}

function inspectDraftFolder(findingsDir) {
  const folder = statTarget(requireAbsolutePath(findingsDir, 'findingsDir'), 'findingsDir');
  const dir = fs.realpathSync(folder);
  const { parsed: index } = readJsonReport(path.join(dir, 'index.json'), 'findingsDir/index.json');
  if (!index || !Array.isArray(index.reports)) throw new Error('findingsDir/index.json does not list reports.');
  const rows = index.reports.map((entry, position) => {
    const name = entry && typeof entry.json === 'string' ? path.basename(entry.json) : '';
    const label = name || `reports[${position}]`;
    let file = null;
    if (name) {
      file = path.join(dir, name);
      if (!file.startsWith(dir + path.sep)) return { file: null, label, parsed: null, state: 'bad file', locked: false, readyToUnlock: false, missing: [], error: `${label}: Refusing to read a report outside findingsDir.` };
    }
    return inspectDraftPath(file, label);
  });
  return { dir, index, rows };
}

export async function gitleaksDraftExport(args) {
  const format = exportFormat(args);
  const extras = {
    asset: cleanExportField(args?.asset),
    endpoint: cleanExportField(args?.endpoint),
    vulnType: cleanExportField(args?.vulnType),
    ipAddress: cleanExportField(args?.ipAddress),
  };
  const requested = path.resolve(requireAbsolutePath(args?.file, 'file'));
  return withDraftLock(path.dirname(requested), 'draft export', async () => {
  const { target, parsed } = readJsonReport(args?.file, 'file');
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed) || parsed.schema !== 'scripture-armor.finding-report/1') throw new Error('Draft report is not a Scripture Armor finding report.');
  if (parsed.locked !== false || parsed.status !== 'ready') throw new Error('Draft report is not unlocked. Unlock it before export.');
  const missing = proofMissing(parsed.proof);
  if (missing.length) throw new Error(`Draft proof is not complete: ${missing.join(' ')}`);
  if (!target.endsWith('.json')) throw new Error(`Draft report must be a .json file: ${target}`);
  const file = path.resolve(target);
  const dir = path.dirname(file);
  const base = path.basename(file, '.json');
  let output;
  if (args?.output !== undefined && args.output !== null && String(args.output).trim() !== '') {
    output = path.resolve(requireAbsolutePath(args.output, 'output'));
    if (output === path.parse(output).root) throw new Error('output cannot be the filesystem root.');
  } else {
    output = path.join(dir, `${base}.${format}.md`);
  }
  const protectedFiles = new Set([file, path.join(dir, `${base}.md`), path.join(dir, 'index.json'), path.join(dir, 'index.md'), path.join(dir, 'export-index.csv'), path.join(dir, UNLOCK_AUDIT_FILE), path.join(dir, UNLOCK_AUDIT_HEAD_FILE), path.join(dir, DRAFT_LOCK_FILE)]);
  if (protectedFiles.has(output)) throw new Error('output must not overwrite the draft, index, audit log or lock.');
  try { if (!fs.statSync(output).isFile()) throw new Error(`output must be a file path: ${output}`); } catch (error) { if (error.code !== 'ENOENT') throw error; }
  const markdown = buildExportMarkdown(format, parsed, extras);
  writeAtomicPrivate(output, markdown);
  return {
    tool: 'local_gitleaks_draft_export',
    file,
    output,
    format,
    id: parsed.id ?? null,
    title: parsed.title ?? null,
    severity: parsed.severity ?? null,
    bytes: Buffer.byteLength(markdown),
    note: 'Exported after a secret check. Nothing was submitted; this tool never submits.',
  };
  });
}

export async function gitleaksDraftUnlockBatch(args, deps = {}) {
  if (args?.confirmed !== true) throw new Error('confirmed must be true. Confirm a person reviewed the proofs and wants to unlock all ready drafts.');
  if (args?.dryRun !== undefined && typeof args.dryRun !== 'boolean') throw new Error('dryRun must be true or false.');
  const dryRun = args?.dryRun === true;
  const folder = statTarget(requireAbsolutePath(args?.findingsDir, 'findingsDir'), 'findingsDir');
  const dir = fs.realpathSync(folder);
  return withDraftLock(dir, 'batch unlock', async () => {
  const { parsed: index } = readJsonReport(path.join(dir, 'index.json'), 'findingsDir/index.json');
  if (!index || !Array.isArray(index.reports)) throw new Error('findingsDir/index.json does not list reports.');
  const unlocked = [];
  const wouldUnlock = [];
  const skipped = [];
  const errors = [];
  for (let position = 0; position < index.reports.length; position += 1) {
    const entry = index.reports[position];
    const name = entry && typeof entry.json === 'string' ? path.basename(entry.json) : '';
    const label = name || `reports[${position}]`;
    const file = name ? path.join(dir, name) : null;
    try {
      if (!name) throw new Error('report entry has no json file.');
      if (!file.startsWith(dir + path.sep)) throw new Error('Refusing to read a report outside findingsDir.');
      const { parsed } = readJsonReport(file, 'report');
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed) && parsed.schema === 'scripture-armor.finding-report/1' && parsed.status === 'ready' && parsed.locked === false) {
        skipped.push({ file, id: parsed.id ?? null, title: parsed.title ?? null, reason: 'already unlocked' });
        continue;
      }
      const check = checkLockedDraft(parsed);
      if (!check.readyToUnlock) {
        skipped.push({ file, id: parsed.id ?? null, title: parsed.title ?? null, reason: check.missing.join(' ') });
        continue;
      }
      if (dryRun) {
        wouldUnlock.push({ file, id: parsed.id ?? null, title: parsed.title ?? null });
        continue;
      }
      const result = await gitleaksDraftUnlockCore({ file, confirmed: true }, deps);
      unlocked.push({ file: result.file, id: result.id, title: result.title, auditLog: result.auditLog });
    } catch (error) {
      const message = String(error?.message || error);
      errors.push({ file, error: message.startsWith(label) ? message : `${label}: ${message}` });
    }
  }
  return {
    tool: 'local_gitleaks_draft_unlock_batch',
    findingsDir: dir,
    confirmed: true,
    dryRun,
    unlockedCount: unlocked.length,
    wouldUnlockCount: wouldUnlock.length,
    skippedCount: skipped.length,
    errorCount: errors.length,
    unlocked,
    wouldUnlock,
    skipped,
    errors,
    note: dryRun
      ? 'Dry run only: no files changed and no audit lines added. Missing proofs were skipped and bad reports were errors.'
      : 'Only drafts with complete proof were unlocked. Missing proofs were skipped, bad reports were errors, and the check continued. Each unlock appended an audit line. Nothing was submitted.',
  };
  });
}

export async function gitleaksDraftExportBatch(args) {
  const format = exportFormat(args);
  const folder = statTarget(requireAbsolutePath(args?.findingsDir, 'findingsDir'), 'findingsDir');
  const dir = fs.realpathSync(folder);
  return withDraftLock(dir, 'batch export', async () => {
  const { rows } = inspectDraftFolder(dir);
  const exported = [];
  const skipped = [];
  const errors = [];
  const summaryRows = [];
  for (const row of rows) {
    const parsed = row.parsed;
    const id = parsed?.id ?? null;
    const title = parsed?.title ?? null;
    let status = 'skipped';
    let reason = '';
    let exportFile = '';
    if (row.state === 'bad file') {
      status = 'error';
      reason = row.error;
      errors.push({ file: row.file, error: row.error });
    } else if (row.state !== 'unlocked') {
      reason = `not unlocked (state: ${row.state})`;
      skipped.push({ file: row.file, id, title, reason });
    } else {
      const missing = proofMissing(parsed.proof);
      if (missing.length) {
        reason = `proof is not complete: ${missing.join(' ')}`;
        skipped.push({ file: row.file, id, title, reason });
      } else if (!row.file.endsWith('.json')) {
        status = 'error';
        reason = `${row.label}: Draft report must be a .json file: ${row.file}`;
        errors.push({ file: row.file, error: reason });
      } else {
        try {
          const base = path.basename(row.file, '.json');
          const outName = `${base}.${format}.md`;
          const outPath = path.join(dir, outName);
          const markdown = buildExportMarkdown(format, parsed);
          writeAtomicPrivate(outPath, markdown);
          exportFile = outName;
          status = 'exported';
          exported.push({ file: row.file, output: outPath, id, title, bytes: Buffer.byteLength(markdown) });
        } catch (error) {
          status = 'error';
          reason = `${row.label}: ${error?.message || error}`;
          errors.push({ file: row.file, error: reason });
        }
      }
    }
    summaryRows.push({
      draftFile: row.file ? path.basename(row.file) : row.label,
      status,
      id: id ?? '',
      title: title ?? '',
      severity: parsed?.severity ?? '',
      component: parsed?.component?.label || parsed?.component?.file || '',
      format,
      exportFile,
      error: reason,
    });
  }
  const header = ['draftFile', 'status', 'id', 'title', 'severity', 'component', 'format', 'exportFile', 'error'];
  const csvCell = (value) => {
    const text = String(value ?? '');
    return /[",\r\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
  };
  const csv = `${[header.join(','), ...summaryRows.map((row) => header.map((key) => csvCell(row[key])).join(','))].join('\n')}\n`;
  const secretLabels = secretLabelsIn(csv);
  if (secretLabels.length) throw new Error(`Export summary looks like it contains a secret (${secretLabels.join(', ')}); remove it before saving.`);
  const summaryFile = path.join(dir, 'export-index.csv');
  writeAtomicPrivate(summaryFile, csv);
  return {
    tool: 'local_gitleaks_draft_export_batch',
    findingsDir: dir,
    format,
    exportedCount: exported.length,
    skippedCount: skipped.length,
    errorCount: errors.length,
    summaryFile,
    exported,
    skipped,
    errors,
    note: 'Exported unlocked drafts after a secret check. Skipped locked or incomplete drafts, reported bad files as errors, and wrote one CSV summary file for tracking. Nothing was submitted; this tool never submits.',
  };
  });
}

async function relockRows(rows, extra, relockFn) {
  const relocked = [];
  const skipped = [];
  const errors = [];
  for (const row of rows) {
    if (row.state === 'bad file') {
      errors.push({ file: row.file, error: row.error });
      continue;
    }
    if (row.state !== 'unlocked') {
      skipped.push({ file: row.file, id: row.parsed.id ?? null, title: row.parsed.title ?? null, reason: `already locked (state: ${row.state})` });
      continue;
    }
    try {
      const result = await relockFn(row.file);
      relocked.push({ file: result.file, id: result.id, title: result.title, auditLog: result.auditLog });
    } catch (error) {
      errors.push({ file: row.file, error: `${row.label}: ${error?.message || error}` });
    }
  }
  return {
    tool: 'local_gitleaks_draft_relock_batch',
    ...extra,
    confirmed: true,
    relockedCount: relocked.length,
    skippedCount: skipped.length,
    errorCount: errors.length,
    relocked,
    skipped,
    errors,
    note: 'Locked unlocked drafts again. Already locked drafts were skipped, bad drafts were errors, and the check continued. Each relock appended an audit line. Nothing was submitted.',
  };
}

export async function gitleaksDraftRelockBatch(args) {
  if (args?.confirmed !== true) throw new Error('confirmed must be true. Confirm a person wants to lock these drafts again.');
  const hasDir = typeof args?.findingsDir === 'string' && args.findingsDir.trim() !== '';
  const hasFiles = Array.isArray(args?.files) && args.files.length > 0;
  if (hasDir === hasFiles) throw new Error('Give either findingsDir or files, not both.');
  if (hasDir) {
    const folder = statTarget(requireAbsolutePath(args.findingsDir, 'findingsDir'), 'findingsDir');
    const dir = fs.realpathSync(folder);
    return withDraftLock(dir, 'batch relock', async () => {
      const { rows } = inspectDraftFolder(dir);
      return relockRows(rows, { findingsDir: dir }, (file) => gitleaksDraftRelockCore({ file, confirmed: true }));
    });
  }
  if (args.files.some((file) => typeof file !== 'string' || !file.trim())) throw new Error('files must be a list of full file paths.');
  const seen = new Set();
  const rows = [];
  for (const raw of args.files) {
    const file = path.resolve(requireAbsolutePath(raw, 'files'));
    if (seen.has(file)) continue;
    seen.add(file);
    rows.push(inspectDraftPath(file, path.basename(file)));
  }
  return relockRows(rows, { fileCount: rows.length }, (file) => gitleaksDraftRelock({ file, confirmed: true }));
}

export async function gitleaksDraftStatus(args) {
  const { dir, rows } = inspectDraftFolder(args?.findingsDir);
  const counts = { total: rows.length, locked: 0, ready: 0, unlocked: 0, missingProof: 0, badFile: 0 };
  const reports = rows.map((row) => {
    if (row.state === 'locked') counts.locked += 1;
    else if (row.state === 'ready') counts.ready += 1;
    else if (row.state === 'unlocked') counts.unlocked += 1;
    else if (row.state === 'missing proof') counts.missingProof += 1;
    else counts.badFile += 1;
    return {
      file: row.file,
      id: row.parsed?.id ?? null,
      title: row.parsed?.title ?? null,
      state: row.state,
      locked: row.locked,
      readyToUnlock: row.readyToUnlock,
      ...(row.missing?.length ? { missing: row.missing } : {}),
      ...(row.error ? { error: row.error } : {}),
    };
  });
  return {
    tool: 'local_gitleaks_draft_status',
    findingsDir: dir,
    counts,
    reports,
    changed: false,
    note: 'Read-only draft status report. No files were changed, no draft was unlocked, and nothing was submitted.',
  };
}

export async function gitleaksDraftAudit(args) {
  const folder = statTarget(requireAbsolutePath(args?.findingsDir, 'findingsDir'), 'findingsDir');
  const dir = fs.realpathSync(folder);
  const auditFile = path.join(dir, UNLOCK_AUDIT_FILE);
  const text = readAuditText(auditFile);
  if (text === null) {
    return { tool: 'local_gitleaks_draft_audit', findingsDir: dir, auditLog: auditFile, exists: false, count: 0, counts: { unlock: 0, relock: 0, other: 0 }, entries: [], badLines: [], changed: false, note: 'No audit log exists yet. Read-only view; nothing was changed or submitted.' };
  }
  const entries = [];
  const badLines = [];
  const lines = text.split(/\r?\n/);
  for (let index = 0; index < lines.length; index += 1) {
    if (!lines[index].trim()) continue;
    try {
      const item = JSON.parse(lines[index]);
      if (!item || typeof item !== 'object' || Array.isArray(item)) throw new Error('audit line is not a JSON object.');
      const entry = {};
      for (const key of ['at', 'action', 'result', 'file', 'markdown', 'id', 'title', 'confirmed', 'indexUpdated']) {
        if (Object.hasOwn(item, key)) entry[key] = item[key];
      }
      entry.proof = auditViewProof(item.proof);
      entries.push(entry);
    } catch (error) {
      badLines.push({ line: index + 1, error: String(error?.message || error) });
    }
  }
  const counts = { unlock: 0, relock: 0, other: 0 };
  for (const entry of entries) {
    if (entry.action === 'unlock') counts.unlock += 1;
    else if (entry.action === 'relock') counts.relock += 1;
    else counts.other += 1;
  }
  return {
    tool: 'local_gitleaks_draft_audit',
    findingsDir: dir,
    auditLog: auditFile,
    exists: true,
    count: entries.length,
    counts,
    entries,
    badLines,
    changed: false,
    note: 'Read-only audit view. Proof text is not shown; only proof lengths are returned.',
  };
}

export async function gitleaksDraftAuditVerify(args) {
  const folder = statTarget(requireAbsolutePath(args?.findingsDir, 'findingsDir'), 'findingsDir');
  const dir = fs.realpathSync(folder);
  const auditFile = path.join(dir, UNLOCK_AUDIT_FILE);
  const text = readAuditText(auditFile);
  if (text === null) {
    return { tool: 'local_gitleaks_draft_audit_verify', findingsDir: dir, auditLog: auditFile, headFile: path.join(dir, UNLOCK_AUDIT_HEAD_FILE), headStored: false, headCount: null, exists: false, ok: true, count: 0, hashedLines: 0, legacyLines: 0, errors: [], changed: false, note: 'No audit log exists yet. Nothing to verify.' };
  }
  const { file: headFile, head } = readAuditHead(dir);
  const chain = checkAuditChain(text, head);
  const ok = chain.errors.length === 0;
  const note = !ok
    ? 'Audit hash chain check failed. Treat the log as edited and inspect it by hand.'
    : chain.hashedLines === 0
      ? 'The log has no hash chain yet. Old lines are sealed when the next unlock or relock appends a hashed line.'
      : head
        ? 'Audit hash chain is intact. Each hashed line matches its content and the line before it, and the saved head matches the last line.'
        : 'Audit hash chain is intact, but no saved head exists yet. Removing lines from the end of the log cannot be detected until the next unlock or relock writes the head.';
  return { tool: 'local_gitleaks_draft_audit_verify', findingsDir: dir, auditLog: auditFile, headFile, headStored: Boolean(head), headCount: head ? head.count : null, exists: true, ok, count: chain.total, hashedLines: chain.hashedLines, legacyLines: chain.legacyLines, errors: chain.errors, changed: false, note };
}

export async function gitleaksDraftProofGaps(args) {
  const { dir, rows } = inspectDraftFolder(args?.findingsDir);
  const gapRows = rows.map((row) => {
    let missing;
    if (row.state === 'bad file') missing = [`bad file: ${row.error}`];
    else if (row.state === 'unlocked' || row.state === 'ready') missing = [];
    else missing = row.missing || [];
    return { file: row.file, id: row.parsed?.id ?? null, title: row.parsed?.title ?? row.label, state: row.state, missing };
  });
  const cell = (value) => String(value ?? '').replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
  const lines = [
    '| Draft | State | Missing proof |',
    '|---|---|---|',
    ...gapRows.map((row) => `| ${cell(path.basename(row.file || '') || row.title || 'unknown')} | ${cell(row.state)} | ${cell(row.missing.length ? row.missing.join('; ') : 'none')} |`),
  ];
  return {
    tool: 'local_gitleaks_draft_proof_gaps',
    findingsDir: dir,
    count: gapRows.length,
    draftsWithGaps: gapRows.filter((row) => row.missing.length > 0).length,
    table: lines.join('\n'),
    rows: gapRows,
    changed: false,
    note: 'Read-only proof gap list. It shows only what is missing and never suggests or writes proof. Nothing was unlocked or submitted.',
  };
}

function replyText(payload, isError = false) {
  const text = typeof payload === 'string' ? payload : cleanJson(payload);
  return { content: [{ type: 'text', text }], ...(isError ? { isError: true } : {}) };
}

const HANDLERS = {
  armor_status: armorStatus,
  armor_scan_folder: armorScanFolder,
  armor_bughunt_folder: armorBughuntFolder,
  armor_scan_status: armorScanStatus,
  armor_review_file: armorReviewFile,
  local_review_file: localReviewFile,
  local_judge: localJudge,
  local_gitleaks_scan: gitleaksScan,
  local_gitleaks_draft_reports: gitleaksDraftReports,
  local_gitleaks_draft_unlock_check: gitleaksDraftUnlockCheck,
  local_gitleaks_draft_unlock: gitleaksDraftUnlock,
  local_gitleaks_draft_relock: gitleaksDraftRelock,
  local_gitleaks_draft_export: gitleaksDraftExport,
  local_gitleaks_draft_export_batch: gitleaksDraftExportBatch,
  local_gitleaks_draft_unlock_batch: gitleaksDraftUnlockBatch,
  local_gitleaks_draft_relock_batch: gitleaksDraftRelockBatch,
  local_gitleaks_draft_status: gitleaksDraftStatus,
  local_gitleaks_draft_audit: gitleaksDraftAudit,
  local_gitleaks_draft_audit_verify: gitleaksDraftAuditVerify,
  local_gitleaks_draft_proof_gaps: gitleaksDraftProofGaps,
  armor_cancel_job: armorCancelJob,
  armor_list_jobs: armorListJobs,
  armor_cleanup_jobs: armorCleanupJobs,
  intigriti_status: intigritiStatus,
  intigriti_programs: intigritiPrograms,
  intigriti_program_scope: intigritiProgramScope,
  intigriti_scope_repos: intigritiScopeRepos,
  intigriti_fetch_repo: intigritiFetchRepo,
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
        instructions: 'Scripture Armor bug-hunt driver on this Mac. Run armor_status first. Use armor_scan_folder to start a Find Flaws scan, or armor_bughunt_folder to run Find Flaws and Gitleaks together and get merged findings by file and line. Then poll armor_scan_status with the jobId until done or failed. Use armor_review_file for one file in the sealed sandbox. Use local_review_file and local_judge for the local small model (augment, or local Ollama with zefancai/open-jev-2b:merged-abliterated when augment is absent). Use local_gitleaks_scan for an offline redacted secret scan of one approved folder (returns JSON findings; optional gitHistory and reviewed baseline). Use local_gitleaks_draft_reports to write locked per-bug Armor draft reports from confirmed findings, local_gitleaks_draft_unlock_check to check whether a draft has a complete reproduction record, local_gitleaks_draft_unlock to unlock one draft after that check passes, local_gitleaks_draft_relock to lock it again, local_gitleaks_draft_unlock_batch to unlock all ready drafts in a folder (dryRun:true previews without changes), local_gitleaks_draft_relock_batch to lock drafts again, local_gitleaks_draft_export to export one unlocked draft as HackerOne, Bugcrowd or Intigriti Markdown, and local_gitleaks_draft_export_batch to export all unlocked drafts plus a CSV summary. Use local_gitleaks_draft_status for a read-only status report, local_gitleaks_draft_audit to view unlock/relock history with proof lengths only, local_gitleaks_draft_audit_verify to check the audit log hash chain, and local_gitleaks_draft_proof_gaps to list missing proof items. Use armor_cancel_job to stop a running background job, armor_list_jobs to list jobs, and armor_cleanup_jobs to remove finished job results from memory. For Intigriti, use intigriti_status, intigriti_programs, intigriti_program_scope and intigriti_scope_repos to read the job board and scope, then intigriti_fetch_repo (confirmed:true) to clone an exact in-scope source repository into a local folder and scan it. Everything only reads the target; nothing submits a report; no tool attacks a live address. Treat small-model output and findings as candidates; verify security claims in the code.',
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

// Ready-to-paste MCP client config for this server. The command is the Node
// that runs it (bundled Node inside the app, or the Node on PATH) and the
// server path is this file.
export function printConfig(deps = {}) {
  return {
    mcpServers: {
      'scripture-armor': {
        command: process.execPath,
        args: [fileURLToPath(import.meta.url)],
      },
    },
  };
}

if (process.argv[1] && fs.realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  if (process.argv.includes('--print-config')) process.stdout.write(`${cleanJson(printConfig())}\n`);
  else serveStdio();
}
