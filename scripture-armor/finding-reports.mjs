#!/usr/bin/env node
// Per-finding bug reports for bounty platforms that pay one bug at a time.
// Each distinct finding becomes one standalone Markdown file and one JSON
// file. Existing scan summaries stay unchanged. Verification steps are
// scan-only: read the recorded evidence, or re-run Scripture Armor's
// read-only static scan. Nothing here writes exploits, payloads, or
// instructions that change a target.
//
// Attribution: Hoid Dismas / Ronin Inc.

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const FINDING_REPORT_SCHEMA = 'scripture-armor.finding-report/1';
export const FINDING_INDEX_SCHEMA = 'scripture-armor.finding-index/1';

export const FINDING_SOURCES = Object.freeze({
  ghidra: 'ghidra-static-decompile',
  seatbelt: 'seatbelt-confinement',
  probe: 'static-security-probe',
  codeScanner: 'hardware-software-firmware-code-scanner',
});

const SEVERITIES = Object.freeze(['Critical', 'High', 'Medium', 'Low', 'Info']);
const SKIP_RULES = new Set([
  'source-lane-notice',
  'dependency-inventory',
  'library-identification-status',
  'file-executed-in-sandbox',
]);

const REMEDIATION = Object.freeze({
  'sql-injection': 'Pass every outside value as a bound query parameter. Never join request text into a SQL string.',
  'command-injection': 'Call the program with an argument list. Never build a shell command from outside text.',
  'code-execution': 'Stop evaluating outside text as code. Parse data with a safe reader instead.',
  'src-eval-call': 'Stop evaluating outside text as code. Parse data with a safe reader instead.',
  'src-py-eval-exec': 'Stop evaluating outside text as code. Parse data with a safe reader instead.',
  'path-traversal': 'Resolve the path, then refuse anything that leaves the intended folder.',
  xss: 'Write values as text, not as page markup. Encode every untrusted value for the place it is shown.',
  'hardcoded-secret': 'Remove the secret from the code and its history, rotate it, and load the new value from a secret store.',
  'sink-reachability': 'Keep untrusted input away from this sink. Use a bounded, argument-list API and check every value before the call.',
  'unbounded-copy-call': 'Replace the unbounded copy with a length-checked write, and size the destination from the source length.',
  'dangerous-import': 'Drop the unused capability, or gate the call behind a strict allow-list and a least-privilege process.',
  'run-memory-fault': 'Check every pointer and index before use. Rebuild with a memory checker and repair the fault it names.',
  'run-memory-damage': 'Repair the out-of-bounds or use-after-free write. Rebuild with a memory checker and re-scan the same binary.',
  'run-prints-secret': 'Stop writing the secret to output or logs, and rotate the exposed value.',
  'run-library-from-anywhere': 'Load the library from a fixed path inside the application bundle.',
  'run-file-anyone-can-change': 'Create the file so only its owner can write it.',
  'run-key-anyone-can-read': 'Create the key file so only its owner can read it (mode 600).',
  'run-file-runs-as-owner': 'Remove the set-user or set-group bit from the file the program leaves behind.',
  'hardware.debug-jtag-exposed': 'Disable the debug interface in production hardware, or lock it behind authenticated access.',
  'firmware.unsigned-updates-allowed': 'Require a signed firmware image and refuse unsigned or rolled-back updates.',
});
const REA_CAPABILITY_FIX = Object.freeze({
  network: 'Remove the unused network call, or allow only the destinations the program needs and deny every other host.',
  files: 'Stop reading credential stores and private files unless the owner asked for that access. Keep secrets outside the program.',
  exec: 'Stop starting other programs from this code, or allow only a fixed, reviewed command list.',
});

const FORBIDDEN_VERIFY = /\b(?:exploit|payload|weaponi[sz]e|shellcode|metasploit|poc script|attack the|modify the target|write to the target|inject a|run this command against)\b/i;
const FORBIDDEN_BRAND = new RegExp(['Oro', 'Solu'].join(''), 'i');

const clip = (s, n = 800) => {
  const t = String(s ?? '');
  return t.length > n ? `${t.slice(0, n - 1)}…` : t;
};

export function normalizeSeverity(value) {
  const s = String(value || '').trim().toLowerCase();
  if (s === 'critical') return 'Critical';
  if (s === 'high') return 'High';
  if (s === 'medium' || s === 'moderate') return 'Medium';
  if (s === 'low') return 'Low';
  return 'Info';
}

export function slugify(title) {
  const slug = String(title || 'finding')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48);
  return slug || 'finding';
}

export function safeReportBasename(id, title) {
  const safeId = String(id || '').toLowerCase().replace(/[^a-z0-9-]/g, '').slice(0, 40) || 'sa-unknown';
  return `${safeId}-${slugify(title)}`;
}

function hashId(key) {
  return `sa-${crypto.createHash('sha256').update(key).digest('hex').slice(0, 16)}`;
}

function parseLocation(location) {
  const text = String(location || '');
  const fileLine = /^(.*?):(\d+)$/.exec(text);
  const addr = /@\s*(0x[0-9a-fA-F]+|\d+)/.exec(text);
  const fn = /(?:function:\s*|^\s*)([A-Za-z_][\w.]*)\s*->/.exec(text) || /function:\s*(\S+)/.exec(text);
  return {
    file: fileLine ? fileLine[1] : (text && !text.startsWith('import:') && !text.startsWith('string @') && !text.startsWith('function:') && text !== '(whole file)' && text !== '(source)' ? text.split(' -> ')[0] : null),
    line: fileLine ? Number(fileLine[2]) : null,
    address: addr ? addr[1] : null,
    function: fn ? fn[1] : null,
    raw: text || null,
  };
}

function componentOf(raw, ctx) {
  const loc = parseLocation(raw.location || (raw.file ? `${raw.file}${raw.line ? `:${raw.line}` : ''}` : ''));
  const file = raw.file || loc.file || ctx.target || null;
  const line = raw.line ?? loc.line ?? null;
  const address = raw.address || loc.address || raw.sink?.addr || null;
  const fn = raw.function || raw.symbol || loc.function || null;
  const module = raw.stage || raw.module || ctx.module || null;
  const binary = ctx.binary || (ctx.targetClass === 'binary' ? ctx.target : null) || null;
  const parts = [
    binary && `binary ${binary}`,
    file && `file ${file}`,
    line != null && line !== '' && `line ${line}`,
    address && `address ${address}`,
    fn && `function ${fn}`,
    module && `module ${module}`,
    loc.raw && /->/.test(loc.raw) && `location ${loc.raw}`,
  ].filter(Boolean);
  return {
    binary: binary || null,
    file: file || null,
    line: line == null || line === '' ? null : Number(line) || line,
    address: address || null,
    function: fn || null,
    module: module || null,
    label: parts.join(', ') || (loc.raw || ctx.target || 'unspecified component'),
  };
}

function classOf(raw) {
  return String(raw.cls || raw.rule || raw.ruleId || raw.kind || 'finding');
}

function titleOf(raw, component) {
  const kind = classOf(raw).replace(/[-_.]/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase());
  const where = component.file || component.binary || component.function || component.module || 'target';
  const at = component.line != null ? `:${component.line}` : component.address ? ` @ ${component.address}` : '';
  const given = raw.title && String(raw.title).trim();
  const base = given || `${kind} in ${path.basename(String(where))}${at}`;
  return clip(base, 140);
}

function evidenceOf(raw, source) {
  const excerpt = raw.excerpt || raw.code || raw.decompiled || null;
  const chain = [];
  if (raw.via) chain.push(`via ${typeof raw.via === 'string' ? raw.via : JSON.stringify(raw.via)}`);
  if (raw.sink) chain.push(`sink ${raw.sink.file || ''}${raw.sink.line ? `:${raw.sink.line}` : ''}${raw.sink.addr ? ` @ ${raw.sink.addr}` : ''}`.trim());
  if (raw.location && /->/.test(raw.location)) chain.push(raw.location);
  const observation = raw.detail || raw.why || raw.evidence || raw.detailText || '';
  let kind = 'static-probe-output';
  if (source === FINDING_SOURCES.ghidra) kind = excerpt ? 'decompiled-c-excerpt' : 'callsite-sink-chain';
  else if (source === FINDING_SOURCES.seatbelt) kind = 'confinement-observation';
  else if (excerpt) kind = 'code-snippet';
  else if (chain.length) kind = 'callsite-sink-chain';
  const text = [
    excerpt ? clip(excerpt, 1200) : null,
    chain.length ? chain.join(' | ') : null,
    observation ? clip(observation, 1200) : null,
  ].filter(Boolean).join('\n');
  return { kind, text: text || 'The scan recorded this finding without a longer excerpt. Re-read the named component in the static listing.' };
}

function remediationOf(raw) {
  const given = raw.fix || raw.remediation || raw.recommendedFix;
  const text = given && String(given).trim();
  if (text && REA_CAPABILITY_FIX[text]) return REA_CAPABILITY_FIX[text];
  if (text && text.length > 12) return clip(text, 800);
  const key = classOf(raw);
  return REMEDIATION[key] || (text ? `Repair the ${text} capability at the named component, then re-run Scripture Armor's read-only static scan and confirm this finding is gone.` : `Repair the ${key.replace(/[-_.]/g, ' ')} at the named component, then re-run Scripture Armor's read-only static scan and confirm this finding is gone.`);
}

function verificationOf(component, source) {
  const reader = source === FINDING_SOURCES.ghidra
    ? 'Open the Ghidra decompile listing for the named function or address. Read the recorded C excerpt. Do not run the binary.'
    : source === FINDING_SOURCES.seatbelt
      ? 'Read the saved confinement record for this review. Confirm the observation text matches the finding. Do not start the file again outside Scripture Armor.'
      : 'Open the named file as read-only text. Go to the recorded line or symbol. Do not run, patch, or upload the file.';
  return {
    mode: 'scan-only',
    steps: [
      reader,
      'Confirm the affected component matches the location recorded in this report.',
      'Compare the static evidence in this report with the bytes or listing on disk. Change nothing.',
      'Re-run Scripture Armor\'s read-only static scan on the same input and confirm this finding ID is reported again.',
    ],
  };
}

export function assertScanOnlyVerification(steps) {
  const list = Array.isArray(steps) ? steps : [];
  if (list.length < 2) throw new Error('Verification needs at least two scan-only steps.');
  for (const step of list) {
    const text = String(step);
    if (FORBIDDEN_VERIFY.test(text)) throw new Error(`Verification step is not scan-only: ${text}`);
    if (FORBIDDEN_BRAND.test(text)) throw new Error('Verification step contains a forbidden brand reference.');
  }
  return true;
}

function sourceOf(raw, ctx) {
  if (raw.source && Object.values(FINDING_SOURCES).includes(raw.source)) return raw.source;
  if (ctx.source) return ctx.source;
  if (raw.stage && ['hardware', 'firmware', 'software'].includes(raw.stage)) return FINDING_SOURCES.codeScanner;
  if (raw.cls && (raw.file || raw.tools)) return FINDING_SOURCES.codeScanner;
  if (raw.basis === 'executed' || raw.sandbox || ctx.sandbox) return FINDING_SOURCES.seatbelt;
  if (ctx.engine === 'ghidra-headless' || raw.basis === 'path-heuristic' || raw.excerpt && ctx.targetClass === 'binary') return FINDING_SOURCES.ghidra;
  return FINDING_SOURCES.probe;
}

function dedupeKey(item) {
  const c = item.component;
  return [item.cls, c.file || '', c.line ?? '', c.address || '', c.function || '', c.binary || '', item.location || '', item.detailKey].join('|');
}

function normalizeOne(raw, ctx) {
  if (!raw || typeof raw !== 'object') return null;
  const rule = classOf(raw);
  if (SKIP_RULES.has(rule)) return null;
  const source = sourceOf(raw, ctx);
  const component = componentOf(raw, ctx);
  const title = titleOf(raw, component);
  const evidence = evidenceOf(raw, source);
  const item = {
    cls: rule,
    source,
    title,
    severity: normalizeSeverity(raw.severity),
    component,
    evidence,
    remediation: remediationOf(raw),
    location: String(raw.location || (raw.sink ? `${raw.sink.file || ''}:${raw.sink.line || ''}` : '') || ''),
    detailKey: clip(raw.detail || raw.why || raw.evidence || raw.excerpt || '', 80),
    foundBy: [...new Set([...(raw.foundBy || []), ...(raw.tools || []), raw.tool].filter(Boolean))],
  };
  item.id = hashId(dedupeKey(item));
  item.verification = verificationOf(component, source);
  assertScanOnlyVerification(item.verification.steps);
  return item;
}

function pushAll(out, list, ctx) {
  for (const raw of list || []) {
    const item = normalizeOne(raw, ctx);
    if (item) out.push(item);
  }
}

export function collectFindings(input, extra = {}) {
  const out = [];
  if (!input) return out;
  if (Array.isArray(input)) {
    pushAll(out, input, extra);
    return dedupeFindings(out);
  }
  const ctx = { ...extra };

  if (input.format === 'scripture-armor-scan/1' || input.engine) {
    ctx.engine = input.engine?.name || ctx.engine;
    ctx.targetClass = input.target_class || ctx.targetClass;
    ctx.target = extra.target || ctx.target;
    ctx.binary = input.target_class === 'binary' ? (extra.target || extra.binary || ctx.binary) : ctx.binary;
    ctx.source = input.engine?.name === 'ghidra-headless' ? FINDING_SOURCES.ghidra : FINDING_SOURCES.probe;
    pushAll(out, input.findings, ctx);
  }

  if (input.schema === 'scripture-armor.code-scan/1') {
    ctx.source = FINDING_SOURCES.codeScanner;
    ctx.target = input.target?.label || ctx.target;
    ctx.module = input.target?.kind || 'code-scan';
    pushAll(out, input.findings, ctx);
  }

  if (input.schema === 'scripture-armor.twin-scan/1' || input.stageOrder) {
    ctx.source = FINDING_SOURCES.codeScanner;
    ctx.target = input.target || ctx.target;
    pushAll(out, input.findings, ctx);
  }

  if (input.schema === 'scripture-armor.file-review/1' || input.sandbox || input.isolation) {
    ctx.source = FINDING_SOURCES.seatbelt;
    ctx.sandbox = input.sandbox || 'macos-seatbelt';
    ctx.target = extra.target || input.name || ctx.target;
    pushAll(out, input.findings, ctx);
    if (input.execution?.findings) pushAll(out, input.execution.findings, { ...ctx, source: FINDING_SOURCES.seatbelt });
  }

  if (input.rea?.findings) {
    pushAll(out, input.rea.findings, { ...ctx, source: FINDING_SOURCES.probe, engine: 'rea' });
  }

  if (input.record) out.push(...collectFindings(input.record, extra));
  if (input.findings && !input.format && !input.schema && !input.engine && !input.sandbox) {
    pushAll(out, input.findings, ctx);
  }

  return dedupeFindings(out);
}

export function dedupeFindings(list) {
  const seen = new Map();
  for (const item of list) {
    const prev = seen.get(item.id);
    if (!prev) { seen.set(item.id, { ...item, foundBy: [...item.foundBy] }); continue; }
    for (const name of item.foundBy) if (!prev.foundBy.includes(name)) prev.foundBy.push(name);
    if (SEVERITIES.indexOf(item.severity) < SEVERITIES.indexOf(prev.severity)) prev.severity = item.severity;
    if ((item.evidence?.text || '').length > (prev.evidence?.text || '').length) prev.evidence = item.evidence;
  }
  return [...seen.values()];
}

export function buildFindingReport(item, { generatedAt = new Date().toISOString() } = {}) {
  const report = {
    schema: FINDING_REPORT_SCHEMA,
    id: item.id,
    title: item.title,
    severity: item.severity,
    component: item.component,
    evidence: item.evidence,
    verification: item.verification,
    remediation: item.remediation,
    source: item.source,
    cls: item.cls,
    foundBy: item.foundBy || [],
    generatedAt,
    attribution: 'Scripture Armor · Hoid Dismas / Ronin Inc',
  };
  report.markdown = renderFindingMarkdown(report);
  assertReportComplete(report);
  return report;
}

export function renderFindingMarkdown(report) {
  const c = report.component || {};
  const steps = report.verification?.steps || [];
  return [
    `# ${report.title}`,
    '',
    `- **Finding ID:** \`${report.id}\``,
    `- **Severity:** ${report.severity}`,
    `- **Source:** ${report.source}`,
    '',
    '## Affected component',
    '',
    c.label || 'unspecified component',
    '',
    c.binary ? `- Binary: \`${c.binary}\`` : null,
    c.file ? `- File: \`${c.file}\`` : null,
    c.line != null ? `- Line: ${c.line}` : null,
    c.address ? `- Address: \`${c.address}\`` : null,
    c.function ? `- Function: \`${c.function}\`` : null,
    c.module ? `- Module: \`${c.module}\`` : null,
    '',
    '## Static code-analysis proof',
    '',
    `Kind: ${report.evidence?.kind || 'static-probe-output'}`,
    '',
    '```',
    report.evidence?.text || '',
    '```',
    '',
    '## Read-only verification',
    '',
    'These steps only read code or re-run Scripture Armor\'s static scan. They do not execute the target or change any system.',
    '',
    ...steps.map((s, i) => `${i + 1}. ${s}`),
    '',
    '## Remediation',
    '',
    report.remediation,
    '',
    '## Notes',
    '',
    'This draft is generated from static analysis. A person must confirm the finding before any bounty submission. Scripture Armor never submits reports.',
    '',
    report.attribution,
    '',
  ].filter((line) => line != null).join('\n');
}

export function assertReportComplete(report) {
  const missing = [];
  if (!report?.id || !report?.title) missing.push('title and finding ID');
  if (!SEVERITIES.includes(report?.severity)) missing.push('severity');
  if (!report?.component?.label) missing.push('affected component');
  if (!report?.evidence?.text) missing.push('static evidence');
  if (!report?.verification?.steps?.length) missing.push('verification steps');
  if (!report?.remediation) missing.push('remediation');
  if (missing.length) throw new Error(`Finding report is missing: ${missing.join(', ')}`);
  assertScanOnlyVerification(report.verification.steps);
  const blob = `${report.title}\n${report.markdown || ''}\n${JSON.stringify(report)}`;
  if (FORBIDDEN_BRAND.test(blob)) throw new Error('Finding report contains a forbidden brand reference.');
  return true;
}

function writeAtomic(file, text) {
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  const tmp = `${file}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, text, { mode: 0o600 });
  fs.renameSync(tmp, file);
}

export function writeFindingReports(findings, outDir, { generatedAt = new Date().toISOString(), sourceLabel = null } = {}) {
  if (!outDir) throw new Error('A findings output directory is required.');
  const dir = path.resolve(outDir);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const previous = [];
  try {
    const prior = JSON.parse(fs.readFileSync(path.join(dir, 'index.json'), 'utf8'));
    for (const row of prior.reports || []) {
      if (row.markdown) previous.push(row.markdown);
      if (row.json) previous.push(row.json);
    }
  } catch { /* first export into this directory */ }
  const items = dedupeFindings(Array.isArray(findings) ? findings : collectFindings(findings));
  const reports = [];
  const used = new Set();
  for (const item of items) {
    const report = buildFindingReport(item, { generatedAt });
    let base = safeReportBasename(report.id, report.title);
    if (used.has(base)) base = `${base}-${used.size}`;
    used.add(base);
    const mdName = `${base}.md`;
    const jsonName = `${base}.json`;
    const mdPath = path.join(dir, mdName);
    const jsonPath = path.join(dir, jsonName);
    if (!mdPath.startsWith(dir + path.sep) || !jsonPath.startsWith(dir + path.sep)) throw new Error('Refusing to write a finding report outside the output directory.');
    const jsonBody = { ...report };
    delete jsonBody.markdown;
    writeAtomic(mdPath, report.markdown);
    writeAtomic(jsonPath, `${JSON.stringify(jsonBody, null, 2)}\n`);
    reports.push({
      id: report.id,
      title: report.title,
      severity: report.severity,
      markdown: mdName,
      json: jsonName,
      markdownPath: mdPath,
      jsonPath,
    });
  }
  const index = {
    schema: FINDING_INDEX_SCHEMA,
    generatedAt,
    sourceLabel,
    count: reports.length,
    reports: reports.map(({ markdownPath, jsonPath, ...rest }) => rest),
  };
  const keep = new Set(['index.json', 'index.md', ...reports.flatMap((r) => [r.markdown, r.json])]);
  for (const name of previous) {
    if (keep.has(name)) continue;
    const stale = path.join(dir, path.basename(name));
    if (stale.startsWith(dir + path.sep) && fs.existsSync(stale)) fs.unlinkSync(stale);
  }
  writeAtomic(path.join(dir, 'index.json'), `${JSON.stringify(index, null, 2)}\n`);
  writeAtomic(path.join(dir, 'index.md'), [
    '# Individual finding reports',
    '',
    `${reports.length} standalone report${reports.length === 1 ? '' : 's'}. Each bug has its own Markdown file and JSON file.`,
    '',
    ...reports.map((r) => `- \`${r.id}\` · ${r.severity} · ${r.title} — [${r.markdown}](${r.markdown}) · [${r.json}](${r.json})`),
    '',
  ].join('\n'));
  return { dir, index, reports };
}

export function emitFindingReports(input, outDir, extra = {}) {
  return writeFindingReports(collectFindings(input, extra), outDir, extra);
}

function cliMain(argv = process.argv.slice(2)) {
  const opt = (name) => { const i = argv.indexOf(name); return i >= 0 ? argv[i + 1] : null; };
  if (argv.includes('--help') || !argv.length) {
    process.stdout.write('Usage: node finding-reports.mjs --in <scan.json> --out <findings-dir>\n');
    process.exit(argv.includes('--help') ? 0 : 2);
  }
  const inFile = opt('--in');
  const outDir = opt('--out');
  if (!inFile || !outDir) {
    process.stderr.write('Usage: node finding-reports.mjs --in <scan.json> --out <findings-dir>\n');
    process.exit(2);
  }
  const input = JSON.parse(fs.readFileSync(path.resolve(inFile), 'utf8'));
  const result = emitFindingReports(input, path.resolve(outDir), { target: opt('--target') });
  process.stdout.write(`${JSON.stringify(result.index, null, 2)}\n`);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  cliMain();
}
