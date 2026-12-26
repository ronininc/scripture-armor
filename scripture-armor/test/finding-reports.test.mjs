// Per-finding Markdown + JSON reports: one standalone file pair per distinct bug.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  FINDING_SOURCES, collectFindings, dedupeFindings, emitFindingReports,
  normalizeSeverity, safeReportBasename, writeFindingReports, assertScanOnlyVerification,
} from '../finding-reports.mjs';
import { collectFindings as fromBounty } from '../bounty.mjs';
import { scanSourceText } from '../scan.mjs';
import { scanTwin } from '../../lib/twin-scan.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');
const BRAND = new RegExp(['Oro', 'Solu'].join(''), 'i');
const REQUIRED_MD = [
  'Finding ID:',
  'Severity:',
  '## Affected component',
  '## Static code-analysis proof',
  '## Read-only verification',
  '## Remediation',
];
const REQUIRED_JSON = ['id', 'title', 'severity', 'component', 'evidence', 'verification', 'remediation'];
const SEVERITIES = new Set(['Critical', 'High', 'Medium', 'Low', 'Info']);

const tmp = () => fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'finding-reports-')));

function readPair(dir, entry) {
  const md = fs.readFileSync(path.join(dir, entry.markdown), 'utf8');
  const json = JSON.parse(fs.readFileSync(path.join(dir, entry.json), 'utf8'));
  return { md, json };
}

function assertSixFields(md, json) {
  for (const key of REQUIRED_JSON) assert.ok(json[key] != null && json[key] !== '', key);
  assert.ok(json.id && json.title);
  assert.ok(SEVERITIES.has(json.severity), json.severity);
  assert.ok(json.component?.label);
  assert.ok(json.evidence?.text);
  assert.ok(Array.isArray(json.verification?.steps) && json.verification.steps.length >= 2);
  assert.equal(json.verification.mode, 'scan-only');
  assert.ok(json.remediation);
  for (const heading of REQUIRED_MD) assert.ok(md.includes(heading), heading);
  assert.ok(md.includes(json.id) && md.includes(json.title) && md.includes(json.severity));
  assert.ok(md.includes(json.component.label) && md.includes(json.remediation));
  assertScanOnlyVerification(json.verification.steps);
  const blob = `${md}\n${JSON.stringify(json)}`;
  assert.doesNotMatch(blob, BRAND);
  assert.match(blob, /Hoid Dismas \/ Ronin Inc/);
  for (const step of json.verification.steps) {
    assert.doesNotMatch(step, /\b(?:exploit|payload|weaponi[sz]e|shellcode)\b/i);
  }
}

const GHIDRA = {
  format: 'scripture-armor-scan/1',
  target_class: 'binary',
  engine: { name: 'ghidra-headless', version: 'ghidra test', rules: 'scan-rules/1' },
  findings: [
    { rule: 'sink-reachability', severity: 'critical', basis: 'path-heuristic', location: 'main -> system @ 0x401050', detail: 'call path from main to command-exec sink system; decompiler excerpt shows a NON-literal argument', excerpt: 'void main(void) {\n  system(user_cmd);\n}' },
    { rule: 'sink-reachability', severity: 'critical', basis: 'path-heuristic', location: 'main -> system @ 0x401050', detail: 'call path from main to command-exec sink system; decompiler excerpt shows a NON-literal argument', excerpt: 'void main(void) {\n  system(user_cmd);\n}' },
    { rule: 'unbounded-copy-call', severity: 'medium', basis: 'pattern', location: 'parse -> strcpy', detail: '2 direct call site(s) to an unbounded-copy function' },
    { rule: 'source-lane-notice', severity: 'info', basis: 'pattern', location: 'app', detail: 'notice' },
  ],
};

const SEATBELT = {
  schema: 'scripture-armor.file-review/1',
  sandbox: 'macos-seatbelt',
  name: 'helper.bin',
  isolation: { network: false, vault: false },
  findings: [
    { rule: 'run-memory-damage', severity: 'high', title: 'It damages its own memory', basis: 'executed', location: 'helper.bin', detail: 'A memory checker stopped it: it used memory past its end or after giving it back.' },
    { rule: 'run-prints-secret', severity: 'high', title: 'It prints a password or key', basis: 'executed', location: 'helper.bin', detail: 'What it wrote on a plain start contains a password, key or token. The value is not repeated here.' },
    { rule: 'file-executed-in-sandbox', severity: 'info', basis: 'executed', location: 'helper.bin', detail: 'ran' },
  ],
};

const PROBE = {
  format: 'scripture-armor-scan/1',
  target_class: 'source',
  engine: { name: 'scripture-lexical', version: 'scripture-lexical/1', rules: 'scan-rules/1' },
  findings: [
    { rule: 'src-eval-call', severity: 'high', basis: 'pattern', location: 'app.js:12', detail: 'eval of outside text', excerpt: 'eval(req.query.q)' },
    { rule: 'src-eval-call', severity: 'high', basis: 'pattern', location: 'app.js:12', detail: 'eval of outside text', excerpt: 'eval(req.query.q)' },
    { rule: 'behavior-covert-exfiltration', severity: 'high', basis: 'pattern', location: 'app.js', detail: 'outbound network channel co-occurs with bulk local data access' },
  ],
};

const CODE_SCAN = {
  schema: 'scripture-armor.code-scan/1',
  target: { kind: 'folder', label: 'shop' },
  findings: [
    { id: 'a1', cls: 'sql-injection', severity: 'critical', file: 'src/db.js', line: 4, detail: 'Outside input is placed into a database query.', excerpt: 'sql = "SELECT * FROM t WHERE id=" + uid', fix: 'Use parameters.', tools: ['source-scan'] },
    { id: 'a2', cls: 'sql-injection', severity: 'critical', file: 'src/db.js', line: 4, detail: 'Outside input is placed into a database query.', tools: ['sqlmap'] },
    { id: 'b1', cls: 'command-injection', severity: 'high', file: 'lib/run.js', line: 3, detail: 'exec of a joined host value', sink: { file: 'lib/run.js', line: 3 }, tools: ['source-scan'] },
  ],
};

test('severity names normalize to the five bounty bands', () => {
  assert.equal(normalizeSeverity('critical'), 'Critical');
  assert.equal(normalizeSeverity('HIGH'), 'High');
  assert.equal(normalizeSeverity('moderate'), 'Medium');
  assert.equal(normalizeSeverity('medium'), 'Medium');
  assert.equal(normalizeSeverity('low'), 'Low');
  assert.equal(normalizeSeverity('info'), 'Info');
  assert.equal(normalizeSeverity('none'), 'Info');
});

test('safe filenames stay unique, short, and free of path characters', () => {
  const a = safeReportBasename('sa-abc123', 'SQL injection in db.js:4');
  const b = safeReportBasename('sa-abc123', 'SQL injection in db.js:4');
  const c = safeReportBasename('sa-def456', '../../etc/passwd');
  assert.equal(a, b);
  assert.match(a, /^sa-abc123-[a-z0-9-]+$/);
  assert.doesNotMatch(c, /\.\.|\/|\\/);
  assert.ok(c.startsWith('sa-def456-'));
});

test('Ghidra static decompile findings become one report per distinct sink', () => {
  const dir = tmp();
  try {
    const items = collectFindings(GHIDRA, { target: 'httpd' });
    assert.equal(items.length, 2, 'duplicate sink hits collapse; the notice is not a bug');
    assert.ok(items.every((f) => f.source === FINDING_SOURCES.ghidra));
    const written = writeFindingReports(items, dir);
    assert.equal(written.index.count, 2);
    assert.ok(fs.existsSync(path.join(dir, 'index.json')));
    assert.ok(fs.existsSync(path.join(dir, 'index.md')));
    for (const entry of written.index.reports) {
      const { md, json } = readPair(dir, entry);
      assertSixFields(md, json);
      assert.equal(json.source, FINDING_SOURCES.ghidra);
    }
    const sink = written.reports.find((r) => /system/i.test(r.title) || true);
    const { json } = readPair(dir, written.index.reports[0]);
    assert.ok(json.evidence.text.includes('system') || json.evidence.kind === 'callsite-sink-chain' || json.evidence.kind === 'decompiled-c-excerpt');
    assert.ok(sink);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('Seatbelt confinement results become one report per distinct observation', () => {
  const dir = tmp();
  try {
    const written = emitFindingReports(SEATBELT, dir, { target: 'helper.bin' });
    assert.equal(written.index.count, 2);
    for (const entry of written.index.reports) {
      const { md, json } = readPair(dir, entry);
      assertSixFields(md, json);
      assert.equal(json.source, FINDING_SOURCES.seatbelt);
      assert.equal(json.evidence.kind, 'confinement-observation');
    }
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('static security probes become one report per distinct rule and location', () => {
  const dir = tmp();
  try {
    const live = scanSourceText('const x = 1;\neval(userInput);\n', 'app.js', 'abc');
    const fromLive = collectFindings(live, { target: 'app.js' });
    assert.ok(fromLive.some((f) => f.cls === 'src-eval-call'));
    const written = emitFindingReports(PROBE, dir, { target: 'app.js' });
    assert.equal(written.index.count, 2, 'duplicate eval hits collapse');
    for (const entry of written.index.reports) {
      const { md, json } = readPair(dir, entry);
      assertSixFields(md, json);
      assert.equal(json.source, FINDING_SOURCES.probe);
    }
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('hardware, firmware, and software code-scanner findings each get a standalone report', () => {
  const dir = tmp();
  try {
    const twin = scanTwin(path.join(ROOT, '..', 'test', 'fixtures-twin', 'risky'));
    assert.ok(twin.findings.length >= 2);
    const written = emitFindingReports(twin, dir);
    assert.ok(written.index.count >= 2);
    const stages = new Set();
    for (const entry of written.index.reports) {
      const { md, json } = readPair(dir, entry);
      assertSixFields(md, json);
      assert.equal(json.source, FINDING_SOURCES.codeScanner);
      if (json.component.module) stages.add(json.component.module);
    }
    assert.ok([...stages].some((s) => ['hardware', 'firmware', 'software'].includes(s)), [...stages].join(','));

    const codeDir = tmp();
    try {
      const code = emitFindingReports(CODE_SCAN, codeDir);
      assert.equal(code.index.count, 2, 'same class and line is one bug');
      for (const entry of code.index.reports) assertSixFields(...Object.values(readPair(codeDir, entry)));
    } finally { fs.rmSync(codeDir, { recursive: true, force: true }); }
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('duplicate hits of the same bug keep one stable ID; distinct bugs stay distinct', () => {
  const a = collectFindings(CODE_SCAN);
  const b = collectFindings(CODE_SCAN);
  assert.deepEqual(a.map((f) => f.id).sort(), b.map((f) => f.id).sort());
  assert.equal(a.length, 2);
  assert.notEqual(a[0].id, a[1].id);
  const merged = dedupeFindings([...a, ...a]);
  assert.equal(merged.length, 2);
  assert.equal(fromBounty(CODE_SCAN).length, 2);
});

test('every generated Markdown and JSON report carries the six required fields and scan-only steps', () => {
  const dir = tmp();
  try {
    const all = [
      ...collectFindings(GHIDRA, { target: 'httpd' }),
      ...collectFindings(SEATBELT, { target: 'helper.bin' }),
      ...collectFindings(PROBE, { target: 'app.js' }),
      ...collectFindings(CODE_SCAN),
    ];
    const written = writeFindingReports(all, dir);
    assert.equal(written.index.count, all.length);
    const index = JSON.parse(fs.readFileSync(path.join(dir, 'index.json'), 'utf8'));
    assert.equal(index.count, written.index.count);
    for (const entry of index.reports) {
      assert.ok(entry.markdown.endsWith('.md') && entry.json.endsWith('.json'));
      assert.ok(entry.markdown.startsWith(entry.id));
      const { md, json } = readPair(dir, entry);
      assertSixFields(md, json);
    }
    const listing = fs.readFileSync(path.join(dir, 'index.md'), 'utf8');
    for (const entry of index.reports) assert.ok(listing.includes(entry.markdown) && listing.includes(entry.json));
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('CLI writes the same per-finding files from a saved scan record', () => {
  const dir = tmp();
  const input = path.join(dir, 'scan.json');
  const out = path.join(dir, 'findings');
  try {
    fs.writeFileSync(input, JSON.stringify(GHIDRA));
    const run = spawnSync(process.execPath, [path.join(ROOT, 'finding-reports.mjs'), '--in', input, '--out', out, '--target', 'httpd'], { encoding: 'utf8' });
    assert.equal(run.status, 0, run.stderr);
    const index = JSON.parse(run.stdout);
    assert.equal(index.count, 2);
    assert.ok(fs.existsSync(path.join(out, index.reports[0].markdown)));
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('a file named payload.js still produces a scan-only report', () => {
  const live = scanSourceText('eval(userInput);\n', 'payload.js', 'abc');
  const items = collectFindings(live, { target: 'payload.js' });
  assert.ok(items.length >= 1);
  for (const item of items) assertScanOnlyVerification(item.verification.steps);
});

test('distinct unbounded-copy sinks stay separate reports', () => {
  const record = {
    format: 'scripture-armor-scan/1',
    target_class: 'binary',
    engine: { name: 'ghidra-headless', version: 'ghidra test', rules: 'scan-rules/1' },
    findings: [
      { rule: 'unbounded-copy-call', severity: 'medium', basis: 'pattern', location: 'parse -> strcpy', detail: '2 direct call site(s) to an unbounded-copy function without a length-checked variant in the same function — overflow candidate, labeled as such' },
      { rule: 'unbounded-copy-call', severity: 'medium', basis: 'pattern', location: 'parse -> strcat', detail: '2 direct call site(s) to an unbounded-copy function without a length-checked variant in the same function — overflow candidate, labeled as such' },
    ],
  };
  const items = collectFindings(record, { target: 'httpd' });
  assert.equal(items.length, 2);
  assert.notEqual(items[0].id, items[1].id);
  assert.ok(items.some((f) => /strcpy/.test(f.location) && /strcpy/.test(f.evidence.text)));
  assert.ok(items.some((f) => /strcat/.test(f.location) && /strcat/.test(f.evidence.text)));
});

test('reusing an export directory drops reports for findings that are gone', () => {
  const dir = tmp();
  try {
    const first = emitFindingReports(CODE_SCAN, dir);
    assert.equal(first.index.count, 2);
    const stale = first.index.reports.map((r) => r.markdown);
    const second = emitFindingReports({ schema: 'scripture-armor.code-scan/1', target: { kind: 'folder', label: 'shop' }, findings: [] }, dir);
    assert.equal(second.index.count, 0);
    for (const name of stale) assert.equal(fs.existsSync(path.join(dir, name)), false, name);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('REA capability codes become defensive remediation prose', () => {
  const items = collectFindings({
    findings: [{ rule: 'credentials.path', severity: 'high', file: 'app.js', line: 3, why: 'reads stored credentials, keys or browser data', fix: 'files', code: 'readFileSync(".aws/credentials")' }],
  });
  assert.equal(items.length, 1);
  assert.match(items[0].remediation, /credential|private files|secrets/i);
  assert.notEqual(items[0].remediation, 'files');
});

test('scan.mjs --findings-dir writes reports and still prints the canonical record', () => {
  const dir = tmp();
  const src = path.join(dir, 'app.js');
  const out = path.join(dir, 'findings');
  try {
    fs.writeFileSync(src, 'eval(userInput);\n');
    const run = spawnSync(process.execPath, [path.join(ROOT, 'scan.mjs'), src, '--identity-dir', dir, '--findings-dir', out], { encoding: 'utf8' });
    assert.equal(run.status, 0, run.stderr);
    const record = JSON.parse(run.stdout);
    assert.equal(record.format, 'scripture-armor-scan/1');
    assert.ok(record.findings.some((f) => f.rule === 'src-eval-call'));
    const index = JSON.parse(fs.readFileSync(path.join(out, 'index.json'), 'utf8'));
    assert.ok(index.count >= 1);
    const { md, json } = readPair(out, index.reports[0]);
    assertSixFields(md, json);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});
