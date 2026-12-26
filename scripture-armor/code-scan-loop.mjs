#!/usr/bin/env node
// Repeat-until-clean code scan. Every tool that can read code reads the code
// the owner picked, over and over, until full passes in a row find nothing new,
// the time limit is reached, or the owner stops it.
//
//   pass 1   the common causes: one-line rules on ordinary files
//   pass 2   deeper: values followed through variables, large files, archives,
//            encoded text
//   pass 3+  full passes: everything read again from disk, wider windows, and
//            weak signals next to what earlier passes found
//
// Only full passes count as clean. These tools give the same answer for the
// same bytes, so later clean passes confirm the result; they are not proof
// that nothing is there, and the report never says so.
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { probeLane } from './probe-policy.mjs';
import { runCodeBox, codeBoxAvailability, stageBoxCode } from './tools/ronin/scanner-box/code-box.mjs';
import { MODULE_IDS } from './tools/ronin/scanner-box/scanner-box.mjs';
import { CLASSES } from './tools/ronin/code-flaws/code-flaws.mjs';
import { CLASS_INFO, checksFor } from './tools/ronin/tool-flaws/index.mjs';
import { emitFindingReports } from './finding-reports.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const SMALL = 1024 * 1024, LARGEST = 8 * 1024 * 1024, BATCH_BYTES = 1024 * 1024, BATCH_FILES = 120;
const SKIP_DIRS = new Set(['.git', '.hg', '.svn', 'node_modules', 'bower_components', '.venv', 'venv', '__pycache__', '.tox', '.gradle', '.terraform', '.next', '.cache']);
const RANK = { low: 0, medium: 1, high: 2, critical: 3 };
const ALL_CLASSES = [...CLASSES, ...Object.keys(CLASS_INFO)].sort();
const onlyTraces = (id) => !checksFor(id).length;
const NOT_READING = {
  'binary-analysis': 'It takes compiled programs apart with Ghidra. This scan reads code.',
  'execution-pass': 'It runs a program inside a sandbox. This scan only reads.',
};

// ------------------------------------------------------------ where code is
export function folderSource(dir, { identityDir = null } = {}) {
  if (typeof dir !== 'string' || !path.isAbsolute(dir)) throw new Error('Choose a folder by its full path.');
  let root; try { root = fs.realpathSync(dir); } catch { throw new Error('That folder could not be found.'); }
  const home = fs.realpathSync(os.homedir());
  if (!fs.statSync(root).isDirectory()) throw new Error('Choose a folder.');
  const guarded = ['.ssh', '.aws', '.gnupg', '.kube', '.scripture-armor', '.scripture-armor.installation', '.kingmaker', 'Library'].map((p) => path.join(home, p)).concat(identityDir ? [path.resolve(identityDir)] : []);
  if (root === path.parse(root).root || root === home || home.startsWith(root + path.sep) || guarded.some((g) => root === g || root.startsWith(g + path.sep))) throw new Error('That folder holds more than one project, or private keys. Choose the project folder itself.');
  const skipped = [];
  return {
    kind: 'folder', label: path.basename(root), root, skipped,
    list() {
      skipped.length = 0; const out = [];
      const walk = (d, rel) => {
        let entries; try { entries = fs.readdirSync(d, { withFileTypes: true }); } catch { skipped.push({ file: rel || '.', reason: 'Folder could not be opened.' }); return; }
        for (const e of entries.sort((a, b) => (a.name < b.name ? -1 : 1))) {
          const r = rel ? `${rel}/${e.name}` : e.name, abs = path.join(d, e.name);
          if (e.isSymbolicLink()) skipped.push({ file: r, reason: 'Link, not followed.' });
          else if (e.isDirectory()) { if (SKIP_DIRS.has(e.name)) skipped.push({ file: r, reason: 'Downloaded or generated folder.' }); else if (!guarded.includes(abs)) walk(abs, r); } else if (e.isFile()) { const st = fs.lstatSync(abs); out.push({ name: r, size: st.size, stamp: `${st.size}|${st.mtimeMs}|${st.ino}` }); } else skipped.push({ file: r, reason: 'Not an ordinary file.' });
        }
      };
      walk(root, ''); return out;
    },
    read(name) {
      const abs = path.resolve(root, name);
      if (!abs.startsWith(root + path.sep) || fs.realpathSync(path.dirname(abs)) !== path.dirname(abs)) throw new Error('outside the folder');
      const fd = fs.openSync(abs, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0) | (fs.constants.O_NONBLOCK || 0));
      try { const st = fs.fstatSync(fd); if (!st.isFile()) throw new Error('not a file'); return fs.readFileSync(fd); } finally { fs.closeSync(fd); }
    },
  };
}

// Code already in memory, such as pages Armor fetched from a live site.
export function memorySource(files, { label = 'code', kind = 'memory', skipped = [] } = {}) {
  const map = new Map(Object.entries(files).map(([n, d]) => [n, Buffer.isBuffer(d) ? d : Buffer.from(d)]));
  return { kind, label, skipped, list: () => [...map].map(([name, d]) => ({ name, size: d.length, stamp: String(d.length) })), read: (n) => map.get(n) };
}

// ------------------------------------------------------------- which tools
/** A tool's name as people read it. */
export const toolName = (t) => t.displayName.replace(/ Artifact Analysis(?= \(Ronin\)$)/, '');
export function planTools(tools) {
  const plan = { natives: [], profiles: [], modules: [], skipped: [], traceOnly: 0 };
  for (const t of tools) {
    const gate = probeLane(t);
    if (NOT_READING[t.id]) plan.skipped.push({ id: t.id, name: t.displayName, reason: NOT_READING[t.id] });
    else if (gate.lane === 'native') plan.natives.push(t.id);
    else if (gate.lane !== 'static-box') plan.skipped.push({ id: t.id, name: t.displayName, reason: gate.reason });
    else if (t.toolPath === 'tools/ronin/boxed-defense') { plan.profiles.push(t.id); if (onlyTraces(t.id)) plan.traceOnly++; } else { const i = t.entry.argv.indexOf('--module'); plan.modules.push({ id: t.id, modules: i > 0 ? [t.entry.argv[i + 1]] : [...MODULE_IDS] }); }
  }
  return plan;
}

// Each box may use up to about 700 MB, so leave most of the machine free.
export const boxesFor = ({ totalMem = os.totalmem(), cpus = os.availableParallelism() } = {}) => Math.max(1, Math.min(4, cpus - 1, Math.floor(totalMem / (7.5 * 1024 ** 3))));

function batches(files, offset) {
  const list = [...files.slice(offset % (files.length || 1)), ...files.slice(0, offset % (files.length || 1))], out = [];
  let cur = [], bytes = 0;
  for (const f of list) {
    if (cur.length && (bytes + f.size > BATCH_BYTES || cur.length >= BATCH_FILES)) { out.push(cur); cur = []; bytes = 0; }
    cur.push(f); bytes += f.size;
  }
  if (cur.length) out.push(cur);
  return out;
}

// --------------------------------------------------------------- the loop
export async function runCodeScan({ source, tools = null, minutes = 15, cleanPasses = 2, signal = null, onProgress = () => {}, now = Date.now, boxes = boxesFor(), runBox = runCodeBox } = {}) {
  const avail = codeBoxAvailability();
  if (!avail.ok) throw new Error(avail.reason);
  tools ??= JSON.parse(fs.readFileSync(path.join(HERE, 'tool-registry.json'), 'utf8')).tools;
  cleanPasses = Math.min(10, Math.max(1, Math.floor(cleanPasses)));
  const plan = planTools(tools), started = now(), deadline = started + Math.min(minutes, 24 * 60) * 60000;
  const timer = new AbortController(), stopSignal = signal ? AbortSignal.any([signal, timer.signal]) : timer.signal;
  const alarm = setTimeout(() => timer.abort(), Math.max(1, deadline - started));
  const over = () => (signal?.aborted ? 'owner' : now() >= deadline || timer.signal.aborted ? 'time' : null);

  const found = new Map(), passes = [], notRead = new Map(), partly = new Map(), readOk = new Map(), ran = new Set(), failed = new Map(), traces = new Map(), imports = new Map(), firstStamp = new Map();
  const stageRoot = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'ronin-code-stage-')));
  let stopped = null, clean = 0, total = 0, lastFailure = null;
  try {
    fs.chmodSync(stageRoot, 0o711);
    const stage = stageBoxCode(stageRoot);
    for (let pass = 1; !stopped; pass++) {
      stopped = over(); if (stopped) break;
      const depth = pass === 1 ? 1 : 2, full = pass >= 3, window = pass < 3 ? 8 : Math.min(48, 8 * 2 ** (pass - 2));
      const listing = source.list(); total = listing.length;
      for (const f of listing) if (!firstStamp.has(f.name)) firstStamp.set(f.name, f.stamp);
      const files = listing.filter((f) => {
        if (f.size > LARGEST) { notRead.set(f.name, 'Too large to read (over 8 MB).'); return false; }
        return f.size > 0 && (pass > 1 || f.size <= SMALL);
      });
      const near = full ? neighbours(found, imports, files) : new Set();
      const row = { pass, setting: pass === 1 ? 'common causes' : pass === 2 ? 'deeper' : 'full, wider, next to findings', full, files: 0, newFindings: 0, finished: false };
      passes.push(row);
      const queue = batches(files, full ? (pass - 2) * 37 : 0);
      const work = async () => {
        while (queue.length && !over()) {
          const batch = queue.shift(), data = [];
          for (const f of batch) { try { data.push({ name: f.name, data: source.read(f.name) }); } catch (e) { notRead.set(f.name, `Could not be opened (${e.code || e.message}).`); } }
          if (!data.length) continue;
          const names = data.map((d) => d.name);
          const box = await runBox({ files: data, stage, signal: stopSignal, job: { natives: plan.natives, profiles: plan.profiles, modules: plan.modules, depth, window, low: names.filter((n) => near.has(n)) } });
          if (over() && !box.ok) return;
          if (!box.ok) {
            lastFailure = box.reason;
            if (batch.length > 1) { const h = batch.length >> 1; queue.push(batch.slice(0, h), batch.slice(h)); } else notRead.set(names[0], `The tools could not finish this file. ${box.reason}`);
            continue;
          }
          const r = box.result, refused = new Set(r.refused.map((x) => x.file));
          for (const x of r.refused) notRead.set(x.file, x.reason);
          for (const n of names) if (!refused.has(n)) { readOk.set(n, pass); notRead.delete(n); row.files++; }
          r.ran.forEach((id) => ran.add(id)); r.failed.forEach((x) => failed.set(x.id, x.reason));
          for (const l of r.limits) partly.set(l.file, l.reason);
          for (const [f, t] of Object.entries(r.traces)) traces.set(f, new Set([...(traces.get(f) || []), ...t]));
          for (const [f, i] of Object.entries(r.imports)) imports.set(f, i);
          for (const f of r.findings) row.newFindings += merge(found, f, pass) ? 1 : 0;
          onProgress({ pass, setting: row.setting, filesRead: row.files, filesTotal: files.length, findings: found.size, cleanPasses: clean, cleanTarget: cleanPasses, seconds: Math.round((now() - started) / 1000) });
        }
      };
      await Promise.all(Array.from({ length: boxes }, work));
      stopped = over(); if (stopped) break;
      // A box that cannot run finds nothing. That is a failure, not a clean pass.
      if (files.length && !row.files) throw new Error(`The tools could not read any file, so there is no result. ${lastFailure || 'No file could be opened.'}`);
      row.finished = true;
      clean = full && row.newFindings === 0 ? clean + 1 : 0;
      if (clean >= cleanPasses) stopped = 'clean';
    }
  } finally { clearTimeout(alarm); fs.rmSync(stageRoot, { recursive: true, force: true }); }

  const findings = [...found.values()].sort((a, b) => RANK[b.severity] - RANK[a.severity] || (a.file < b.file ? -1 : a.file > b.file ? 1 : a.line - b.line));
  const nameOf = new Map(tools.map((t) => [t.id, toolName(t)])); for (const f of findings) f.foundBy = [...new Set(f.tools.map((id) => nameOf.get(id) || id))];
  const changed = source.list().filter((f) => firstStamp.has(f.name) && firstStamp.get(f.name) !== f.stamp).map((f) => f.name);
  const hit = new Set(findings.map((f) => f.cls)), realFailed = [...failed].filter(([id]) => !ran.has(id)).map(([id, reason]) => ({ id, reason }));
  const never = [...plan.natives, ...plan.profiles, ...plan.modules.map((m) => m.id)].filter((id) => !ran.has(id) && !failed.has(id)).map((id) => ({ id, reason: 'The scan ended before this tool finished a batch.' }));
  const n = findings.length, count = `${n} possible flaw${n === 1 ? '' : 's'} found.`;
  return {
    schema: 'scripture-armor.code-scan/1', target: { kind: source.kind, label: source.label }, startedAt: new Date(started).toISOString(), seconds: Math.round((now() - started) / 1000),
    stopped, summary: (stopped === 'clean' ? `${count} No more found by these tools in ${cleanPasses} clean pass${cleanPasses === 1 ? '' : 'es'}. Other flaws may remain.`
      : `${count} The scan ended early (${stopped === 'owner' ? 'you stopped it' : 'time limit reached'}), so there may be more to find.`) + (notRead.size ? ` ${notRead.size} file${notRead.size === 1 ? '' : 's'} could not be read.` : ''),
    passes, findings,
    ruledOut: ALL_CLASSES.filter((c) => !hit.has(c)).map((cls) => ({ cls, files: readOk.size, passes: passes.filter((p) => p.finished).length })),
    coverage: {
      tools: { registered: tools.length, ran: ran.size, canFindFlaws: ran.size - plan.profiles.filter((id) => ran.has(id) && onlyTraces(id)).length, traceOnly: plan.traceOnly, skipped: plan.skipped, failed: [...realFailed, ...never], partlyFailed: [...failed].filter(([id]) => ran.has(id)).map(([id, reason]) => ({ id, reason })) },
      files: { total, read: readOk.size, notRead: [...notRead].map(([file, reason]) => ({ file, reason })), partlyRead: [...partly].map(([file, reason]) => ({ file, reason })), skipped: [...source.skipped] },
      notChecked: ['Whether a flaw can really be used. Every finding needs a person to confirm it.', 'Rules of the business, such as who may see or change what, beyond simple hints.', 'Lists of known-vulnerable package versions; this scan is offline.', 'Compiled programs.'],
    },
    traces: [...traces].map(([file, t]) => ({ file, tools: t.size })).sort((a, b) => b.tools - a.tools).slice(0, 200),
    targetUnchanged: changed.length === 0, changedDuringScan: changed,
  };
}

function merge(found, f, pass) {
  // "Somewhere in this file" is a hint, not a located flaw.
  // For Format inspection the file itself is the place.
  if (!f.line && !['source-scan', 'format-inspection'].includes(f.tool)) f = { ...f, confidence: 'low', severity: RANK[f.severity] > 1 ? 'medium' : f.severity };
  // A whole-file hit adds nothing to an exact line of the same kind.
  const exact = f.line ? null : [...found.values()].find((x) => x.cls === f.cls && x.file === f.file && x.line);
  const key = `${f.cls}|${f.file}|${exact ? exact.line : f.line}`;
  const old = found.get(key);
  if (old) {
    if (!old.tools.includes(f.tool)) old.tools.push(f.tool);
    if (RANK[f.severity] > RANK[old.severity]) { old.severity = f.severity; if (f.fix || !old.fix) old.detail = f.detail; }
    if (f.fix && !old.fix) Object.assign(old, { fix: f.fix, detail: f.detail }); if (f.via && !old.via) old.via = f.via; if (f.sink && !old.sink) old.sink = f.sink;
    if (f.confidence === 'high') old.confidence = 'high';
    return false;
  }
  found.set(key, { id: crypto.createHash('sha256').update(key).digest('hex').slice(0, 12), cls: f.cls, severity: f.severity, confidence: f.confidence || 'medium', file: f.file, line: f.line, detail: f.detail, ...(f.fix ? { fix: f.fix } : {}), ...(f.via ? { via: f.via } : {}), ...(f.sink ? { sink: f.sink } : {}), tools: [f.tool], foundInPass: pass });
  return true;
}

// Files worth a closer look: those with findings, what they import, what
// imports them, and the files beside them.
function neighbours(found, imports, files) {
  const hot = new Set([...found.values()].filter((f) => RANK[f.severity] >= 1 && f.confidence !== 'low').map((f) => f.file.split('!/')[0]));
  const stem = (f) => f.split('/').pop().replace(/\.\w+$/, ''), out = new Set(hot);
  const hotStems = new Set([...hot].map(stem)), hotImports = new Set([...hot].flatMap((f) => imports.get(f) || [])), hotDirs = new Set([...hot].map((f) => path.posix.dirname(f)));
  for (const { name } of files) if (hotImports.has(stem(name)) || hotDirs.has(path.posix.dirname(name)) || (imports.get(name) || []).some((i) => hotStems.has(i))) out.add(name);
  return out;
}

if (process.argv[1] && fs.realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const [dir, ...rest] = process.argv.slice(2), opt = (n, d) => { const i = rest.indexOf(n); return i >= 0 ? Number(rest[i + 1]) : d; };
  if (!dir) { console.log('Usage: node code-scan-loop.mjs <folder> [--minutes 15] [--clean 2] [--boxes n] [--json] [--findings-dir <dir>]'); process.exit(2); }
  const ac = new AbortController(); process.once('SIGINT', () => ac.abort());
  const r = await runCodeScan({ source: folderSource(path.resolve(dir)), minutes: opt('--minutes', 15), ...(opt('--boxes', 0) ? { boxes: opt('--boxes', 0) } : {}), cleanPasses: opt('--clean', 2), signal: ac.signal, onProgress: (p) => process.stderr.write(`\rpass ${p.pass} (${p.setting}) ${p.filesRead}/${p.filesTotal} files, ${p.findings} found   `) });
  process.stderr.write('\n');
  const findingsDir = rest.includes('--findings-dir') ? rest[rest.indexOf('--findings-dir') + 1] : null;
  if (findingsDir) emitFindingReports(r, path.resolve(findingsDir), { target: r.target?.label, sourceLabel: 'code-scan-loop' });
  if (rest.includes('--json')) console.log(JSON.stringify(r, null, 2));
  else { for (const f of r.findings) console.log(`${f.severity.padEnd(8)} ${f.cls.padEnd(22)} ${f.file}:${f.line}  ${f.detail} (${f.foundBy.join(', ')})`); const c = r.coverage; console.log(`\n${r.summary}\nFiles read: ${c.files.read} of ${c.files.total}. Tools run: ${c.tools.ran} of ${c.tools.registered}, ${c.tools.traceOnly ? `${c.tools.canFindFlaws} of them looking for flaws` : 'each looking for its own kind of flaw'}.`); }
}
