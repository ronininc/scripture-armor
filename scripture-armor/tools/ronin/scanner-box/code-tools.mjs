// The tools that read code, as run inside the sealed box. One call = one batch
// of files. Nothing here writes to those files, opens a network or starts a
// program; the box would refuse it anyway.
import fs from 'node:fs';
import path from 'node:path';
import { analyzeBoxedTree, openTree, profileById } from '../boxed-defense/analyze.mjs';
import { readFlaws, crossFileFlaws, langOf } from '../code-flaws/code-flaws.mjs';
import { formatFlaws } from '../format-flaws/format-flaws.mjs';
import { checksFor } from '../tool-flaws/index.mjs';
import { copies, fileView, kindOf, readChecks } from '../tool-flaws/reader.mjs';
import { inspectAgnostic } from '../../../agnostic-review.mjs';

const SEV = { moderate: 'medium', warn: 'medium' };
const sev = (s) => SEV[s] || (['critical', 'high', 'medium', 'low', 'info'].includes(s) ? s : 'low');
// Same flaw, different tool names for it: one class, so findings merge.
const CLASS = [
  [/^(?:ronin-secret|gen-secret|boxed-(?:private-key|cloud-key|plaintext-secret)|credential-)/, 'hardcoded-secret'],
  [/^(?:src-eval-call|src-dynamic-function|src-py-eval-exec|src-rb-eval|src-php-eval|src-vm-run|hidden_code\.dynamic|gen-decode-exec|src-js-string-timer)/, 'code-execution'],
  [/^(?:src-child-process-exec|src-py-os-system|src-py-subprocess|src-\w+-shell$|src-java-exec|src-cs-process|src-php-webshell)/, 'command-injection'],
  [/deserializ|pickle|unserialize/, 'deserialization'], [/^src-c-unbounded/, 'memory-safety'],
  [/^(?:src-docker|src-shell-pipe|src-chmod-world)/, 'container-config'], [/^src-ci-/, 'ci-config'], [/git-dep/, 'unpinned-dependency'],
  [/^boxed-snmp/, 'server-config'], [/sudoers|^priv-/, 'privilege-config'],
];
const classOf = (rule) => CLASS.find(([re]) => re.test(rule))?.[1] || rule.replace(/[._]/g, '-');
// Listings of what is there, not flaws.
const NOTE = /inventory|notice|finding-cap|boxed-(?:sbom|graphql|ike|report|attack|forensic|defense)|persistence-agent$|src-child-process$|src-dynamic-import|bulk-read|behavior-remote|base64-blob/;
// A word that stands somewhere in a file. It is noted as a trace and never called a flaw:
// every named tool has checks of its own that look at the statement the word stands in.
const TRACE = /^boxed-(?:filename-indicator|string-indicator|private-key-header|cloud-key-id|plaintext-secret-key|lsass-indicator|snmp-config)$/;

// Sudo rules only mean something in a sudo policy file. The sudo tool reads every
// file it is given, so anything else it reports is a false alarm.
const sudoPolicy = (name, text = '') => /sudoers/i.test(name) || ['conf', 'text'].includes(kindOf(name, text)) && /^\s*(?:Defaults\b.*[=!]|[\w%@.-]+\s+[\w.-]+\s*=\s*\([^)\n]*\))/m.test(text);

async function engine(dir, file) {
  const p = path.join(dir, file);
  return fs.existsSync(p) ? import(p) : null;
}

/** The text in a file, or null when it is not text. Windows saves settings as UTF-16. */
export function textOf(buf) {
  const wide = buf.length % 2 === 0 && (buf[0] === 0xff && buf[1] === 0xfe ? buf : buf[0] === 0xfe && buf[1] === 0xff ? Buffer.from(buf).swap16() : null);
  if (!wide && buf.subarray(0, 8192).includes(0)) return null;
  return buf.length > 1 && !wide && ((buf[0] === 0xff && buf[1] === 0xfe) || (buf[0] === 0xfe && buf[1] === 0xff)) ? null : (wide || buf).toString(wide ? 'utf16le' : 'utf8').replace(/^\ufeff/, '');
}

// Text found inside other files: archive members and long encoded strings.
function hiddenViews(name, buf, text, limits) {
  const views = [];
  if (text === null) {
    try {
      const got = inspectAgnostic(buf, path.basename(name));
      for (const t of got.texts) if (t.name !== path.basename(name)) views.push({ name: `${name}!/${t.name}`, text: t.text });
      for (const l of got.limitations) limits.push({ file: name, reason: l });
    } catch { limits.push({ file: name, reason: 'Could not be opened as a document or archive.' }); }
    return views;
  }
  let n = 0;
  for (const m of text.matchAll(/["'`]([A-Za-z0-9+/]{60,200000}={0,2})["'`]/g)) {
    const d = Buffer.from(m[1], 'base64'), s = d.toString('utf8');
    if (s.includes('\ufffd') || !/[\s;(]/.test(s) || /[\0-\x08]/.test(s)) continue;
    views.push({ name: `${name}!/decoded-${++n}.${name.split('.').pop()}`, text: s });
    if (n >= 20) break;
  }
  return views;
}

function importsOf(text) {
  const out = new Set();
  for (const m of text.matchAll(/(?:from\s+|require\s*\(\s*|import\s*\(?\s*|include(?:_once)?\s*\(?\s*)["']([^"'\n]{1,200})["']|^\s*from\s+([\w.]{1,100})\s+import|^\s*import\s+([\w.]{1,100})/gm)) { out.add((m[1] || (m[2] || m[3]).replace(/\./g, '/')).split('/').pop().replace(/\.\w+$/, '')); if (out.size > 200) break; }
  return [...out];
}

export async function runCodeTools({ root, rules, enginesDir, job }) {
  const { profiles = [], modules = [], natives = [], depth = 1, window = 8, low = [], names } = job;
  const lowSet = new Set(low), out = { findings: [], traces: {}, notes: 0, ran: [], failed: [], limits: [], imports: {} };
  const files = names.map((name) => ({ name, buf: fs.readFileSync(path.join(root, name)) }));
  const texts = [];
  for (const f of files) {
    const text = textOf(f.buf); if (text !== null) texts.push({ name: f.name, text });
    if (depth >= 2) for (const v of hiddenViews(f.name, f.buf, text, out.limits)) {
      const dest = path.join(root, v.name);
      if (!path.resolve(dest).startsWith(root + path.sep)) continue;
      try { fs.mkdirSync(path.dirname(dest), { recursive: true }); fs.writeFileSync(dest, v.text, { flag: 'wx' }); texts.push(v); } catch { out.limits.push({ file: v.name, reason: 'Could not be placed in the box.' }); }
    }
  }
  const add = (tool, rule, severity, file, line, detail, extra = {}) => {
    if (sev(severity) === 'info' || NOTE.test(rule) || /\(inventory/.test(detail || '')) { out.notes++; return; }
    out.findings.push({ tool, rule, cls: extra.cls || classOf(rule), severity: sev(severity), file, line: line || 0, detail, ...extra });
  };
  const run = async (id, fn) => { try { if ((await fn()) !== false) out.ran.push(id); } catch (e) { out.failed.push({ id, reason: String(e?.message || e).slice(0, 200) }); } };

  if (natives.includes('source-scan')) await run('source-scan', async () => {
    const langs = await engine(enginesDir, 'scan-langs.mjs');
    for (const t of texts) {
      out.imports[t.name] = importsOf(t.text);
      for (const f of readFlaws(t.text, t.name, { depth, window, low: lowSet.has(t.name) })) add('source-scan', f.cls, f.severity, t.name, f.line, f.detail, { cls: f.cls, fix: f.fix, confidence: f.confidence, ...(f.via ? { via: f.via } : {}) });
      if (!langs) continue;
      const set = langs.detectLangs(t.name, t.text.slice(0, 16384)), sc = langs.createLineScanner(t.name, set);
      t.text.split('\n').forEach((l, i) => sc.line(l, i + 1));
      if (set.has('html')) langs.htmlFindings(t.text, t.name, sc);
      for (const f of [...sc.finish(), ...langs.multilineFindings(t.text, t.name, set), ...langs.manifestFindings(t.text, t.name)]) {
        const line = Number(/:(\d+)$/.exec(f.location || '')?.[1]) || 0;
        add('source-scan', f.rule, f.severity, t.name, line, f.detail);
      }
    }
    if (depth >= 2) for (const f of crossFileFlaws(texts, { window })) add('source-scan', f.cls, f.severity, f.file, f.line, f.detail, { cls: f.cls, fix: f.fix, confidence: 'high', ...(f.sink ? { sink: f.sink } : {}) });
    if (!langs) throw new Error('The every-language rule file is missing from this build; only the main reader ran.');
  });
  if (natives.includes('rea-inspection')) await run('rea-inspection', async () => {
    const rea = await engine(enginesDir, 'rea.mjs');
    if (!rea) throw new Error('REA is missing from this build.');
    for (const t of texts) for (const f of rea.scanText(t.text, t.name).findings) add('rea-inspection', f.rule, /remote_code|hidden_code\.(?:decode|taint)/.test(f.rule) ? 'high' : 'low', t.name, f.line, `This code ${f.why}.`);
  });
  if (natives.includes('format-inspection')) await run('format-inspection', () => {
    for (const f of files) for (const x of formatFlaws(f.buf, f.name)) add('format-inspection', x.cls, x.severity, f.name, x.line, x.detail, { cls: x.cls, fix: x.fix, confidence: x.confidence });
    for (const f of files) if (f.buf.length) for (const l of inspectAgnostic(f.buf, path.basename(f.name)).limitations) if (/active|JavaScript|encrypted|not available|unsupported|Opaque/i.test(l)) out.limits.push({ file: f.name, reason: l });
  });

  // Each file is read and laid out once, for all named tools.
  const views = profiles.length ? texts.map((t) => fileView(t.name, t.text, { window })) : [], tree = profiles.length ? openTree(root) : null;
  for (const id of profiles) await run(id, () => {
    if (!profileById(id)) throw new Error('No analyzer profile is registered for this tool.');
    const own = copies(); // each tool's translated patterns go when it is done
    for (const v of views) for (const f of readChecks(checksFor(id), v, { own })) add(id, f.cls, f.severity, v.name, f.line, f.detail, { cls: f.cls, fix: f.fix, confidence: f.confidence });
    for (const f of analyzeBoxedTree(root, id, tree)) {
      if (TRACE.test(f.id)) { (out.traces[f.file] ??= []).push(id); continue; }
      if (f.id === 'boxed-content-not-verified' || f.id === 'boxed-specialized-check-not-verified') { out.limits.push({ file: f.file, reason: f.detail }); continue; }
      if (/^boxed-sudoers-/.test(f.id) && !sudoPolicy(f.file, texts.find((t) => t.name === f.file)?.text)) continue;
      add(id, f.id, f.severity, f.file, f.line, f.detail, f.fix ? { fix: f.fix } : {});
    }
  });
  if (modules.length) {
    const found = {};
    const ctx = { root, scratch: root, rules, platform: 'any', extra: [], write: () => false, remove: () => false, probeWritable: () => false };
    for (const m of new Set(modules.flatMap((x) => x.modules))) { try { found[m] = await (await import(`./modules/${m}.mjs`)).scan(ctx); } catch (e) { found[m] = e; } }
    for (const { id, modules: ms } of modules) await run(id, () => {
      for (const m of ms) { if (found[m] instanceof Error) throw found[m]; for (const f of found[m]) { const [, file, line] = /^(.*?)(?::(\d+))?$/.exec(f.file || ''); add(id, f.id, f.severity, file, Number(line) || 0, f.detail); } }
    });
  }
  return out;
}
export { langOf };
