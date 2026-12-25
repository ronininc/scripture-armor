// Proves the named tools' flaw checks. Used by tool-flaws.test.mjs, and by hand:
//
//   node test/helpers/tool-flaws.mjs <family>                 its samples, its wording, and its speed on hostile input
//   node test/helpers/tool-flaws.mjs <family> --code <folder> what it reports in real code: every hit there is a false alarm or a real flaw
//   node test/helpers/tool-flaws.mjs <family> --held-out [folder]  samples written by someone who had not seen the checks: found and missed
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { CLASSES } from '../../tools/ronin/code-flaws/code-flaws.mjs';
import { copies, fewerBlanks, fileView, NEAR, readChecks } from '../../tools/ronin/tool-flaws/reader.mjs';
import { textOf } from '../../tools/ronin/scanner-box/code-tools.mjs';
import { cvss } from '../../bounty.mjs';

const FIXTURES = new URL('../fixtures/tool-flaws/', import.meta.url);
export const samplesOf = async (family, kind = '') => { const f = new URL(`${kind}${family}.mjs`, FIXTURES); return fs.existsSync(f) ? (await import(f)).default : {}; };
const find = (checks, [name, text], own) => readChecks(checks, fileView(name, text), { own });
const show = (f) => (f.length ? f.map((x) => `${x.cls} on line ${x.line}`).join(', ') : 'nothing');

/** What is wrong with one tool's checks and samples, in words. Empty when all is proven. */
export function prove(id, checks = [], samples = { bad: [], good: [] }) {
  const bad = [], say = (t) => bad.push(`${id}: ${t}`), { bad: planted = [], good: safe = [] } = samples, own = copies(); // the room this tool's translated patterns take is free again afterwards
  if (!checks.length) say('has no check');
  if (planted.length < 2) say('needs two or more planted flaws'); if (safe.length < 2) say('needs two or more safe versions');
  const fired = new Set();
  for (const s of planted) {
    const got = find(checks, s, own); if (!got.some((f) => f.line === s[2])) say(`missed the flaw planted in ${s[0]} line ${s[2]}; found ${show(got)}`);
    for (const c of checks) if (find([c], s, own).length) fired.add(c);
  }
  checks.forEach((c, i) => { if (!fired.has(c)) say(`check ${i + 1} (${c.cls}) is not proven by any planted flaw`); });
  for (const s of safe) { const got = find(checks, s, own); if (got.length) say(`false alarm in ${s[0]}: ${show(got)}`); }
  return bad;
}
/** Wording and shape. A finding is read by someone who is not a programmer. */
export function lint(id, checks = [], classes = {}) {
  const bad = [], say = (i, t) => bad.push(`${id} check ${i + 1}: ${t}`), res = (c) => [c.re, c.need, c.not, c.file, c.fileHas, c.fileLacks, c.near?.has, c.near?.lacks, c.block?.has, c.block?.lacks].filter((x) => x !== undefined);
  const known = new Set(['cls', 'severity', 'confidence', 'detail', 'fix', 'in', 'file', 're', 'need', 'not', 'near', 'block', 'fileHas', 'fileLacks']);
  checks.forEach((c, i) => {
    for (const k of Object.keys(c)) if (!known.has(k)) say(i, `unknown key ${k}`);
    if (!CLASSES.includes(c.cls) && !classes[c.cls]) say(i, `class ${c.cls} is not described in classes`);
    if (!['low', 'medium', 'high', 'critical'].includes(c.severity)) say(i, 'severity'); if (c.confidence && !['low', 'medium', 'high'].includes(c.confidence)) say(i, 'confidence');
    if (!c.in && !c.file) say(i, 'needs in or file'); if (!(c.re instanceof RegExp)) say(i, 'needs re');
    if (!res(c).every((r) => r instanceof RegExp && !/[gy]/.test(r.flags))) say(i, 'patterns are plain regular expressions without g or y');
    if (!(c.detail?.length >= 40 && c.detail.length <= 240 && c.detail.endsWith('.'))) say(i, `detail must be 40 to 240 characters and end with a full stop (${c.detail?.length})`);
    if (!(c.fix?.length >= 10 && c.fix.length <= 180 && c.fix.endsWith('.'))) say(i, `fix must be 10 to 180 characters and end with a full stop (${c.fix?.length})`);
  });
  return bad;
}
export function lintClass(cls, info) {
  const bad = [];
  if (!/^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$/.test(cls)) bad.push(`${cls}: use-this-form`); if (CLASSES.includes(cls)) bad.push(`${cls}: the code reader already has this class; leave it out of classes`);
  if (!(info?.title?.length >= 6 && info.title.length <= 60)) bad.push(`${cls}: title`); if (!/^CWE-\d+$/.test(info?.cwe || '')) bad.push(`${cls}: cwe`);
  if (!/^AV:[NALP]\/AC:[LH]\/PR:[NLH]\/UI:[NR]\/S:[UC]\/C:[HLN]\/I:[HLN]\/A:[HLN]$/.test(info?.cvss || '') || !(cvss(info.cvss) > 0)) bad.push(`${cls}: cvss`);
  if (!(info?.how?.length >= 40 && info.how.length <= 260 && info.how.endsWith('.'))) bad.push(`${cls}: how, 40 to 260 characters, how someone gets in`);
  return bad;
}
// Milliseconds of work, not of waiting: other tests may run at the same time.
const worked = () => { const { user, system } = (process.threadCpuUsage ?? process.cpuUsage)(); return (user + system) / 1000; };
// The best of up to three tries, or the first that is quick enough.
const fastest = (r, text, enough) => { let best = Infinity; for (let k = 0; k < 3 && best > enough; k++) { const t0 = worked(); r.test(text); best = Math.min(best, worked() - t0); } return best; };
/** Patterns that slow down on hostile text: one thing over and over, on one line and on many, and whole samples in a row. */
export function stalls(id, checks = [], samples = {}) {
  const bad = [], seeds = [' ', '\t', 'a', '0', '"', "'", '(', ')', ',', '=', '-', '_', '.', '/', ':', '{', '}', '<', '<a ', 'a ', 'a=', 'a,', '"a" ', '\n', ' \n', 'a\n', '- ', ...(samples.bad || []).flatMap(([, t]) => [t + '\n', ...t.split('\n').filter((l) => l.trim()).flatMap((l) => [l + ' ', l + '\n'])])];
  const own = copies(), made = new Map(), textOfSize = (s, size) => { const key = `${size} ${s}`; let x = made.get(key); if (x === undefined) made.set(key, x = fewerBlanks((size === 4000 && !s.split('\n')[0].trim() ? 'a' : '') + s.repeat(Math.ceil(size / s.length)).slice(0, size)).split('\n').slice(0, size === 4000 ? 61 : Infinity).join('\n')); return x; }; // each text is made once
  // Only text that can reach a pattern counts: the reader shortens endless blanks, and a statement never begins with an empty line or has more than 61.
  checks.forEach((c, i) => {
    for (const [part, r, size, limit] of [['re', c.re, 4000, 40], ['need', c.need, 4000, 40], ['not', c.not, 4000, 40], ['near', c.near?.has, NEAR, 150], ['near', c.near?.lacks, NEAR, 150], ['block', c.block?.has, 60000, 250], ['block', c.block?.lacks, 60000, 250], ['fileHas', c.fileHas, 200000, 600], ['fileLacks', c.fileLacks, 200000, 600]]) if (r) for (const s of seeds) {
      const text = textOfSize(s, size), quick = limit / 250;
      // A quarter of it first: what is quick there is not slow in full, unless its time grows with the fourth power.
      const first = fastest(own(r), text.slice(0, text.length >> 2), quick); if (first <= quick) continue;
      const best = first > limit ? first : fastest(own(r), text, limit); if (best > limit) { bad.push(`${id} check ${i + 1}: ${part} takes ${Math.round(best)} ms on ${size} characters of ${JSON.stringify(s.slice(0, 30))}`); break; }
    }
  });
  return bad;
}
/** Every hit in a folder of real code. */
export function sweep(folder, tools) {
  const hits = new Map(); let files = 0, bytes = 0; const t0 = performance.now();
  const walk = (d) => {
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      const p = path.join(d, e.name);
      if (e.isDirectory()) { if (e.name !== '.git') walk(p); continue; }
      if (!e.isFile() || fs.statSync(p).size > 1048576) continue;
      const b = fs.readFileSync(p), text = textOf(b); if (text === null) continue;
      const view = fileView(path.relative(folder, p), text); files++; bytes += b.length;
      for (const [id, checks] of tools) checks.forEach((c, i) => { for (const f of readChecks([c], view)) { const k = `${id} check ${i + 1} (${c.cls})`; if (!hits.has(k)) hits.set(k, []); hits.get(k).push(`${view.name}:${f.line}  ${(view.lines[f.line - 1] || '').trim().slice(0, 140)}`); } });
    }
  };
  walk(folder);
  return { files, mb: bytes / 1048576, seconds: (performance.now() - t0) / 1000, hits: [...hits].sort((a, b) => b[1].length - a[1].length) };
}
export function heldOut(id, checks, samples) {
  const r = { found: 0, missed: [], quiet: 0, alarms: [] }, own = copies();
  // Found means pointed at: within three lines of the planted flaw, not just somewhere in the file.
  for (const s of samples.bad || []) { const got = find(checks, s, own); if (got.some((f) => Math.abs(f.line - s[2]) <= 3)) r.found++; else r.missed.push(`${id} ${s[0]} line ${s[2]}: ${show(got)}`); }
  for (const s of samples.good || []) { const got = find(checks, s, own); if (got.length) r.alarms.push(`${id} ${s[0]}: ${show(got)}`); else r.quiet++; }
  return r;
}

if (process.argv[1] && fs.realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const [name, ...rest] = process.argv.slice(2), opt = (o) => { const i = rest.indexOf(o); return i < 0 ? null : rest[i + 1]; }, from = new URL('../../tools/ronin/tool-flaws/families/', import.meta.url);
  if (!name || !fs.existsSync(new URL(`${name}.mjs`, from))) { console.error(`families: ${fs.readdirSync(from).map((f) => f.replace('.mjs', '')).join(', ')}`); process.exit(2); }
  const fam = await import(new URL(`${name}.mjs`, from)); // only this one, so another family being edited cannot get in the way
  const only = opt('--tool'), tools = Object.entries(fam.checks).filter(([id]) => !only || id === only);
  if (rest.includes('--code')) {
    const r = sweep(path.resolve(opt('--code')), tools); console.log(`${r.files} files, ${r.mb.toFixed(1)} MB, ${r.seconds.toFixed(1)} s`);
    for (const [k, list] of r.hits) { console.log(`\n${String(list.length).padStart(5)}  ${k}`); for (const l of list.slice(0, Number(opt('--show') ?? 4))) console.log(`         ${l}`); }
    if (!r.hits.length) console.log('no hits');
  } else if (rest.includes('--held-out')) {
    const s = await samplesOf(name, `${opt('--held-out') ?? 'held-out'}/`), all = Object.entries(s).filter(([id]) => !only || id === only).map(([id, x]) => heldOut(id, fam.checks[id] ?? [], x)), sum = (k) => all.reduce((n, r) => n + (Array.isArray(r[k]) ? r[k].length : r[k]), 0);
    console.log(`planted flaws found ${sum('found')} of ${sum('found') + sum('missed')}; safe files left alone ${sum('quiet')} of ${sum('quiet') + sum('alarms')}`);
    for (const r of all) { for (const m of r.missed) console.log(`missed       ${m}`); for (const m of r.alarms) console.log(`false alarm  ${m}`); }
  } else {
    const samples = await samplesOf(name), out = [...Object.entries(fam.classes).flatMap(([c, i]) => lintClass(c, i)), ...tools.flatMap(([id, c]) => [...lint(id, c, fam.classes), ...prove(id, c, samples[id]), ...stalls(id, c, samples[id])])];
    for (const l of out) console.log(l);
    console.log(`${out.length ? '✗' : '✓'} ${name}: ${tools.length} tools, ${tools.reduce((n, [, c]) => n + c.length, 0)} checks, ${Object.keys(fam.classes).length} classes, ${tools.reduce((n, [id]) => n + (samples[id]?.bad?.length ?? 0), 0)} planted flaws, ${tools.reduce((n, [id]) => n + (samples[id]?.good?.length ?? 0), 0)} safe versions, ${out.length} problem${out.length === 1 ? '' : 's'}`);
    process.exitCode = out.length ? 1 : 0;
  }
}
