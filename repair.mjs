// Finds the smallest change that makes the slow patterns of one family quick, and proves it on every sample.
//
//   node repair.mjs <family> <finds.jsonl from slow-patterns.mjs>... --root scripture-armor --out repairs.jsonl [--share 1/4 of the tools] [--tool id-ending] [--minutes 45] [--hand file.json]
//
// A loop without an end gets one: * becomes {0,N}. Which loop: the one that takes the most time away on the text that stalled the
// pattern. How far: the largest N that is quick enough. The change is made in the text of the family file, where the pattern
// is written or put together, so one change can repair several patterns. It counts only when
//   every sample of the tools it touches (planted, safe, both held-out folders) gives the same finds as before, and
//   the texts that stalled the pattern, and the ones looked for anew in the changed one, are quick.
// --hand: changes made by hand, [{ old, new }], that are put in first. merge.mjs puts the shares together.
// Nothing is written but the file named with --out.
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { parse, inside, members, machine, kindsOfLetters, loopPlaces, fromPattern, stall, timed, quick, PARTS, sizeOf, linesOf, samplesFor } from './slow-patterns.mjs';
const argv = process.argv.slice(2), opt = (o) => { const i = argv.indexOf(o); return i < 0 ? null : argv[i + 1]; }, family = argv[0], lists = argv.slice(1).filter((a, i, l) => a.endsWith('.jsonl') && !(l[i - 1] ?? '').startsWith('--')), ROOT = path.resolve(opt('--root') ?? 'scripture-armor');
const { fileView, readChecks } = await import(pathToFileURL(path.join(ROOT, 'tools/ronin/tool-flaws/reader.mjs'))), file = path.join(ROOT, 'tools/ronin/tool-flaws/families', `${family}.mjs`), first = fs.readFileSync(file, 'utf8'), started = performance.now(), DEADLINE = +(opt('--minutes') ?? 45) * 60000;
const TARGET = 100, WHOLE_TARGET = 120, out = opt('--out'), say = (o) => { if (out) fs.appendFileSync(out, `${JSON.stringify(o)}\n`); }, log = (...a) => console.log(...a);
const HAND = opt('--hand') && fs.existsSync(opt('--hand')) ? JSON.parse(fs.readFileSync(opt('--hand'), 'utf8')) : [];
const load = (text) => new Function(`${text.replace(/^export const /gm, 'const ')}\nreturn { classes, checks };`)();

// ------------------------------------------------- the file and its changes
const edits = []; // { at, end, now, was } in the first text; sorted
const current = () => { let t = '', p = 0; for (const e of edits) { t += first.slice(p, e.at) + e.now; p = e.end; } return t + first.slice(p); };
for (const { old, new: now } of HAND) { const at = first.indexOf(old); if (at < 0 || first.indexOf(old, at + 1) >= 0) { log(`by hand, but not found once: ${old.slice(0, 120)}`); continue; } let a = 0, b = 0; while (a < Math.min(old.length, now.length) && old[a] === now[a]) a++; while (b < Math.min(old.length, now.length) - a && old.at(-1 - b) === now.at(-1 - b)) b++; edits.push({ at: at + a, end: at + old.length - b, was: old.slice(a, old.length - b), now: now.slice(a, now.length - b) }); edits.sort((x, y) => x.at - y.at); }
/** A place in the changed text, as a place in the first one; or the change it lies in. */
const back = (pos) => { let shift = 0; for (const e of edits) { const from = e.at + shift; if (pos < from) break; if (pos < from + e.now.length) return { edit: e }; shift += e.now.length - (e.end - e.at); } return { at: pos - shift }; };
const withEdits = (more) => { const keep = edits.map((e) => ({ ...e })); for (const m of more) edits.push({ at: m.at, end: m.at + m.was.length, was: m.was, now: m.now }); edits.sort((a, b) => a.at - b.at); return () => { edits.length = 0; edits.push(...keep); }; };
const WINDOWS = [80, 50, 30, 20, 16, 12, 8, 6, 5, 4, 3, 2, 1, 0].flatMap((a) => [40, 25, 16, 12, 8, 6, 4, 2, 0].map((b) => [a, b])).filter(([a, b]) => a + b > 2).sort((x, y) => y[0] + y[1] - x[0] - x[1]);
/** Where in the file a loop of a pattern is written: the longest piece of the pattern around it that is found there. */
function spots(text, source, loop) {
  const q = source.slice(loop.qs, loop.e);
  for (const [a, b] of WINDOWS) {
    if (loop.qs - a < 0 && a > 20) continue; const from = Math.max(0, loop.qs - a), w = source.slice(from, loop.e + b), list = []; for (let i = text.indexOf(w); i >= 0 && list.length < 60; i = text.indexOf(w, i + 1)) list.push(i + loop.qs - from); if (list.length) return { list, q, wide: w.length };
  }
  return { list: [], q, wide: 0 };
}

// -------------------------------------------------------------- the samples
const samples = await samplesFor(family), views = new Map(), viewsOf = (id) => { if (!views.has(id)) views.set(id, (samples[id] ?? []).map(([n, t]) => { const v = fileView(n, t); v.statements; return [n, v]; })); return views.get(id); };
const findsOf = (id, c) => viewsOf(id).map(([, v]) => readChecks([c], v).map((f) => `${f.cls} ${f.severity} ${f.line}`).join(',')), before = new Map(), source0 = load(first), sameAs = (id, i, c) => { const key = `${id} ${i}`; if (!before.has(key)) before.set(key, findsOf(id, source0.checks[id][i])); const now = findsOf(id, c), was = before.get(key); for (let k = 0; k < now.length; k++) if (now[k] !== was[k]) return `${viewsOf(id)[k][0]}: ${was[k] || 'nothing'} became ${now[k] || 'nothing'}`; return ''; };
const print = (c) => PARTS(c).map(([p, r]) => `${p}/${r.source}/${r.flags}`).join('\n'), changedIn = (a, b) => { const l = []; for (const [id, list] of Object.entries(b)) list.forEach((c, i) => { if (print(a[id][i]) !== print(c)) l.push([id, i, c]); }); return l; };

// --------------------------------------------------------------- the loops
const wide = (x, flags) => { const u = new Uint8Array(300); (function go(y) { if (y.t === 'set') { const m = members(y.src, flags); for (let k = 0; k < m.length; k++) u[k] |= m[k]; } else if (!(y.t === 'group' && /^n?l[ab]$/.test(y.kind))) inside(y).forEach(go); })(x); return u; };
/** The most letters one round of a loop can take. */
const longest = (x) => (x.t === 'set' ? 1 : x.t === 'as' ? 0 : x.t === 'ref' ? 99 : x.t === 'alt' ? Math.max(...x.alts.map(longest)) : x.t === 'seq' ? x.items.reduce((n, y) => n + longest(y), 0) : x.t === 'group' ? (/^n?l[ab]$/.test(x.kind) ? 0 : longest(x.body)) : x.max === Infinity ? 99 : x.max * longest(x.body));
// How short an end may get, for each sort of loop: blanks, words and names, anything on a line, and rounds of something longer.
const ORDER = ['rounds', 'wide', 'narrow', 'blank'], LADDER = { blank: [200, 100, 60, 40, 30, 20], narrow: [1000, 400, 200, 120, 80, 60, 40], wide: [5000, 3000, 2000, 1500, 1000, 600, 400, 300, 200, 160, 120, 100, 80], rounds: [200, 100, 60, 40, 24, 16, 12, 10, 8, 6, 5] }, LEVELS = 13, atLevel = (l, k) => LADDER[l.sort][Math.min(k, LADDER[l.sort].length - 1)];
function loopsOf(source, flags) { const list = []; (function go(x) { if (x.t === 'q' && x.max > 5) list.push(x); inside(x).forEach(go); })(parse(source).tree); return list.map((x) => { const u = wide(x.body, flags), n = u.reduce((p, q) => p + q, 0), sort = longest(x.body) > 2 ? 'rounds' : u[32] && n <= 9 && !u[97] ? 'blank' : n < 80 ? 'narrow' : 'wide'; return { ...x, takes: u, sort }; }); }
const bounded = (l, n) => `{${l.min},${Math.max(l.min, n)}}${l.lazy ? '?' : ''}`, endOf = (l, k) => { const n = atLevel(l, k); return n >= l.max ? null : bounded(l, n); };
const swap = (source, list, k) => { let t = '', p = 0; for (const l of [...list].sort((x, y) => x.qs - y.qs)) { t += source.slice(p, l.qs) + (endOf(l, k) ?? source.slice(l.qs, l.e)); p = l.e; } return t + source.slice(p); };
const fullText = (h, part, c) => { const size = sizeOf(part), br = h.v.split('\n').length - 1, most = br ? Math.floor(linesOf(part, c) / br) : Infinity; return (len = size) => h.u + h.v.repeat(Math.max(1, Math.min(most, Math.floor((len - h.u.length - h.z.length) / h.v.length)))) + h.z; };
const goalOf = (part) => (part.startsWith('file') && part !== 'file' ? WHOLE_TARGET : TARGET);
const slowest = (r, hits, part, c, limit = 1500) => { let worst = [0, null]; for (const h of hits) { const s = fullText(h, part, c)(); let t = timed(r, s, limit); if (t > goalOf(part) && t !== Infinity) t = Math.min(t, timed(r, s, limit)); if (t > worst[0]) worst = [t, h]; if (t === Infinity) break; } return worst; };

/** Where the bracket that opens at o closes; signs behind \ and in [sets] do not count. */
const closes = (t, o) => { let d = 0; for (let q = o; q < t.length; q++) { if (t[q] === '\\') { while (t[q + 1] === '\\') q++; q++; } else if (t[q] === '[') { for (q++; q < t.length && t[q] !== ']'; q++) if (t[q] === '\\') { while (t[q + 1] === '\\') q++; q++; } } else if (t[q] === '(') d++; else if (t[q] === ')' && !--d) return q; } return -1; };
/** Is the group that ends here one letter long, apart from looks around? Then its rounds are letters. */
function oneLetter(before) {
  let o = before.length - 1; for (let q = o - 1; q >= 0; q--) if (before[q] === '(' && closes(before, q) === before.length - 1) { o = q; break; } let t = before.slice(o + 1, -1).replace(/^\?:/, '');
  for (let n = 0; n < 20; n++) { const m = /\(\?<?[=!]/.exec(t); if (!m) break; const e = closes(t, m.index); if (e < 0) return false; t = t.slice(0, m.index) + t.slice(e + 1); }
  const one = String.raw`(?:\\{1,2}[a-zA-Z]|\[(?:\\.|[^\]\\])*\]|\.|[^\\[\]()*+?{}|])`; return new RegExp(`^${one}{1,2}(?:\\|${one}{1,2})*$`).test(t);
}
/** Every loop written in the lines of one check, and in the constants and helpers those lines use. */
function written(text, tool, c) {
  const from = text.search(new RegExp(`['"]${tool}['"]\\s*:`)), stop = text.slice(from + 10).search(/\n  ['"][\w-]+['"]\s*:|\n\};/), end = stop < 0 ? text.length : from + 10 + stop, plain = (c.detail ?? '').split(/['"\\`]/).sort((a, b) => b.length - a.length)[0].slice(0, 60), own = text.slice(from, end), d = plain.length > 20 ? own.indexOf(plain) : -1, single = d >= 0 && own.indexOf(plain, d + 1) < 0, head = single ? Math.max(own.lastIndexOf('cls:', d), 0) : 0, ranges = [[from + head, from + (single ? d : own.length)]], seen = new Set();
  for (let k = 0; k < ranges.length && k < 40; k++) for (const [w] of text.slice(...ranges[k]).matchAll(/\b[A-Za-z_]\w{1,}\b/g)) { if (seen.has(w)) continue; seen.add(w); const at = text.search(new RegExp(`^(?:const|let|function) (?:\\{[^}\\n]*\\b)?${w}\\b`, 'm')); const at2 = at >= 0 ? at : text.search(new RegExp(`^const [^\\n]*[,{] ?${w} = `, 'm')); if (at2 < 0) continue; const z = text.slice(at2 + 5).search(/\n(?:const|let|function|export|\/\/|for)\b|\n\/\//); ranges.push([at2, z < 0 ? text.length : at2 + 5 + z]); }
  const list = [], had = new Set(); for (const [a, b] of ranges) for (const m of text.slice(a, b).matchAll(/([*+]|\{(\d+),(\d*)\})(\??)/g)) {
    const at = a + m.index, before = text.slice(Math.max(0, at - 200), at); if (had.has(at) || /(?:^|[^\\])[(|?*+{,\s]$/.test(before)) continue; const min = m[2] ? +m[2] : m[1] === '+' ? 1 : 0, max = m[2] ? (m[3] ? +m[3] : Infinity) : Infinity; if (max < 6) continue; had.add(at);
    let sort = 'narrow'; if (/\)$/.test(before)) sort = oneLetter(text.slice(Math.max(0, at - 1200), at)) ? 'wide' : 'rounds'; else if (/\\s$/.test(before)) sort = 'blank'; else if (/\\[SDW]$/.test(before)) sort = 'wide'; else if (/\]$/.test(before)) { let o = before.length - 2; while (o > 0 && !(before[o] === '[' && !/(?:^|[^\\])\\$/.test(before.slice(0, o)))) o--; const inner = before.slice(o); sort = inner[1] === '^' || /\\s.*\\S|\\S.*\\s/.test(inner) ? 'wide' : /^\[(?:\\+[stnr]| )+\]$/.test(inner) ? 'blank' : 'narrow'; } else if (/(?:^|[^\\])\.$/.test(before)) sort = 'wide';
    list.push({ at, was: m[0], min, max, lazy: !!m[4], sort });
  }
  return list.slice(0, 260);
}

// ----------------------------------------------------------------- the work
const finds = lists.flatMap((l) => fs.readFileSync(l, 'utf8').split('\n').filter(Boolean).map((x) => JSON.parse(x))).filter((x) => x.part && (!opt('--tool') || x.tool.endsWith(opt('--tool'))));
const [mine1, all1] = (opt('--share') ?? '1/1').split('/').map(Number), order = [...new Set(finds.map((f) => f.tool))].sort(); for (let k = finds.length - 1; k >= 0; k--) if (order.indexOf(finds[k].tool) % all1 !== mine1 - 1) finds.splice(k, 1);
const weight = (f) => (f.ms === 'doubles' ? 1e12 : f.ms); finds.sort((a, b) => weight(b) - weight(a)); log(`${family}: ${finds.length} finds to repair`);
const results = [], isBlank = (v) => /^[^\S\n]+$/.test(v);
/** A length of the stalling text at which the pattern takes some time, but not long. */
function probe(r, h, part, c) { const make = fullText(h, part, c); let len = sizeOf(part), t = timed(r, make(), 300); if (t !== Infinity && t < 80) return [make(), t]; let lo = h.u.length + h.z.length + h.v.length * 4, hi = len; for (let k = 0; k < 24 && hi - lo > h.v.length; k++) { const mid = hi / lo > 4 ? Math.sqrt(lo * hi) : (lo + hi) / 2, x = timed(r, make(Math.ceil(mid)), 300); if (x > 80) hi = mid; else { lo = mid; if (x > 15) break; } } const s = make(Math.ceil(lo)); return [s, Math.min(timed(r, s, 300), timed(r, s, 300))]; }
function repair(f) {
  const i = f.check - 1, get = (checks = load(current()).checks) => { const c = checks[f.tool][i]; return [c, PARTS(c).find(([p]) => p === f.part)[1]]; }, goal = goalOf(f.part), old = load(current()).checks, keep = edits.map((e) => ({ ...e })), undoAll = () => { edits.length = 0; edits.push(...keep); };
  let [c, r] = get(old), hits = f.hits.filter((h) => !isBlank(h.v)); if (!hits.length) hits = [...f.hits];
  let [t, h] = slowest(r, hits, f.part, c); const start = t; if (t <= goal) return { how: 'already', ms: t }; const mine = new Map(), why = []; // mine: where in the first text -> what the loop is
  const level = new Map(), put = () => { undoAll(); for (const [at, l] of mine) { const now = endOf(l, level.get(at)) ?? l.was, e = edits.find((x) => x.at === at); if (e) { const had = /,(\d+)\}/.exec(e.now); if (!had || +had[1] > atLevel(l, level.get(at))) e.now = now; } else edits.push({ at, end: at + l.was.length, was: l.was, now }); } edits.sort((x, y) => x.at - y.at); }, all = (k) => { for (const at of mine.keys()) level.set(at, k); put(); };
  const close = () => { // one loop after the other gets a short end, until every text is quick
    for (let step = 0; step < 14; step++) {
      [c, r] = get(); [t, h] = slowest(r, hits, f.part, c, 500); if (t <= goal) return true; const [s, base] = probe(r, h, f.part, c); if (base < 0.05) { why.push('too quick to see what helps'); return false; }
      const loops = loopsOf(r.source, r.flags), letters = [...new Set(h.v)].map((x) => x.charCodeAt(0)).filter((k) => k < 128), some = loops.filter((l) => endOf(l, LEVELS) && letters.some((k) => l.takes[k])), by = (key) => { const m = new Map(); for (const l of some) { const k = key(l); if (!m.has(k)) m.set(k, []); m.get(k).push(l); } return [...m.values()].slice(0, 300); }; let best = null;
      for (const groups of [by((l) => r.source.slice(Math.max(0, l.qs - 14), l.e + 3)), by((l) => r.source.slice(l.s, l.e)), [some]]) { for (const g of groups) { let x; try { const q = new RegExp(swap(r.source, g, LEVELS), r.flags); x = timed(q, s, 300); if (x < base * 0.9) x = Math.min(x, timed(q, s, 300)); } catch { continue; } if (!best || x < best.x * 0.92) best = { x, g }; } if (best && best.x < base * 0.8) break; }
      if (!best || best.x > base * 0.92) { why.push(`no end helps (${base.toFixed(1)} ms, best ${best ? best.x.toFixed(1) : "-"}) on ${JSON.stringify(h.u.slice(-40))} + ${JSON.stringify(h.v.slice(0, 60))}`); return false; }
      // Where that loop is written: a piece can stand in the file more than once, so each place is tried.
      const text = current(), done = new Set(); let any = false;
      for (const l of best.g) { const sp = spots(text, r.source, l), expected = swap(r.source, [l], LEVELS), was = r.source.slice(l.qs, l.e); let pick = null; if (sp.list.some((at) => done.has(at))) continue;
        for (const at of sp.list.slice(0, 40)) { const b0 = back(at); if (b0.edit) { if (b0.edit.now === was) pick = { at: b0.edit.at, was: b0.edit.was, sure: true }; else continue; } else { const undo = withEdits([{ at: b0.at, was, now: endOf(l, LEVELS) }]); let q = null; try { q = get()[1]; } catch { /* no longer a pattern */ } undo(); if (!q || q.source === r.source) continue; if (q.source === expected) pick = { at: b0.at, was, sure: true }; else { const x = timed(q, s, 300); if (!pick || x < pick.x) pick = { at: b0.at, was, x }; } } if (pick?.sure) { done.add(at); break; } if (sp.list.length === 1) done.add(at); }
        if (pick) { mine.set(pick.at, { min: l.min, max: l.max, lazy: l.lazy, sort: l.sort, was: pick.was }); any = true; } }
      // Put together in a way that leaves no such piece: every loop written in the lines of this check, and in what they use, is tried by what it does.
      if (!any) { let pick = null; const count0 = changedIn(old, load(current()).checks).length; for (const l of written(text, f.tool, c)) { const b0 = back(l.at); if (b0.edit || mine.has(b0.at)) continue; const now = endOf(l, LEVELS); if (!now) continue; const undo = withEdits([{ at: b0.at, was: l.was, now }]); let q = null, n = 0; try { const next = load(current()).checks; q = get(next)[1]; if (q.source !== r.source) n = changedIn(old, next).length - count0; } catch { /* it was no loop */ } undo(); if (!q || q.source === r.source) continue; const x = timed(q, s, 300); if (x < base * 0.8 && (!pick || x < pick.x * 0.7 || (x < pick.x * 1.3 && n < pick.n))) pick = { x, n, at: b0.at, l }; } if (pick) { mine.set(pick.at, { ...pick.l }); any = true; } }
      if (!any) { why.push(`not found in the file: ${best.g.slice(0, 2).map((l) => r.source.slice(Math.max(0, l.qs - 24), l.e + 6)).join(' and ')}`); return false; } all(LEVELS);
    }
    why.push('too many loops'); return false;
  };
  const fine = () => { put(); let q, cc; try { [cc, q] = get(); } catch (e) { why.push(e.message); return null; } const [x] = slowest(q, hits, f.part, cc, goal * 5); return x <= goal ? x : null; };
  const other = () => { const now = load(current()).checks; for (const [id, k, cc] of changedIn(old, now)) { const bad = sameAs(id, k, cc); if (bad) return `${id} check ${k + 1}: ${bad}`; } return ''; };
  for (let round = 0; round < 8; round++) {
    all(LEVELS); if (!close()) { undoAll(); return { how: 'by hand', why: why.join('; '), ms: start }; }
    // Which of them are needed at all, then how far the ends can be: all together, then each on its own.
    all(LEVELS); for (const at of [...mine.keys()]) { if (mine.size < 2) break; const l = mine.get(at); mine.delete(at); if (fine() === null) mine.set(at, l); }
    let after = null, bad = '', k = 0; for (; k <= LEVELS; k++) { all(k); after = fine(); if (after === null) continue; bad = other(); if (!bad) break; } if (k > LEVELS) { undoAll(); return { how: 'by hand', why: bad ? `other finds: ${bad}` : 'no end is quick enough', ms: start }; }
    if (mine.size > 1) { for (const [at, l] of [...mine].sort((x, y) => ORDER.indexOf(x[1].sort) - ORDER.indexOf(y[1].sort))) for (let e = Math.min(level.get(at), LADDER[l.sort].length - 1); e > 0; e--) { level.set(at, e - 1); if (fine() === null || other()) { level.set(at, e); break; } } after = fine() ?? after; }
    [c, r] = get(); const m = machine(r.source, r.flags), reps = kindsOfLetters(m), fresh = []; for (const [u, v] of fromPattern(m, reps, loopPlaces(m, 60))) { if (isBlank(v)) continue; const br = v.split('\n').length - 1; for (const z of ['\u0001', '']) { const y = stall(r, u, v, z, { size: sizeOf(f.part), most: br ? Math.floor(linesOf(f.part, c) / br) : Infinity, limit: goal * 1.6 }); if (y) { fresh.push({ u, v, z, ms: y.ms === Infinity ? 'doubles' : y.ms }); break; } } if (fresh.length > 2) break; }
    const touched = changedIn(old, load(current()).checks).map(([id, k]) => `${id} ${k + 1}`), result = { how: 'changed', ms: start, after, touched, edits: [...mine.keys()].map((at) => ({ ...edits.find((e) => e.at === at) })) };
    if (!fresh.length) return result; if (round === 7) return { ...result, how: 'part', why: `still slow on ${JSON.stringify(fresh[0].v)}` }; hits.push(...fresh);
  }
}

for (const f of finds) {
  if (performance.now() - started > DEADLINE) { log('time is up'); break; }
  if (f.reader && f.other && f.other.ms < 200) { say({ family, tool: f.tool, check: f.check, part: f.part, also: f.also, time: f.ms, how: 'the reader' }); results.push({ f, x: { how: 'the reader' } }); continue; } if (!f.reader) { results.push({ f, x: { how: 'out of reach' } }); continue; }
  let x; const t0 = performance.now(); try { x = repair(f); } catch (e) { x = { how: 'by hand', why: `${e.message}` }; } results.push({ f, x }); const o = { family, tool: f.tool, check: f.check, part: f.part, also: f.also, time: f.ms, whole: f.whole, u: f.u, v: f.v, z: f.z, kinds: f.kinds, reader: f.reader, ...x }; say(o);
  log(`${f.tool.replace('colosseum-', '')} ${f.check} ${f.part} (${f.ms === 'doubles' ? 'doubles' : `${(f.ms / 1000).toFixed(1)} s`}): ${x.how}${x.edits ? ` ${x.edits.map((e) => { const [a, b] = [e.at, e.at + e.was.length]; return JSON.stringify(first.slice(Math.max(0, a - 24), b)) + ' -> ' + e.now; }).join('; ')}` : ''}${x.why ? ` (${x.why})` : ''}${Number.isFinite(x.after) ? ` ${x.after.toFixed(0)} ms` : ''} [${((performance.now() - t0) / 1000).toFixed(0)} s]`);
}
let differ = 0; const lastChecks = load(current()).checks, touched = changedIn(source0.checks, lastChecks); for (const [id, i, c] of touched) { const bad = sameAs(id, i, c); if (bad) { differ++; log(`DIFFERENT ${id} ${i + 1}: ${bad}`); } }
const count = (h) => results.filter(({ x }) => x.how === h).length; say({ family, final: edits });
log(`${family}: ${results.length} of ${finds.length} finds, ${count('changed')} changed, ${count('already')} quick through another change, ${count('part')} in part, ${count('by hand')} by hand, ${count('the reader')} end with the changed reader, ${count('out of reach')} no file can get there; ${edits.length} places in the file; ${touched.length} checks touched, ${differ} with other finds on the samples; ${((performance.now() - started) / 1000).toFixed(0)} s`);
