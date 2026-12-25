// Looks for regular expressions that a hostile file could stall, in one family of tool checks.
//
//   node slow-patterns.mjs <family or file.mjs> [share, like 3/8] [--tool id-ending] [--root scripture-armor] [--out file] [--light] [--reader2 file]
//
// Two kinds of slow are looked for:
//   (a) time that doubles with every one more of something          (exponential)
//   (b) time that grows with the square, the cube ... of the text   (a trigger and then thousands of one thing)
// Every pattern a check can hold is looked at: file, re, need, not, near.has/lacks, block.has/lacks, fileHas, fileLacks.
// The texts come from two sides:
//   the pattern itself  the shortest way into each of its loops, and then what can be repeated there: every letter the
//                       loop tells apart, once around each loop it stands in, the way on to the next loop, the whole way in
//   the samples         planted, safe and held-out ones, cut at each word and at the place where each loop begins, and
//                       then the things pump.mjs, long.mjs and long2.mjs repeated
// Time is processor time, with a limit per try (node:vm). A few pieces first, then more; what grows is measured further and
// carried on to the full length a text can have there. Last, each find is put into a real file and given to the reader,
// which shortens blanks and cuts statements: only what still stalls there is a real one ("through the reader").
// Nothing here opens a network, starts a program or writes outside the file named with --out.
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath, pathToFileURL } from 'node:url';

// ------------------------------------------------------------ what is given
const argv = process.argv.slice(2), opt = (o) => { const i = argv.indexOf(o); return i < 0 ? null : argv[i + 1]; }, LIGHT = argv.includes('--light');
const HERE = path.dirname(fileURLToPath(import.meta.url)), ROOT = path.resolve(opt('--root') ?? path.join(HERE, 'scripture-armor')), TOOLS = path.join(ROOT, 'tools/ronin/tool-flaws'), FIX = path.join(ROOT, 'test/fixtures/tool-flaws');
const NOW = await import(pathToFileURL(path.join(TOOLS, 'reader.mjs'))), { fileView, readChecks, wordsOf } = NOW, OTHER = opt('--reader2') ? await import(pathToFileURL(path.resolve(opt('--reader2')))) : null; // --reader2: a changed reader, to see what it would end
export const PARTS = (c) => [['file', c.file], ['re', c.re], ['need', c.need], ['not', c.not], ['near.has', c.near?.has], ['near.lacks', c.near?.lacks], ['block.has', c.block?.has], ['block.lacks', c.block?.lacks], ['fileHas', c.fileHas], ['fileLacks', c.fileLacks]].filter(([, r]) => r);
// The longest text each place can get, and how many line ends can stand in it. A path is as long as macOS allows one.
export const sizeOf = (part) => (part === 'file' ? 1000 : part.startsWith('near') ? 60000 : part.startsWith('block') ? 100000 : part.startsWith('file') ? 1000000 : 4000);
export const linesOf = (part, c) => (part.startsWith('near') ? 60 + (c.near.before ?? 0) + (c.near.after ?? 0) : part.startsWith('block') ? 3000 : part.startsWith('file') && part !== 'file' ? Infinity : 60);
const SLOW = 200, WORTH = 120, SAMPLE_TIME = 8000; // milliseconds: reported from here on; looked at further from here on

// ------------------------------------------------------------------- time
const box = vm.createContext({ r: null, s: '', f: null }), test = new vm.Script('r.test(s)'), call = new vm.Script('f()');
const cpu = () => { const { user, system } = (process.threadCpuUsage ?? process.cpuUsage)(); return (user + system) / 1000; };
const limited = (script, limit) => { for (let wait = limit; ; wait *= 5) { const a = cpu(); try { script.runInContext(box, { timeout: wait }); } catch (e) { if (!/timed out/.test(String(e?.message))) throw e; if (cpu() - a > limit * 0.8 || wait > limit * 100) return Infinity; continue; } return cpu() - a; } }; // the clock of the limit also runs while others use the machine
export const quick = (r, s) => { const a = performance.now(); r.test(s); return performance.now() - a; };
export const timed = (r, s, limit) => { box.r = r; box.s = s; return limited(test, limit); };
export const timedCall = (f, limit) => { box.f = f; return limited(call, limit); };
let tries = 0;
/** What the full text would take: { ms, power or per, seen: [letters, ms] }, or null when it is quick. ms is Infinity when time doubles with every piece. */
export function stall(r, u, v, z, { size, most = Infinity, limit = WORTH }) {
  tries++; const text = (k) => u + v.repeat(k) + z; let last = 0;
  for (const k of [6, 10, 14, 18, 22]) {
    if (k > most) break; const s = text(k); let t = last > 0.02 ? timed(r, s, 1000) : quick(r, s); if (t > 0.3 && t !== Infinity) t = Math.min(t, timed(r, s, 1000));
    if (t > 0.3) {
      const rows = [[k, t]]; for (let j = k + 2; j <= Math.min(k + 14, most) && rows.at(-1)[1] < 60; j += 2) rows.push([j, timed(r, text(j), 1000)]);
      const good = rows.filter(([, x]) => x !== Infinity), a = good[0], b = good.at(-1), per = !good.length ? 9 : good.length < 2 && rows.at(-1)[1] === Infinity ? 3 : b[0] > a[0] ? (b[1] / a[1]) ** (1 / (b[0] - a[0])) : 1;
      if (per > 1.3 && (rows.length > 1 || t === Infinity)) return { ms: Infinity, per, seen: [text(rows.at(-1)[0]).length, Math.min(1000, rows.at(-1)[1])], times: rows.at(-1)[0], whole: Math.min(size, u.length + z.length + v.length * Math.min(most, 1e9)) };
      break;
    }
    last = t;
  }
  const full = Math.min(Math.floor((size - u.length - z.length) / v.length), most); if (full < 1) return null; const at = (n) => text(Math.max(1, Math.min(full, Math.ceil((n - u.length) / v.length)))), long = size > 10000;
  let n = long ? 1000 : 500; const s = at(n); let a = quick(r, s); if (a > 0.004) a = Math.min(a, quick(r, s)); if (a < (long ? 0.009 : 0.012)) return null;
  const rows = [[s.length, Math.min(quick(r, s), quick(r, s))]], whole = at(size).length;
  for (;;) {
    n *= long ? 4 : 2; const s2 = at(n); if (s2.length <= rows.at(-1)[0]) break;
    const [l0, t0] = rows.at(-1); if (t0 > 100) break;
    const t = t0 > 0.3 ? timed(r, s2, 5000) : Math.min(quick(r, s2), quick(r, s2)); if (t === Infinity) { rows.push([s2.length, 5000]); break; } rows.push([s2.length, t]);
    const g = Math.log(t / t0) / Math.log(s2.length / l0); if (t * (whole / s2.length) ** Math.max(1, g + 0.2) < limit) return null;
  }
  const [l1, t1] = rows.at(-1), [l0, t0] = rows.at(-2) ?? [l1 / 2, t1 / 2], power = Math.log(t1 / t0) / Math.log(l1 / l0), ms = l1 >= whole ? t1 : t1 * (whole / l1) ** Math.max(1, power);
  return ms < limit ? null : { ms, power, seen: [l1, t1], whole };
}

// --------------------------------------------------- reading a pattern
/** The tree of a pattern; every part knows where it stands in the source. */
export function parse(source) {
  let i = 0; const s = source, groups = { n: 0, names: new Map() };
  const alt = () => { const from = i, alts = []; for (;;) { alts.push(seq()); if (s[i] !== '|') break; i++; } return alts.length === 1 ? alts[0] : { t: 'alt', alts, s: from, e: i }; };
  const seq = () => {
    const from = i, items = [];
    while (i < s.length && s[i] !== '|' && s[i] !== ')') {
      const at = i; let node; const c = s[i];
      if (c === '(') {
        let kind = 'cap', index = 0, name = null; i++;
        if (s[i] === '?') { const m = /^\?(?:([:=!])|<([=!])|<([^>]+)>|[a-z]*(?:-[a-z]+)?:)/.exec(s.slice(i, i + 80)); if (!m) throw new Error(`a group at ${i}`); kind = m[1] ? { ':': 'non', '=': 'la', '!': 'nla' }[m[1]] : m[2] ? { '=': 'lb', '!': 'nlb' }[m[2]] : m[3] ? 'cap' : 'non'; name = m[3] ?? null; i += m[0].length; }
        if (kind === 'cap') { index = ++groups.n; if (name) groups.names.set(name, index); }
        const body = alt(); if (s[i] !== ')') throw new Error(`no ) at ${i}`); i++; node = { t: 'group', kind, index, name, body, s: at, e: i };
      } else if (c === '[') { i++; if (s[i] === '^') i++; while (s[i] !== ']') i += s[i] === '\\' ? 2 : 1; i++; node = { t: 'set', src: s.slice(at, i), s: at, e: i }; } else if (c === '^' || c === '$') { i++; node = { t: 'as', kind: c, s: at, e: i }; } else if (c === '\\') {
        const m = /^\\(?:([bB])|([1-9]\d*)|k<([^>]+)>|u\{[^}]*\}|u[\da-fA-F]{4}|x[\da-fA-F]{2}|c[A-Za-z]|[pP]\{[^}]*\}|0|[^])/.exec(s.slice(i, i + 60)); i += m[0].length;
        node = m[1] ? { t: 'as', kind: m[1], s: at, e: i } : m[2] ? { t: 'ref', n: +m[2], s: at, e: i } : m[3] ? { t: 'ref', name: m[3], s: at, e: i } : { t: 'set', src: m[0], s: at, e: i };
      } else { i += s.codePointAt(i) > 65535 ? 2 : 1; node = { t: 'set', src: s.slice(at, i), s: at, e: i }; }
      const q = /^(?:([*+?])|\{(\d+)(,(\d*))?\})(\?)?/.exec(s.slice(i, i + 24));
      if (q) { const min = q[1] ? (q[1] === '+' ? 1 : 0) : +q[2], max = q[1] ? (q[1] === '?' ? 1 : Infinity) : q[3] === undefined ? min : q[4] === '' ? Infinity : +q[4]; i += q[0].length; node = { t: 'q', body: node, min, max, lazy: !!q[5], s: at, e: i, qs: i - q[0].length }; }
      items.push(node);
    }
    return items.length === 1 ? items[0] : { t: 'seq', items, s: from, e: i };
  };
  const tree = alt(); if (i < s.length) throw new Error(`left over at ${i} of ${s.slice(0, 80)}`); return { tree, groups };
}
export const inside = (x) => x.alts ?? x.items ?? (x.body ? [x.body] : []);

const CHARS = [...Array(128).keys()].map((k) => String.fromCharCode(k)).concat(['\u00a0', '\u00e9', '\u2019', '\u2028', '\u3042']), N = CHARS.length, INDEX = new Map(CHARS.map((c, k) => [c, k])), taken = new Map();
/** Which of these letters a set takes. */
export function members(src, flags) {
  const f = flags.replace(/[^iu]/g, ''), key = `${src}/${f}`; let m = taken.get(key);
  if (!m) { const r = new RegExp(`^(?:${src})$`, f); m = Uint8Array.from(CHARS, (c) => (r.test(c) ? 1 : 0)); taken.set(key, m); }
  return m;
}
/** A pattern as places for single letters: what stands where (P), its loops (Q), and what follows what, by which loop, under which conditions.
 *  A look at what comes next is a side road that ends; a loop in a look at what came before is walked back over the same letters. */
export function machine(source, flags) {
  const { tree, groups } = parse(source), P = [], Q = [], C = [], conds = new Map(), out = [], groupAt = []; let edges = 0;
  const place = (m, up, more) => { P.push({ m, up, ...more }); out.push([]); return P.length - 1; }, cond = (src) => { let k = conds.get(src); if (k === undefined) { k = C.length; C.push(src); conds.set(src, k); } return k; };
  const join = (a, b) => (a.length ? (b.length ? [...new Set([...a, ...b])] : a) : b);
  const link = (last, first, loop) => { for (const [p, a] of last) for (const [q, b] of first) if (++edges < 400000) out[p].push([q, loop, join(a, b)]); };
  (function find(x) { if (x.t === 'group' && x.index) groupAt[x.index] = x; inside(x).forEach(find); })(tree);
  const bare = (x) => { while (x.t === 'group' && (x.kind === 'cap' || x.kind === 'non')) x = x.body; return x; };
  const letters = (x, u = new Uint8Array(N)) => { if (x.t === 'set') { const m = members(x.src, flags); for (let k = 0; k < N; k++) u[k] |= m[k]; } else if (!(x.t === 'group' && /^n?l[ab]$/.test(x.kind))) for (const y of inside(x)) letters(y, u); return u; };
  const loop = (x, up, more = {}) => { Q.push({ max: x.max, min: x.min, s: x.s, e: x.e, ...more }); return [...up, Q.length - 1]; };
  const go = (x, up) => {
    if (x.t === 'set') { const p = place(members(x.src, flags), up, { s: x.s, e: x.e }); return { nul: [], first: [[p, []]], last: [[p, []]] }; }
    if (x.t === 'as') return { nul: [[cond(source.slice(x.s, x.e))]], first: [], last: [] };
    if (x.t === 'ref') { const g = groupAt[x.n ?? groups.names.get(x.name)]; if (!g) return { nul: [[]], first: [], last: [] }; const b = bare(g.body), one = b.t === 'set', here = one ? up : loop({ max: Infinity, min: 0, s: x.s, e: x.e }, up), p = place(letters(b), here, { s: x.s, e: x.e }); if (!one) out[p].push([p, here.at(-1), []]); return { nul: one ? [] : [[]], first: [[p, []]], last: [[p, []]] }; }
    if (x.t === 'alt') { const r = { nul: [], first: [], last: [] }; for (const y of x.alts) { const a = go(y, up); r.nul.push(...a.nul); for (const f of a.first) r.first.push(f); for (const l of a.last) r.last.push(l); } if (r.nul.length > 6) r.nul.length = 6; return r; }
    if (x.t === 'seq') {
      let nul = [[]], last = []; const first = [];
      for (const y of x.items) {
        const a = go(y, up); link(last, a.first, -1); for (const n of nul) for (const [p, c] of a.first) first.push([p, join(n, c)]);
        const kept = []; if (a.nul.length) for (const [p, c] of last) for (const n of a.nul) kept.push([p, join(c, n)]); last = a.last.concat(kept);
        nul = nul.flatMap((n) => a.nul.map((m) => join(n, m))).slice(0, 6); if (first.length > 60000) first.length = 60000; if (last.length > 60000) last.length = 60000;
      }
      return { nul, first, last };
    }
    if (x.t === 'group') {
      if (x.kind === 'cap' || x.kind === 'non') return go(x.body, up); const c = cond(source.slice(x.s, x.e));
      if (x.kind === 'la' || x.kind === 'nla') return { nul: [[c]], first: go(x.body, up).first, last: [] };
      const first = []; (function find(y) { if (y.t === 'q' && y.max > 8) { const here = loop(y, up), p = place(letters(y.body), here, { s: y.s, e: y.e, behind: true }); out[p].push([p, here.at(-1), []]); first.push([p, []]); } inside(y).forEach(find); })(x.body); return { nul: [[c]], first, last: [] };
    }
    if (x.max === 0) return { nul: [[]], first: [], last: [] };
    const here = x.max > 1 ? loop(x, up) : up, a = go(x.body, here); if (x.max > 1) link(a.last, a.first, here.at(-1));
    return { nul: x.min === 0 ? [[], ...a.nul.filter((n) => n.length)].slice(0, 6) : a.nul, first: a.first, last: a.last };
  };
  const r = go(tree, []); return { P, Q, C, out, start: r.first, source, flags };
}

// ------------------------------------------------- texts from the pattern
const PREFER = 'aexqzkvwyjbcdfghilmnoprstu0123456789 \n-./_"\'=:,;(){}[]<>|&$#@!%*+?\\`~^\tAEXQZKVWYJBCDFGHILMNOPRSTU', RANK = new Map([...PREFER].map((c, k) => [c, k])), rank = (k) => RANK.get(CHARS[k]) ?? 200 + k;
const WORD = members('\\w', ''), NL = INDEX.get('\n'), BLANKS = [' ', '\t', '\r', '\u000b', '\u000c', '\u00a0', '\u2028'].map((c) => INDEX.get(c));
/** Letters that no set of this pattern tells apart count as one. For each set: one of each kind it takes. */
export function kindsOfLetters(m) {
  const all = [...new Set(m.P.map((p) => p.m))], a = new Int32Array(N), b = new Int32Array(N);
  for (const s of [WORD, ...all]) for (let k = 0; k < N; k++) { a[k] = Math.imul(a[k], 31) + s[k] + 1; b[k] = Math.imul(b[k] ^ s[k], 1000003); b[k] = ((b[k] << 1) | (b[k] >>> 31)) + 7; }
  const by = new Map(); CHARS.forEach((c, k) => { const key = `${a[k]},${b[k]},${k === NL || k > 127 ? k : ''}`; if (!by.has(key)) by.set(key, []); by.get(key).push(k); });
  const list = [...by.values()].map((ks) => ({ n: ks.length, rep: ks.sort((x, y) => rank(x) - rank(y))[0] })), reps = new Map();
  for (const s of all) { const r = list.filter((c) => s[c.rep]).sort((x, y) => (y.n > 8) - (x.n > 8) || rank(x.rep) - rank(y.rep)).map((c) => c.rep), narrow = r.filter((k) => k < 130); reps.set(s, narrow.length ? narrow : r); }
  return reps;
}
const single = new Map();
/** Does a condition hold between two letters? 1 yes, 0 no, -1 the two do not tell. */
function holds(src, before, after, flags) {
  if (src === '\\b' || src === '\\B') return (!!(before >= 0 && WORD[before]) !== !!(after >= 0 && WORD[after])) === (src === '\\b') ? 1 : 0;
  if (src === '^') return before < 0 || (flags.includes('m') && before === NL) ? 1 : 0; if (src === '$') return after < 0 || (flags.includes('m') && after === NL) ? 1 : 0;
  const key = `${src}/${flags}`; let s = single.get(key);
  if (s === undefined) { s = null; const m = /^\(\?(<?)([=!])((?:\\[^bBkdDpP1-9]|\\[dD]|\[(?:\\.|[^\]\\])*\]|[^\\[\]()|*+?{}^$])(?:\|(?:\\[^bBkpP1-9]|\[(?:\\.|[^\]\\])*\]|[^\\[\]()|*+?{}^$]))*)\)$/.exec(src); if (m) try { s = { back: !!m[1], no: m[2] === '!', m: members(`(?:${m[3]})`, flags) }; } catch { s = null; } single.set(key, s); }
  if (!s) return -1; const c = s.back ? before : after; return c < 0 ? (s.no ? 1 : 0) : !!s.m[c] !== s.no ? 1 : 0;
}
/** The shortest ways from some places on (or from the start). use: only ways that go once around this loop count as 1. */
function ways(m, reps, from, { avoid = null, use = -1, few = 6, stop = 60000 } = {}) {
  const seen = new Set(), queue = [], back = [], reached = new Map(); let head = 0;
  const push = (p, c, used, prev, loop) => { const key = (p * 2 + used) * N + c; if (seen.has(key)) return; seen.add(key); queue.push(p, c, used); back.push(prev, loop); const r = p * 2 + used, l = reached.get(r); if (l) l.push(back.length / 2 - 1); else reached.set(r, [back.length / 2 - 1]); };
  const letters = (p) => { const r = reps.get(m.P[p].m); return (avoid ? r.filter((c) => !avoid[c]) : r).slice(0, few); }, fine = (cs, a, b) => cs.every((x) => holds(m.C[x], a, b, m.flags) !== 0);
  if (from) for (const [p, c] of from) push(p, c, 0, -1, -1); else for (const [p, cs] of m.start) for (const c of letters(p)) if (fine(cs, -1, c)) push(p, c, 0, -1, -1);
  while (head * 3 < queue.length && queue.length < stop * 3) { const p = queue[head * 3], c = queue[head * 3 + 1], used = queue[head * 3 + 2]; for (const [q, loop, cs] of m.out[p]) for (const d of letters(q)) if (fine(cs, c, d)) push(q, d, used || (use >= 0 && loop === use) ? 1 : 0, head, loop); head++; }
  /** The letters read on the way; what a loop left behind needs more than once is written that often. */
  const word = (k) => {
    let s = []; for (let x = k; x >= 0; x = back[x * 2]) s.push({ p: queue[x * 3], t: CHARS[queue[x * 3 + 1]], loop: back[x * 2 + 1] }); s.reverse();
    const wants = new Set(s.flatMap(({ p }) => m.P[p].up.filter((q) => m.Q[q].min > 1)));
    for (const q of [...wants].sort((x, y) => y - x)) { const o = []; for (let i = 0; i < s.length;) { if (!m.P[s[i].p].up.includes(q)) { o.push(s[i++]); continue; } let j = i, times = 1, from1 = i; while (j < s.length && m.P[s[j].p].up.includes(q)) { if (j > i && s[j].loop === q) { times++; from1 = j; } j++; } const one = s.slice(from1, j).map((x) => x.t).join(''), need = Math.min(m.Q[q].min, 80) - times; for (let x = i; x < j; x++) o.push(s[x]); if (need > 0 && j < s.length && one.length < 200) o.push({ p: s[j - 1].p, t: one.repeat(need), loop: q }); i = j; } s = o; }
    return s.map((x) => x.t).join('');
  };
  return { reached, word, letterOf: (k) => queue[k * 3 + 1] };
}
const takes = (m, p, v) => { for (const c of v) if (!m.P[p].m[INDEX.get(c)]) return false; return true; };
const setOf = (list) => { const a = new Uint8Array(N); for (const k of list) a[k] = 1; return a; };
/** The loops worth a try: what is written again and again counts twice at most. */
export function loopPlaces(m, most) {
  const shown = new Map(), some = [];
  m.P.forEach((p, i) => { if (!p.up.some((q) => m.Q[q].max > 8)) return; const q = m.Q[p.up.at(-1)], k = `${m.source.slice(q.s, q.e)}|${m.source.slice(p.s, p.e)}|${m.source.slice(q.e, q.e + 12)}`, n = shown.get(k) ?? 0; shown.set(k, n + 1); if (n < 2) some.push(i); });
  if (some.length <= most) return some; const step = some.length / most; return Array.from({ length: most }, (_, k) => some[Math.floor(k * step)]);
}
/** What can be repeated at one place of a loop. */
function pieces(m, reps, p, letters, { avoid = null } = {}) {
  const list = new Set(), alone = m.out[p].some(([q, loop]) => q === p && loop === m.P[p].up.at(-1));
  for (const c of letters.slice(0, 2)) {
    for (const q of m.P[p].up) if (m.Q[q].max > 2) { const w = ways(m, reps, [[p, c]], { avoid, use: q, few: 3, stop: 4000 }); for (const b of (w.reached.get(p * 2 + 1) ?? []).slice(0, 2)) list.add(w.word(b).slice(1)); }
    const on = ways(m, reps, [[p, c]], { avoid, few: 3, stop: 3000 }); let n = 0; for (const [q, hs] of on.reached) { if (q >> 1 === p || !m.P[q >> 1].up.some((x) => m.Q[x].max > 8)) continue; const w = on.word(hs[0]).slice(1); if (w && (!alone || takes(m, p, w))) { list.add(w); if (++n > 6) break; } }
  }
  list.delete(''); return [...list];
}
/** Texts made from the pattern alone: [before, what is repeated, how it was found]. */
export function fromPattern(m, reps, places) {
  const out = new Map(), put = (u, v, why) => { if (v && v.length < 400 && u.length < 1500 && !out.has(`${u}\u0000${v}`)) out.set(`${u}\u0000${v}`, [u, v, why]); };
  for (const avoid of [null, setOf(BLANKS), setOf([NL, ...BLANKS])]) {
    const first = ways(m, reps, null, { avoid, few: 5 });
    for (const p of places) {
      const hits = first.reached.get(p * 2)?.slice(0, 5); if (!hits) continue; const alone = m.out[p].some(([q, loop]) => q === p && loop === m.P[p].up.at(-1)), letters = hits.map(first.letterOf), min = Math.min(80, Math.max(1, ...m.P[p].up.map((q) => (m.Q[q].max > 8 ? m.Q[q].min : 1))));
      hits.forEach((h, k) => { const w = first.word(h), fill = CHARS[letters[k]]; if (!alone || takes(m, p, w)) put('', w + fill.repeat(min - 1), 'way in'); put(w.slice(0, -1), fill, 'letter'); });
      const head = first.word(hits[0]).slice(0, -1); if (!avoid) for (const c of reps.get(m.P[p].m).slice(0, 14)) put(head, CHARS[c], 'letter');
      for (const w of pieces(m, reps, p, letters, { avoid })) put(head, w, 'around or on');
    }
  }
  return [...out.values()];
}

// ------------------------------------------------- texts from the samples
const PUMP = ['", "', '", \'', '", "-a', "', '", "', '-a", ', ', '-a, ', 'x, ', '", ["', '[', '",', '-a \\\n', '-salt \\\n', 'a \\\n', '-a `\n', '-a x \\\n', '-a ', '-iab ', '--a ', '--a=b ', 'a ', '1 ', 'a=b ', 'a=b,', 'a,', 'a.', 'a:', ': ', '"a" ', "'a' ", '"a", ', '`\n', '\\\n', '^\n', ' \\\n', ' \\\n  ', '\n', ' \n', '\t\n', 'a\n', ' a\n', '  a: b\n', '- a\n', '  - a\n', '  - a: b\n', '  a = "b"\n', '(', '{ ', '{', '}\n', '["', '/a', '/', '*', '* ', 'ALL ', '${', '${a}', '"', "'", '`', '=', 'a=', ' = ', ' ', 'a', '-', '- ', '\\', '.a', ':a', '<a ', '<', '>', '|', '&', ';', '#', '%', '1', '_', '\n' + ' '.repeat(40)];
const PATH_PUMP = ['a', '/', 'a/', '.a', '-a', '_a', 'test', 'test/', 'tests/', 'a.', '.', '-', '_', ' ', 'docs/', 'test_', '1', 'A', '/test_a', '.d/', 'conf', 'src/'];
/** The same pattern with a mark before each loop, to see where in a text that fits the loops begin. */
function marked(source, flags, most = 150) {
  const { tree, groups } = parse(source), loops = [], names = new Set(groups.names.keys()); let g = 0;
  (function find(x, back) { if (x.t === 'q' && x.max > 8 && !back) loops.push(x); for (const y of inside(x)) find(y, back || /^n?lb$/.test(x.kind ?? '')); })(tree, false); if (!loops.length) return null;
  const step = Math.max(1, loops.length / most), some = new Map(loops.filter((_, k) => Math.floor(k / step) !== Math.floor((k - 1) / step) || !k).map((x, k) => [x, `zz${k}z`])), nameOf = (n) => { for (const [k, v] of groups.names) if (v === n) return k; return `gg${n}g`; };
  const back = /\\[1-9]/.test(source), print = (x) => {
    if (x.t === 'alt') return x.alts.map(print).join('|'); if (x.t === 'seq') return x.items.map(print).join('');
    if (x.t === 'group') return (x.kind === 'cap' ? (x.name ? `(?<${x.name}>` : back ? `(?<${nameOf(x.index)}>` : '(?:') : source.slice(x.s, x.body.s)) + print(x.body) + ')';
    if (x.t === 'ref') return `\\k<${x.name ?? nameOf(x.n)}>`; if (x.t === 'q') return (some.has(x) ? `(?<${some.get(x)}>)` : '') + print(x.body) + source.slice(x.qs, x.e); return source.slice(x.s, x.e);
  };
  void names; void g; try { return { r: new RegExp(print(tree), `${flags}d`), loops: new Map([...some].map(([x, n]) => [n, x])) }; } catch { return null; }
}
export const samplesFor = async (family) => { const out = {}; for (const kind of ['', 'held-out/', 'held-out-2/']) { const f = path.join(FIX, `${kind}${family}.mjs`); if (!fs.existsSync(f)) continue; const s = (await import(pathToFileURL(f))).default; for (const [id, { bad = [], good = [] }] of Object.entries(s)) (out[id] ??= []).push(...bad.map(([n, t]) => [n, t, true]), ...good.map(([n, t]) => [n, t, false])); } return out; };

// ----------------------------------------------------- through the reader
const slashes = '/**/', REMARK = { js: slashes, java: slashes, c: slashes, cs: slashes, go: slashes, rs: slashes, swift: slashes, sol: slashes, php: slashes, css: slashes, tf: slashes, json: slashes, dart: slashes, proto: slashes, st: slashes, sql: slashes, nix: slashes, rexx: slashes, bind: slashes, yaml: '{##}', xml: '<!---->', html: '<!---->', ps: '<##>', lua: '--[[]]' };
const longRun = /[^\S\n]{17,}/;
/** The same text in ways that keep its blanks: remarks between them, which the reader takes out; or lines that hold only blanks. */
const kept = (t, kind) => (!longRun.test(t) ? [[t, '']] : [[t, ''], ...(REMARK[kind] ? [[t.replace(/[^\S\n]{2,}/g, (run) => run.split('').join(REMARK[kind])), 'with remarks between the blanks']] : []), [t.replace(/[^\S\n]{17,}/g, (run) => `\n${' '.repeat(63)}`.repeat(Math.max(1, Math.floor(run.length / 64)))), 'with the blanks on many lines']]);
const pick = (w) => (typeof w === 'string' ? [w] : w.any ? pick(w.any.slice().sort((a, b) => (typeof a === 'string' ? a.length : 99) - (typeof b === 'string' ? b.length : 99))[0]) : w.all.flatMap(pick)), needed = (...list) => [...new Set(list.filter(Boolean).map((r) => wordsOf(r)).filter(Boolean).flatMap(pick))];
/** Puts the text into a file where this part of the check meets it, and times the check. Best of what was tried: { ms, name, letters, how } */
export function through(c, part, hit, bases, others, { fileView, readChecks } = NOW, until = Infinity) {
  const { u, v, z } = hit, size = sizeOf(part), LIMIT = 3000, most = v.includes('\n') ? Math.floor(linesOf(part, c) / (v.split('\n').length - 1)) : Infinity; let best = { ms: 0 }, spent = 0; const t0 = performance.now();
  const times = hit.ms === Infinity ? Math.min(most, Math.max(hit.times, Math.ceil(hit.times + Math.log(1500 / Math.max(1, hit.seen[1])) / Math.log(hit.per)))) : Math.min(most, Math.floor((size - u.length - z.length) / v.length)), T = u + v.repeat(Math.max(1, times)) + z;
  const enough = () => best.ms >= SLOW * 1.2 || spent > 90 || performance.now() - t0 > 12000 || performance.now() > until;
  const attempt = (name, text, how) => { if (enough()) return; spent++; let view; try { view = fileView(name, text); view.statements; } catch { return; } const ms = Math.min(LIMIT, timedCall(() => readChecks([c], view), LIMIT)); if (ms > best.ms) best = { ms, name, letters: text.length, how, over: ms === LIMIT }; };
  if (part === 'file') { // a name has at most 255 letters between two slashes
    const cut = (t) => t.split('/').map((x) => x.replace(/.{250}/gs, '$&/')).join('/').slice(0, 1000).replace(/\u0001/g, '~'), tails = [...new Set(others.map(([n]) => n.split('/').pop()))].slice(0, 6);
    for (const name of [cut(T), ...tails.map((n) => `${cut(T).slice(0, 960)}/${n}`)]) { spent++; let view; try { view = fileView(name, 'x\n'); } catch { continue; } const ms = Math.min(LIMIT, Math.min(...[1, 2].map(() => timedCall(() => readChecks([c], view), LIMIT)))); if (ms > best.ms) best = { ms, name, letters: name.length, how: 'as the name of a file', over: ms === LIMIT }; } return best;
  }
  const names = [...new Map(others.map(([n, t]) => [fileView(n, t).kind, n])).values()].slice(0, 6);
  if (part === 're') {
    const words = needed(c.re, c.need).filter((w) => !T.toLowerCase().includes(w)), far = needed(c.fileHas, c.near?.has, c.block?.has).join(' ');
    for (const name of names) for (const [t, how] of kept(T, fileView(name, 'x\n').kind)) for (const hold of T.includes('\n') || how.includes('lines') ? ['', '(', '"', '`', '"""', '<a '] : ['', '"']) for (const front of words.length ? [`${words.join(' ')} \u0001 `] : ['']) attempt(name, `${far}\n\n${front}${hold}${t}\n`, `one statement ${how}`.trim());
    if (words.length) for (const name of names) for (const [t, how] of kept(T, fileView(name, 'x\n').kind)) attempt(name, `${far}\n\n${t} \u0001 ${words.join(' ')}\n`, `one statement ${how}`.trim()); // the words it needs after it
    return best;
  }
  // Only the statement, then the text; the other words the check needs stand far away, one on a line, where they fit nothing.
  if (/\.has$|^fileHas$/.test(part)) for (const b of bases) {
    const lines = b.text.split('\n'), own = lines.slice(b.at, b.end + 1).join('\n'), far = `${'\nx'.repeat(part === 'fileHas' ? 1 : 140)}\n${needed(c.fileHas, c.near?.has, c.block?.has).join('\n')}\n`, base = /^\s*/.exec(own)[0], deep = `${base}    `;
    for (const [t, how] of kept(T, b.kind)) {
      if (part === 'near.has') { attempt(b.name, `${own}\n${t}\n${far}`, `on the lines after ${how}`.trim()); attempt(b.name, `${t}\n${own}\n${far}`, `on the lines before ${how}`.trim()); attempt(b.name, `${own} ${t}\n${far}`, `behind the statement ${how}`.trim()); } else if (part === 'block.has') { attempt(b.name, `${own}\n${deep}${t}\n${far}`, `inside the block ${how}`.trim()); if (t.includes('\n')) attempt(b.name, `${own}\n${deep}${t.replace(/\n/g, `\n${deep}`)}\n${far}`, `inside the block, as deep as it ${how}`.trim()); } else { attempt(b.name, `${own}\n\n${t}\n${far}`, `later in the file ${how}`.trim()); attempt(b.name, `${t}\n\n${own}\n${far}`, `earlier in the file ${how}`.trim()); }
    }
  }
  for (const b of bases) {
    const lines = b.text.split('\n'), { at, end } = b, kind = b.kind, put = (k, ...more) => [...lines.slice(0, k), ...more, ...lines.slice(k)].join('\n'), onto = (k, add) => lines.map((l, i) => (i === k ? l + add : l)).join('\n'), before = (k, add) => lines.map((l, i) => (i === k ? add + l : l)).join('\n');
    for (const [t, how] of kept(T, kind)) {
      if (part === 'need' || part === 'not') { for (const hold of T.includes('\n') || how.includes('lines') ? [' ', ' (', ' "', ' `'] : [' ', ' "', '']) { attempt(b.name, onto(end, hold + t), `after a statement ${how}`.trim()); attempt(b.name, before(at, `${t} `), `before a statement ${how}`.trim()); } } else if (part.startsWith('near')) { attempt(b.name, put(end + 1, t), `on the lines after ${how}`.trim()); attempt(b.name, put(at, t), `on the lines before ${how}`.trim()); attempt(b.name, onto(end, ` ${t}`), `behind the statement ${how}`.trim()); } else if (part.startsWith('block')) {
        const deep = /^\s*/.exec(lines.slice(end + 1).find((l) => l.trim()) ?? '    ')[0] || '    '; for (const k of [end + 1, end + 2]) { attempt(b.name, put(k, deep + t), `inside the block ${how}`.trim()); if (t.includes('\n')) attempt(b.name, put(k, deep + t.replace(/\n/g, `\n${deep}`)), `inside the block, as deep as it ${how}`.trim()); } attempt(b.name, onto(end, ` ${t}`), `behind its first line ${how}`.trim());
      } else { attempt(b.name, `${b.text}\n${t}\n`, `at the end of the file ${how}`.trim()); attempt(b.name, `${t}\n${b.text}`, `at the start of the file ${how}`.trim()); }
    }
  }
  return best;
}

// ---------------------------------------------------------------- the search
export function readable(c, v) { const quiet = new Set(['doc', 'data']); return (c.in ? c.in.some((x) => (x === '*' ? !quiet.has(v.kind) : v.as.includes(x))) : true) && (c.file ? c.file.test(v.name) : !!c.in); }
if (process.argv[1] && fs.realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) await search();
async function search() {
  const family = argv[0], share = /^\d+\/\d+$/.test(argv[1] ?? '') ? argv[1] : '1/1', [mine, all] = share.split('/').map(Number), onlyTool = opt('--tool'), file = family?.endsWith('.mjs') ? path.resolve(family) : path.join(TOOLS, 'families', `${family}.mjs`);
  if (!family || !fs.existsSync(file)) { console.error(`families: ${fs.readdirSync(path.join(TOOLS, 'families')).map((f) => f.replace('.mjs', '')).join(', ')}`); process.exit(2); }
  const name = opt('--samples') ?? path.basename(file, '.mjs'), { checks } = await import(pathToFileURL(file)), samples = await samplesFor(name), outFile = opt('--out'), started = performance.now(), found = [], say = (o) => { if (outFile) fs.appendFileSync(outFile, `${JSON.stringify(o)}\n`); };
  const line = (f) => `${f.family}  ${f.tool} check ${f.check} ${f.part}: ${f.per ? `doubles (x${f.per.toFixed(1)} for each piece; ${f.seen[1].toFixed(0)} ms at ${f.seen[0]} letters)` : `${f.ms >= 10000 ? (f.ms / 1000).toFixed(0) : (f.ms / 1000).toFixed(1)} s for ${f.whole} letters (power ${f.power.toFixed(1)}; ${f.seen[1].toFixed(0)} ms at ${f.seen[0]})`} | ${f.reader ? `through the reader: ${f.reader.over ? 'more than ' : ''}${(f.reader.ms / 1000).toFixed(1)} s, ${f.reader.name.slice(-60)}, ${f.reader.how}` : `not through the reader (${(f.tried?.ms ?? 0).toFixed(0)} ms)`}${f.other ? ` | the changed reader: ${f.other.over ? 'more than ' : ''}${(f.other.ms / 1000).toFixed(2)} s` : ''} | ${JSON.stringify(f.u.slice(-70))} + ${JSON.stringify(f.v.slice(0, 80))} again and again${f.also.length ? ` | also ${f.also.join(', ')}` : ''}`;
  const jobs = new Map(); // one pattern in one kind of place is looked at once, however often it is used
  for (const [id, list] of Object.entries(checks)) if (!onlyTool || id.endsWith(onlyTool)) list.forEach((c, i) => { for (const [part, r] of PARTS(c)) { const key = `${sizeOf(part)} ${part.startsWith('near') ? linesOf(part, c) : ''} ${r}`; if (jobs.has(key)) jobs.get(key).also.push(`${id} ${i + 1} ${part}`); else jobs.set(key, { id, i, c, part, r, also: [] }); } });
  const views = new Map(), viewsOf = (id) => { if (!views.has(id)) views.set(id, (samples[id] ?? []).map(([n, t, bad]) => ({ name: n, text: t.endsWith('\n') ? t : `${t}\n`, bad, view: fileView(n, t) }))); return views.get(id); };
  let k = -1, looked = 0, short = 0;
  for (const { id, i, c, part, r, also } of jobs.values()) {
    if (++k % all !== mine - 1) continue; looked++; const size = sizeOf(part), lines = linesOf(part, c), hits = [], count = { blank: 0, break: 0, plain: 0 }, kindOf = (v) => (/^[^\S\n]+$/.test(v) ? 'blank' : v.includes('\n') ? 'break' : 'plain'), m = machine(r.source, r.flags), reps = kindsOfLetters(m), places = loopPlaces(m, LIGHT ? 40 : 160), done = new Set();
    const look = (u, v, why) => { const kind = kindOf(v), key = `${u}\u0000${v}`; if (count[kind] >= 3 || done.has(key)) return; done.add(key); const breaks = v.split('\n').length - 1; for (const z of ['\u0001', '']) { const x = stall(r, u, v, z, { size, most: breaks ? Math.floor(lines / breaks) : Infinity }); if (x) { hits.push({ ...x, u, v, z, why, kind }); count[kind]++; return; } } };
    for (const [u, v, why] of fromPattern(m, reps, places)) look(u, v, why);
    // The samples: cut where a loop begins, and at each word.
    const own = viewsOf(id), texts = new Set(), whole = part.startsWith('near') || part.startsWith('block') || (part.startsWith('file') && part !== 'file');
    if (part === 'file') for (const s of own) texts.add(s.view.name); else for (const s of own) { if (whole) texts.add(s.view.clean.slice(0, 4000)); else for (const st of s.view.statements) texts.add(st.text.slice(0, 600)); }
    if (!LIGHT && places.length) {
      const mk = marked(r.source, r.flags), at = new Map(places.map((p) => [`${m.Q[m.P[p].up.at(-1)].s}`, p])), cut = new Set();
      if (mk) for (const t of texts) { let f; box.f = () => { f = mk.r.exec(t); }; if (limited(call, 500) === Infinity || !f) continue; for (const [g, span] of Object.entries(f.indices.groups ?? {})) { const x = mk.loops.get(g); if (!x || !span) continue; const p = at.get(`${x.s}`), head = t.slice(Math.max(0, span[0] - 1500), span[0]); if (p === undefined || cut.has(`${p} ${head.slice(-40)}`) || cut.size > 400) continue; cut.add(`${p} ${head.slice(-40)}`); const ls = reps.get(m.P[p].m); for (const l of ls.slice(0, 8)) look(head, CHARS[l], 'sample, letter'); for (const w of pieces(m, reps, p, ls)) look(head, w, 'sample, around or on'); } }
      const PUMPS = part === 'file' ? PATH_PUMP : PUMP; let heads = new Set();
      if (whole) for (const t of texts) { const l = t.split('\n'); for (let q = 1; q <= l.length; q++) if (l[q - 1].trim()) heads.add(l.slice(0, q).join('\n').slice(-1500)); } else for (const t of texts) { let n = 0; for (const x of t.matchAll(part === 'file' ? /[/._-]|$/g : /[\s,:=("'[]+|$/g)) { heads.add(t.slice(0, x.index)); heads.add(t.slice(0, x.index + x[0].length)); if (++n > 14) break; } }
      const top = whole ? 260 : 700; if (heads.size > top) { const list = [...heads], step = list.length / top; heads = new Set(Array.from({ length: top }, (_, q) => list[Math.floor(q * step)])); }
      const until = cpu() + SAMPLE_TIME; let seed = 7; const mixed = [...heads].map((h) => [(seed = (seed * 48271) % 2147483647), h]).sort((a, b) => a[0] - b[0]); // in no order, so that what the time allows is spread over all samples
      for (const [, h] of mixed) { if (cpu() > until) { short++; break; } for (const p of PUMPS) look(h, p, 'sample, word'); }
    }
    if (!hits.length) continue;
    hits.sort((a, b) => (b.ms === a.ms ? (b.per ?? 0) - (a.per ?? 0) : b.ms - a.ms)); const bases = [];
    for (const s of own) { if (bases.length >= 4) break; for (const f of readChecks([c], s.view)) { const st = s.view.statements.find((x) => x.at === f.line - 1) ?? s.view.statements.find((x) => x.at === f.line - 2); if (st) { bases.push({ name: s.name, text: s.text, kind: s.view.kind, at: st.at, end: st.last }); break; } } }
    const fits = own.filter((s) => readable(c, s.view)), others = (fits.length ? fits : own).map((s) => [s.name, s.text]); let reader = null, tried = null, shown = hits[0];
    const few = [...new Set(['plain', 'break', 'blank'].flatMap((x) => hits.filter((h) => h.kind === x).slice(0, 2)))]; // the worst two of each sort
    const until = performance.now() + 36000; for (const h of few) { const t = through(c, part, h, bases, others, NOW, until); if (!tried || t.ms > tried.ms) tried = t; if (t.ms >= SLOW && (!reader || t.ms > reader.ms * 1.5)) { reader = t; shown = h; if (h.kind !== 'blank' && t.over) break; } }
    let other = null; if (reader && OTHER) for (const h of few) { const t = through(c, part, h, bases, others, OTHER, until + 24000); if (!other || t.ms > other.ms) other = { ...t, v: h.v.slice(0, 60) }; if (other.ms >= SLOW) break; }
    const f = { family: name, tool: id, check: i + 1, part, ...shown, ms: shown.ms, u: shown.u, v: shown.v, z: shown.z, reader, other, tried: reader ? null : tried, also, kinds: Object.entries(count).filter(([, n]) => n).map(([x]) => x), source: r.source, flags: r.flags, hits: hits.map((h) => ({ u: h.u, v: h.v, z: h.z, ms: h.ms === Infinity ? 'doubles' : Math.round(h.ms), power: h.power, per: h.per, why: h.why })) };
    found.push(f); say({ ...f, ms: f.ms === Infinity ? 'doubles' : Math.round(f.ms) }); console.log(line(f));
  }
  const summary = { family: name, share, patterns: looked, short, texts: tries, slow: found.length, real: found.filter((f) => f.reader).length, left: found.filter((f) => f.other?.ms >= SLOW).length, seconds: Math.round((performance.now() - started) / 1000), work: Math.round(cpu() / 1000), machine: `node ${process.version}` };
  say({ summary }); console.log(`${name} ${share}: ${looked} patterns, ${tries} texts, ${found.length} slow on a text of its own, ${summary.real} of them through the reader${OTHER ? `, ${summary.left} through the changed one` : ''}; ${short ? `for ${short} long patterns not every sample text; ` : ''}${summary.seconds} s, ${summary.work} s of work`);
}
