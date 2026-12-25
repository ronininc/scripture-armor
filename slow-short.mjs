// Patterns that a hostile file could stall, found with texts made from the pattern itself. The short form of slow-patterns.mjs.
//
// stalls() in tool-flaws.mjs repeats every sample and every line of it. What it cannot see are two kinds of slow:
//   time that doubles with every one more of something          (?:\s+-\S+)*  on " --a --a --a"
//   a trigger, and then thousands of one thing                  curl[^\n]*sh  on "curl curl curl"
// For those the text has to come from the pattern: the shortest way into each of its loops, and there every letter the loop tells
// apart, once around each loop it stands in, and the way on to the next one. A few of them first, then more; what grows is
// carried on to the longest text that place can get.
//
// How to put it in: copy this file to test/helpers/slow-short.mjs. In test/helpers/tool-flaws.mjs add
//     import { stallsOfItsOwn } from './slow-short.mjs';   export { stallsOfItsOwn };
// and in its last lines, behind ...stalls(id, c, samples[id]) , add   ...stallsOfItsOwn(id, c)
// In test/tool-flaws.test.mjs take it into the import and add one test:
//     test('no pattern can be stalled by a text made for it', () => assert.deepEqual(plan.profiles.flatMap((id) => stallsOfItsOwn(id, CHECKS[id])), []));
// By hand:  node test/helpers/slow-short.mjs <family>
import vm from 'node:vm';

// ------------------------------------------------------------------- time
const LIMIT = 200; // milliseconds a text may take at its full length
const box = vm.createContext({ r: null, s: '' }), script = new vm.Script('r.test(s)'), worked = () => { const { user, system } = (process.threadCpuUsage ?? process.cpuUsage)(); return (user + system) / 1000; };
const quick = (r, s) => { const a = performance.now(); r.test(s); return performance.now() - a; }, timed = (r, s, limit = 600) => { box.r = r; box.s = s; for (let wait = limit; ; wait *= 5) { const a = worked(); try { script.runInContext(box, { timeout: wait }); } catch { if (worked() - a > limit * 0.8 || wait > limit * 100) return limit * 2; continue; } return worked() - a; } }; // the clock of the limit also runs while others use the machine
const ms = (r, s, before = 0) => { if (before < 0.05) { const t = quick(r, s); if (t < 0.2) return t; } const t = timed(r, s); return t > 0.2 && t < 200 ? Math.min(t, timed(r, s)) : t; };
const fill = ({ u, v, z, size, most }) => { const k = Math.min(most, Math.floor((size - u.length - z.length) / v.length)); return (n) => u + v.repeat(Math.max(1, Math.min(k, Math.ceil(n / v.length)))) + z; };
/** A few of them, then a short text: Infinity when time doubles with every one more, else milliseconds. */
function glance(r, x) {
  const text = (k) => x.u + x.v.repeat(k) + x.z; let last = 0;
  for (const k of [6, 11, 16, 21]) { if (k > x.most) break; const t = ms(r, text(k), last); if (t > 0.4) { const rows = [t]; for (let j = 2; j <= 8 && k + j <= x.most && rows.at(-1) < 40; j += 2) rows.push(timed(r, text(k + j))); if (t >= 1200 || (rows.length > 1 && rows.at(-1) / rows[0] > 1.3 ** (2 * (rows.length - 1)))) return Infinity; break; } last = t; }
  const s = fill(x)(x.size > 10000 ? 1500 : 500), t = quick(r, s); return t > 0.004 ? Math.min(t, quick(r, s), quick(r, s)) : t;
}
/** What the full text would take, carried on from the short one and a longer one. */
function guess(r, x, t0) { const at = fill(x), long = x.size > 10000, a = at(long ? 1500 : 500).length, s = at(long ? 6000 : 1000); if (s.length <= a) return t0; const t = Math.min(quick(r, s), quick(r, s)); return t * (at(x.size).length / s.length) ** Math.max(1, Math.log(t / t0) / Math.log(s.length / a)); }
/** Milliseconds for the full text; 0 when it is quick. */
function full(r, x) {
  const at = fill(x), whole = at(x.size).length; let n = x.size > 10000 ? 6000 : 1000, t0 = ms(r, at(n)), l0 = at(n).length; if (l0 >= whole) return t0;
  for (;;) { n *= x.size > 10000 ? 3 : 2; const s = at(n), t = ms(r, s, t0), power = Math.max(1, Math.log(t / t0) / Math.log(s.length / l0)), all = t * (whole / s.length) ** power; if (s.length >= whole) return t; if (all < LIMIT * 0.6) return 0; if (t > 80) return all; t0 = t; l0 = s.length; }
}

// ---------------------------------------------- the pattern as a small machine
const inside = (x) => x.of ?? (x.body ? [x.body] : []);
function read(s) {
  let i = 0, n = 0; const names = new Map(), one = (l, kind, from) => (l.length === 1 ? l[0] : { t: kind, of: l, s: from, e: i });
  const either = () => { const from = i, l = [inOrder()]; while (s[i] === '|') { i++; l.push(inOrder()); } return one(l, 'any', from); };
  const inOrder = () => {
    const from = i, l = [];
    while (i < s.length && s[i] !== '|' && s[i] !== ')') {
      const at = i, c = s[i++]; let x;
      if (c === '(') { const [open, look, back, name] = /^(?:\?(?:([:=!])|<([=!])|<([^>]+)>|[a-z-]*:))?/.exec(s.slice(i, i + 80)); i += open.length; const index = open === '' || name ? ++n : 0; if (name) names.set(name, index); const body = either(); i++; x = { t: 'group', look: back ? 'back' : look === '=' || look === '!' ? 'ahead' : '', index, body, s: at, e: i }; } else if (c === '[') { while (s[i] !== ']') i += s[i] === '\\' ? 2 : 1; i++; x = { t: 'set' }; } else if (c === '^' || c === '$') x = { t: 'where' }; else if (c === '\\') {
        const m = /^\\(?:([bB])|([1-9]\d*)|k<([^>]+)>|u\{[^}]*\}|u.{4}|x..|c.|[pP]\{[^}]*\}|[^])/.exec(s.slice(at, at + 60)); i = at + m[0].length; x = m[1] ? { t: 'where' } : m[2] || m[3] ? { t: 'ref', to: m[2] ?? m[3] } : { t: 'set' };
      } else x = { t: 'set' };
      Object.assign(x, { s: at, e: i, src: s.slice(at, i) }); const q = /^(?:([*+?])|\{(\d+)(,(\d*))?\})\??/.exec(s.slice(i, i + 24)); if (q) { i += q[0].length; x = { t: 'loop', body: x, min: q[1] ? +(q[1] === '+') : +q[2], max: q[1] ? (q[1] === '?' ? 1 : Infinity) : !q[3] ? +q[2] : q[4] === '' ? Infinity : +q[4], s: at, e: i }; } l.push(x);
    }
    return one(l, 'all', from);
  };
  return { tree: either(), names };
}
const LETTERS = [...'aexqzkvwyjbcdfghilmnoprstu0123456789 \n-./_"\'=:,;(){}[]<>|&$#@!%*+?\\`~^\tAEXQZKVWYJBCDFGHILMNOPRSTU\u00e9\r\u0001'], N = LETTERS.length, INDEX = new Map(LETTERS.map((c, k) => [c, k])), NL = INDEX.get('\n'), known = new Map(); // the most useful one first
const members = (src, flags) => { const f = flags.replace(/[^iu]/g, ''), key = `${src}/${f}`; let m = known.get(key); if (!m) { const r = new RegExp(`^(?:${src})$`, f); known.set(key, m = Uint8Array.from(LETTERS, (c) => +r.test(c))); } return m; }, WORD = members('\\w', '');
/** places: one for each letter; follow: where each can go, by which loop, and what must hold between the two. A look ahead is a side road that ends. */
function machine({ source, flags }) {
  const { tree, names } = read(source), places = [], loops = [], follow = [], groups = []; (function find(x) { if (x.index) groups[x.index] = x; inside(x).forEach(find); })(tree);
  const place = (m, up, x) => { places.push({ m, up, s: x.s, e: x.e }); follow.push([]); return places.length - 1; }, both = (a, b) => (a.length ? (b.length ? [...a, ...b] : a) : b), link = (last, first, loop) => { for (const [p, a] of last) for (const [q, b] of first) if (follow[p].length < 4000) follow[p].push([q, loop, both(a, b)]); };
  const union = (x, u = new Uint8Array(N)) => { if (x.t === 'set') members(x.src, flags).forEach((v, k) => { u[k] |= v; }); else if (!x.look) inside(x).forEach((y) => union(y, u)); return u; }, turn = (x, up) => [...up, loops.push({ max: x.max, min: x.min, s: x.s, e: x.e }) - 1], alone = (x, up, m) => { const here = turn(x, up), p = place(m, here, x); follow[p].push([p, here.at(-1), []]); return p; };
  const go = (x, up) => { // empty: the ways through without a letter, each with what must hold
    if (x.t === 'set') { const p = place(members(x.src, flags), up, x); return { empty: [], first: [[p, []]], last: [[p, []]] }; }
    if (x.t === 'where') return { empty: [[x.src]], first: [], last: [] };
    if (x.t === 'ref') { const g = groups[names.get(x.to) ?? x.to]; if (!g) return { empty: [[]], first: [], last: [] }; const p = alone({ ...x, min: 0, max: Infinity }, up, union(g.body)); return { empty: [[]], first: [[p, []]], last: [[p, []]] }; }
    if (x.t === 'any') { const l = x.of.map((y) => go(y, up)); return { empty: l.flatMap((a) => a.empty).slice(0, 6), first: l.flatMap((a) => a.first), last: l.flatMap((a) => a.last) }; }
    if (x.t === 'all') { let empty = [[]], first = [], last = []; for (const y of x.of) { const a = go(y, up); link(last, a.first, -1); first = first.concat(empty.flatMap((e) => a.first.map(([p, c]) => [p, both(e, c)]))); last = a.last.concat(last.flatMap(([p, c]) => a.empty.map((e) => [p, both(c, e)]))); empty = empty.flatMap((e) => a.empty.map((b) => both(e, b))).slice(0, 6); } return { empty, first, last }; }
    if (x.t === 'group') { if (!x.look) return go(x.body, up); if (x.look === 'ahead') return { empty: [[x.src]], first: go(x.body, up).first, last: [] }; const first = []; (function find(y) { if (y.t === 'loop' && y.max > 8) first.push([alone(y, up, union(y.body)), []]); inside(y).forEach(find); })(x.body); return { empty: [[x.src]], first, last: [] }; }
    const here = x.max > 1 ? turn(x, up) : up, a = go(x.body, here); if (x.max > 1) link(a.last, a.first, here.at(-1)); return { ...a, empty: x.min ? a.empty : [[], ...a.empty.filter((e) => e.length)].slice(0, 6) };
  };
  return { places, loops, follow, start: go(tree, []).first, source, flags };
}
const plain = new Map(), ONE = String.raw`(?:\\[^bBkpP1-9]|\[(?:\\.|[^\]\\])*\]|[^\\[\]()|*+?{}^$])`, SINGLE = new RegExp(`^\\(\\?(<?)([=!])(${ONE}(?:\\|${ONE})*)\\)$`);
/** Can this hold between two letters? Only what the two can tell is answered with no. */
function can(src, a, b, flags) {
  if (src === '\\b' || src === '\\B') return !!(a >= 0 && WORD[a]) !== !!(b >= 0 && WORD[b]) === (src === '\\b'); if (src === '^') return a < 0 || (a === NL && flags.includes('m')); if (src === '$') return b < 0 || (b === NL && flags.includes('m'));
  const key = src + flags; let m = plain.get(key); if (m === undefined) { const x = SINGLE.exec(src); plain.set(key, m = x ? { back: !!x[1], yes: x[2] === '=', m: members(x[3], flags) } : null); } if (!m) return true; const c = m.back ? a : b; return c < 0 ? !m.yes : !!m.m[c] === m.yes;
}

// ----------------------------------------------------------- texts made from it
/** Letters no set tells apart count as one: for each set one of each kind, the big kinds first. */
function kinds(m) {
  const sets = [...new Set(m.places.map((p) => p.m))], sign = LETTERS.map((_, k) => { let a = WORD[k] + 1, b = 7; for (const s of sets) { a = Math.imul(a, 31) + s[k] + 1; b = Math.imul(b ^ s[k], 1000003) + (b >>> 13); } return `${a},${b},${k === NL}`; }), first = new Map(), size = new Map(); sign.forEach((s, k) => { if (!first.has(s)) first.set(s, k); size.set(s, (size.get(s) ?? 0) + 1); });
  const list = [...first].sort((x, y) => (size.get(y[0]) > 8) - (size.get(x[0]) > 8) || x[1] - y[1]).map(([, k]) => k); return new Map(sets.map((s) => [s, list.filter((k) => s[k])]));
}
/** The shortest ways from some places on, or from the start. use: a way that went around this loop counts as 1. */
function ways(m, of, from, { not = null, use = -1, few = 4, stop = 20000 } = {}) {
  const seen = new Set(), queue = [], back = [], reached = new Map(), push = (p, c, used, prev, loop) => { const r = p * 2 + used, key = r * N + c; if (seen.has(key)) return; seen.add(key); queue.push([p, c, used]); back.push([prev, loop]); if (!reached.has(r)) reached.set(r, []); reached.get(r).push(queue.length - 1); }, some = new Map(), letters = (p) => { const s = m.places[p].m; let l = some.get(s); if (!l) some.set(s, l = (not ? of.get(s).filter((k) => !not.has(k)) : of.get(s)).slice(0, few)); return l; };
  if (from) push(...from, 0, -1, -1); else for (const [p, cs] of m.start) for (const c of letters(p)) if (cs.every((x) => can(x, -1, c, m.flags))) push(p, c, 0, -1, -1);
  for (let h = 0; h < queue.length && queue.length < stop; h++) { const [p, c, used] = queue[h]; for (const [q, loop, cs] of m.follow[p]) for (const d of letters(q)) if (!cs.length || cs.every((x) => can(x, c, d, m.flags))) push(q, d, used || (use >= 0 && loop === use) ? 1 : 0, h, loop); }
  const word = (k) => { // what a loop left behind needs more than once is written that often
    let s = []; for (let x = k; x >= 0; [x] = back[x]) s.unshift({ p: queue[x][0], t: LETTERS[queue[x][1]], loop: back[x][1] }); const up = (x) => m.places[x.p].up;
    for (const q of [...new Set(s.flatMap(up))].filter((x) => m.loops[x].min > 1).sort((x, y) => y - x)) { const o = []; for (let i = 0, j; i < s.length; i = j) { if (!up(s[i]).includes(q)) { o.push(s[i]); j = i + 1; continue; } let round = i, n = 1; for (j = i; j < s.length && up(s[j]).includes(q); j++) if (j > i && s[j].loop === q) { n++; round = j; } o.push(...s.slice(i, j)); if (j < s.length && n < m.loops[q].min) o.push({ p: s[j - 1].p, t: s.slice(round, j).map((x) => x.t).join('').repeat(Math.min(m.loops[q].min, 80) - n), loop: q }); } s = o; }
    return s.map((x) => x.t).join('');
  };
  return { reached, word, letter: (k) => queue[k][1] };
}
function textsOf(m, most) {
  const of = kinds(m), out = new Map(), put = (u, v) => { if (v && v.length < 300 && u.length < 1200) out.set(`${u}\u0000${v}`, [u, v]); }, seen = new Map(), long = (p) => p.up.some((q) => m.loops[q].max > 8), BLANK = [' ', '\t', '\r'].map((c) => INDEX.get(c));
  let spots = m.places.map((p, i) => [p, i]).filter(([p]) => { if (!long(p)) return false; const q = m.loops[p.up.at(-1)], k = `${m.source.slice(q.s, q.e)}|${m.source.slice(p.s, p.e)}|${m.source.slice(q.e, q.e + 12)}`, n = seen.get(k) ?? 0; seen.set(k, n + 1); return n < 2; }); if (spots.length > most) { const step = spots.length / most; spots = Array.from({ length: most }, (_, k) => spots[Math.floor(k * step)]); }
  for (const not of [null, new Set(BLANK), new Set([NL, ...BLANK])]) { const all = ways(m, of, null, { not }); for (const [p, i] of spots) {
    const hits = all.reached.get(i * 2)?.slice(0, 4); if (!hits) continue; const one = m.follow[i].some(([q, loop]) => q === i && loop === p.up.at(-1)), takes = (v) => !one || [...v].every((c) => p.m[INDEX.get(c)]), least = Math.min(80, Math.max(1, ...p.up.map((q) => (m.loops[q].max > 8 ? m.loops[q].min : 1)))), head = all.word(hits[0]).slice(0, -1);
    for (const h of hits) { const w = all.word(h), c = LETTERS[all.letter(h)]; if (takes(w)) put('', w + c.repeat(least - 1)); put(w.slice(0, -1), c); } if (!not) for (const k of of.get(p.m).slice(0, 12)) put(head, LETTERS[k]);
    for (const h of hits.slice(0, 2)) { const from = [i, all.letter(h)]; for (const q of p.up) if (m.loops[q].max > 2) { const w = ways(m, of, from, { not, use: q, few: 3, stop: 2500 }); for (const b of (w.reached.get(i * 2 + 1) ?? []).slice(0, 2)) put(head, w.word(b).slice(1)); }
      const on = ways(m, of, from, { not, few: 3, stop: 1500 }); let n = 0; for (const [r, [b]] of on.reached) if (r >> 1 !== i && long(m.places[r >> 1])) { const w = on.word(b).slice(1); if (w && takes(w)) { put(head, w); if (++n > 5) break; } } }
  } } return out.values();
}

// ---------------------------------------------------------------------- the proof
const looked = new Map(); // a pattern that many checks use is looked at once
/** The text that takes this pattern too long, in words, or nothing. All texts at a glance first, then the eight that promise most. */
function slowest(r, size, lines, most) {
  const some = [], say = (x, t) => `${t === Infinity ? 'takes twice as long with every' : `takes ${(t / 1000).toFixed(1)} s with thousands of`} ${JSON.stringify(x.v)}${x.u ? ` after ${JSON.stringify(x.u.slice(-60))}` : ''}`, enough = size > 10000 ? 0.01 : 0.012;
  for (const [u, v] of textsOf(machine(r), most)) { const breaks = v.split('\n').length - 1, x = { u, v, z: '\u0001', size, most: breaks ? Math.floor(lines / breaks) : /^[^\S\n]+$/.test(v) ? 200 : Infinity }, t = glance(r, x); if (t === Infinity) return say(x, t); if (t > enough) { const all = guess(r, x, t); if (all > LIMIT * 0.6) some.push([all, x]); } }
  for (const [, x] of some.sort((a, b) => b[0] - a[0]).slice(0, 8)) { const t = full(r, x); if (t > LIMIT) return say(x, t); } return '';
}
/** What is wrong with the patterns of one tool, in words. The longest text of each place: a path 1000 letters, a statement 4000, the lines around it 60000, its block 100000, a file a million. Of blanks alone the reader leaves 16 (200 at the start of a line). */
export function stallsOfItsOwn(id, checks = [], { most = 40 } = {}) {
  const bad = [];
  checks.forEach((c, i) => { const near = 60 + (c.near?.before ?? 0) + (c.near?.after ?? 0); for (const [part, r, size, lines] of [['file', c.file, 1000, 60], ['re', c.re, 4000, 60], ['need', c.need, 4000, 60], ['not', c.not, 4000, 60], ['near.has', c.near?.has, 60000, near], ['near.lacks', c.near?.lacks, 60000, near], ['block.has', c.block?.has, 100000, 3000], ['block.lacks', c.block?.lacks, 100000, 3000], ['fileHas', c.fileHas, 1000000, Infinity], ['fileLacks', c.fileLacks, 1000000, Infinity]]) if (r) {
    const key = `${size} ${lines} ${r}`; if (!looked.has(key)) looked.set(key, slowest(r, size, lines, most));
    if (looked.get(key)) bad.push(`${id} check ${i + 1}: ${part} ${looked.get(key)}`);
  } }); return bad;
}
if (process.argv[1] && import.meta.url.endsWith(process.argv[1].split('/').pop()) && process.argv[2]) {
  const { pathToFileURL } = await import('node:url'), { resolve } = await import('node:path'), a = process.argv[2], { checks } = await import(a.endsWith('.mjs') ? pathToFileURL(resolve(a)) : new URL(`../../tools/ronin/tool-flaws/families/${a}.mjs`, import.meta.url)), t0 = worked(); let n = 0;
  for (const [id, list] of Object.entries(checks)) for (const l of stallsOfItsOwn(id, list)) { n++; console.log(l); } console.log(`${n ? '✗' : '✓'} ${a}: ${looked.size} different patterns, ${n} that could be stalled, ${((worked() - t0) / 1000).toFixed(1)} s of work`); process.exitCode = n ? 1 : 0;
}
