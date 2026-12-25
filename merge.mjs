// Puts the changes of several shares of repair.mjs into one family file, as pieces of text that stand exactly once in it, and compares
// the finds of the old and the new family on every sample.
//
//   node merge.mjs <family> <repairs.jsonl>... --root scripture-armor --changed <new family file> [--pieces file.json]
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
const argv = process.argv.slice(2), opt = (o) => { const i = argv.indexOf(o); return i < 0 ? null : argv[i + 1]; }, family = argv[0], lists = argv.slice(1).filter((a) => a.endsWith('.jsonl')), ROOT = path.resolve(opt('--root') ?? 'scripture-armor'), file = path.join(ROOT, 'tools/ronin/tool-flaws/families', `${family}.mjs`), first = fs.readFileSync(file, 'utf8');
const { fileView, readChecks } = await import(pathToFileURL(path.join(ROOT, 'tools/ronin/tool-flaws/reader.mjs'))), load = (text) => new Function(`${text.replace(/^export const /gm, 'const ')}\nreturn { classes, checks };`)();
const all = lists.flatMap((l) => fs.readFileSync(l, 'utf8').split('\n').filter(Boolean).map((x) => JSON.parse(x))), at = new Map(), end = (s) => +(/,(\d+)\}/.exec(s)?.[1] ?? 1e9);
for (const { final } of all) for (const e of final ?? []) { const had = at.get(e.at); if (!had || end(e.now) < end(had.now)) at.set(e.at, e); } // two shares changed the same place: the shorter end
const edits = [...at.values()].filter((e) => e.now !== e.was).sort((a, b) => a.at - b.at); for (let k = 1; k < edits.length; k++) if (edits[k].at < edits[k - 1].end) console.log(`TWO CHANGES IN ONE PLACE near ${JSON.stringify(first.slice(edits[k].at - 30, edits[k].end))}`);
let changed = '', p = 0; for (const e of edits) { changed += first.slice(p, e.at) + e.now; p = e.end; } changed += first.slice(p); if (opt('--changed')) fs.writeFileSync(opt('--changed'), changed);
// Pieces: each change with as much around it as it takes to be found once.
const once = (a, b) => { const s = first.slice(a, b), i = first.indexOf(s); return i === first.lastIndexOf(s); }, pieces = [];
for (const e of edits) { let a = Math.max(first.lastIndexOf('\n', e.at - 1) + 1, e.at - 14), b = Math.min((first.indexOf('\n', e.end) + first.length + 1) % (first.length + 1) || first.length, e.end + 4); while (!once(a, b)) { const s = first.lastIndexOf('\n', e.at - 1) + 1, z = first.indexOf('\n', e.end); if (a > s) a--; if (b < z) b++; if (a <= s && b >= z) { if (once(s, z)) { a = s; b = z; } else a = first.lastIndexOf('\n', a - 2) + 1; break; } } pieces.push({ a, b, list: [e] }); }
const merged = []; for (const x of pieces) { const l = merged.at(-1); if (l && x.a < l.b) { l.b = Math.max(l.b, x.b); l.list.push(...x.list); } else merged.push(x); }
const changes = merged.map(({ a, b, list }) => { let now = '', q = a; for (const e of list) { now += first.slice(q, e.at) + e.now; q = e.end; } return { line: first.slice(0, a).split('\n').length, at: list.map((e) => e.at), old: first.slice(a, b), new: now + first.slice(q, b) }; });
let proof = first; for (const x of changes) { if (proof.split(x.old).length !== 2) console.log(`NOT ONCE: line ${x.line} ${x.old}`); proof = proof.replace(x.old, () => x.new); } if (proof !== changed) console.log('THE PIECES DO NOT GIVE THE FILE');
const A = load(first).checks, B = load(changed).checks, print = (c) => JSON.stringify(c, (k, v) => (v instanceof RegExp ? String(v) : v)), touched = []; for (const [id, list] of Object.entries(A)) list.forEach((c, i) => { if (print(c) !== print(B[id][i])) touched.push([id, i]); });
let n = 0, finds = 0, differ = 0; const by = new Map(); for (const [id, i] of touched) { if (!by.has(id)) by.set(id, []); by.get(id).push(i); }
for (const kind of ['', 'held-out/', 'held-out-2/']) { const f = path.join(ROOT, 'test/fixtures/tool-flaws', `${kind}${family}.mjs`); if (!fs.existsSync(f)) continue; const s = (await import(pathToFileURL(f))).default; for (const [id, is] of by) for (const [name, text] of [...(s[id]?.bad ?? []), ...(s[id]?.good ?? [])]) { n++; const v = fileView(name, text); for (const i of is) { const x = readChecks([A[id][i]], v).map((h) => `${h.cls} ${h.severity} ${h.line}`).join(), y = readChecks([B[id][i]], v).map((h) => `${h.cls} ${h.severity} ${h.line}`).join(); finds += x ? x.split(',').length : 0; if (x !== y) { differ++; console.log(`DIFFERENT ${kind}${id} check ${i + 1} ${name}: ${x || 'nothing'} became ${y || 'nothing'}`); } } } }
if (opt('--pieces')) fs.writeFileSync(opt('--pieces'), JSON.stringify({ family, changes }));
console.log(`${family}: ${edits.length} places changed, ${changes.length} pieces; ${touched.length} checks touched; ${n} samples of their tools with ${finds} finds, ${differ} different`);
