#!/usr/bin/env node
// Ronin isolation scanner box — CLI.
//   node box-cli.mjs [--module <id>|--all] [--sample <file|dir> ...] [--json]
// Default: every module, against the built-in fixtures, inside the box.
// --sample places authorized host files INTO the box (sealed host->box);
// the host itself is never the target.
import fs from 'node:fs';
import path from 'node:path';
import { runInBox, MODULE_IDS, boxAvailability } from './scanner-box.mjs';
import { builtinSamples } from './fixtures.mjs';

const argv = process.argv.slice(2);
if (argv.includes('--help') || argv.includes('-h')) {
  process.stdout.write(`Ronin isolation scanner box (PQC-sealed, read-only)\n  --module <${MODULE_IDS.join('|')}>  (default: all)\n  --sample <path>   authorized file/folder to place in the box (repeatable)\n  --json            machine output\nBox: ${boxAvailability().ok ? 'available' : boxAvailability().reason}\n`);
  process.exit(0);
}
const mods = []; const sampleArgs = []; const workerArgs = [];
for (let i = 0; i < argv.length; i++) {
  if (argv[i] === '--module') mods.push(argv[++i]);
  else if (argv[i] === '--sample') sampleArgs.push(argv[++i]);
  else if (argv[i] === '--profile') { workerArgs.push('--profile', argv[++i]); }
}
function readSamples(p) {
  const st = fs.lstatSync(p);
  if (st.isSymbolicLink()) return [];
  if (st.isFile()) return [{ name: path.basename(p), mode: st.mode & 0o7777, data: fs.readFileSync(p) }];
  const out = [];
  const walk = (d, rel) => { for (const e of fs.readdirSync(d, { withFileTypes: true })) { const a = path.join(d, e.name), r = rel ? rel + '/' + e.name : e.name; if (e.isDirectory()) walk(a, r); else if (e.isFile()) { const s = fs.statSync(a); out.push({ name: path.basename(p) + '/' + r, mode: s.mode & 0o7777, data: fs.readFileSync(a) }); } } };
  walk(p, '');
  return out;
}
const samples = sampleArgs.length ? sampleArgs.flatMap(readSamples) : builtinSamples();
const results = [];
for (const m of mods.length ? mods : MODULE_IDS) results.push(await runInBox({ module: m, samples, workerArgs: m === 'boxed-defense' ? workerArgs : [] }));
if (argv.includes('--json')) process.stdout.write(JSON.stringify(results, null, 2) + '\n');
else for (const r of results) {
  process.stdout.write(`\n[${r.module}] ${r.attempted ? (r.contained ? 'contained' : 'BOX ESCAPE — result refused') : 'not run: ' + r.reason}\n`);
  for (const b of r.boundary || []) process.stdout.write(`  ! ${b.severity} ${b.id}: ${b.detail}\n`);
  for (const f of r.findings || []) process.stdout.write(`  - ${f.severity} ${f.id} ${f.file}: ${f.detail}\n`);
}
process.exit(results.some((r) => r.attempted && !r.contained) ? 3 : 0);
