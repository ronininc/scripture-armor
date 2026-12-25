// Runs all tools over some hundred samples of every group, in a thread that has no more room for translated search patterns
// than it is given (an Apple chip allows a whole program 128 MB). Used by code-scan-loop.test.mjs.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Worker, isMainThread, workerData } from 'node:worker_threads';
import { fileURLToPath } from 'node:url';
import { planTools } from '../../code-scan-loop.mjs';
import { runCodeTools } from '../../tools/ronin/scanner-box/code-tools.mjs';
import { FAMILIES } from '../../tools/ronin/tool-flaws/index.mjs';
import { samplesOf } from './tool-flaws.mjs';

export function inRoomOf(mb, count = 300) {
  return new Promise((resolve) => {
    const w = new Worker(fileURLToPath(import.meta.url), { workerData: { count }, execArgv: [], resourceLimits: { codeRangeSizeMb: mb } }); let said = null;
    w.on('message', (m) => { said = m; }); w.on('error', (e) => { said = { error: e.code || e.message }; }); w.on('exit', () => resolve(said));
  });
}
if (!isMainThread) {
  const { parentPort } = await import('node:worker_threads'), all = [];
  for (const family of Object.keys(FAMILIES)) for (const [id, { bad = [], good = [] }] of Object.entries(await samplesOf(family))) [...bad, ...good].forEach(([name, text], i) => all.push([`${id}/${i}/${name}`, text]));
  const step = Math.ceil(all.length / workerData.count), files = all.filter((_, i) => i % step === 0), root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'pattern-room-')));
  // Long files: on long text Node translates a pattern at once.
  for (const [name, text] of files) { const f = path.join(root, name); fs.mkdirSync(path.dirname(f), { recursive: true }); fs.writeFileSync(f, `${text}\n`.repeat(Math.ceil(2500 / (text.length + 1)))); }
  const { profiles } = planTools(JSON.parse(fs.readFileSync(new URL('../../tool-registry.json', import.meta.url), 'utf8')).tools);
  const r = await runCodeTools({ root, rules: {}, enginesDir: root, job: { profiles, names: files.map(([name]) => name), depth: 1 } });
  fs.rmSync(root, { recursive: true, force: true }); parentPort.postMessage({ files: files.length, ran: r.ran.length, failed: r.failed.length, findings: r.findings.length });
}
