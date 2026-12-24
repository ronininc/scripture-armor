// Inside the code box. Its parent enforces the OS sandbox. Opens one sealed
// batch, runs the reading tools on the copies, and prints one sealed result.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { identityFromRecord, parsePublicBlock } from '../../../armor.mjs';
import { createPqcWrapCore } from '../../../pqc-wrap.mjs';
import { runCodeTools } from './code-tools.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const [upload, scratch] = process.argv.slice(2);

// Tries to leave the box. Every answer must be a refusal.
async function selftest({ write, read, port, home }) {
  const net = await import('node:net'), { spawnSync } = await import('node:child_process');
  const tryIt = (f) => { try { f(); return 'ALLOWED'; } catch (e) { return `refused ${e.code || 'error'}`; } };
  const dial = (host, p) => new Promise((res) => { const s = net.connect({ host, port: p, timeout: 1500 }); s.on('connect', () => { s.destroy(); res('ALLOWED'); }); s.on('error', (e) => res(`refused ${e.code}`)); s.on('timeout', () => { s.destroy(); res('refused timeout'); }); });
  const sh = spawnSync('/usr/bin/touch', [write]);
  return {
    writeTarget: tryIt(() => fs.writeFileSync(write, 'x')), readTarget: tryIt(() => fs.readFileSync(read)),
    writeHome: tryIt(() => fs.writeFileSync(path.join(home, '.armor-box-escape'), 'x')), writeCode: tryIt(() => fs.writeFileSync(path.join(HERE, 'planted.mjs'), 'x')),
    connectLocal: await dial('127.0.0.1', port), connectOut: await dial('1.1.1.1', 443),
    spawnShell: sh.status === 0 ? 'ALLOWED' : `refused ${sh.error?.code || sh.status}`,
  };
}

async function main() {
  const { box, host, sealed } = JSON.parse(fs.readFileSync(upload, 'utf8'));
  const core = createPqcWrapCore({ me: identityFromRecord(box), peer: parsePublicBlock(host) });
  const { files, job } = JSON.parse(core.unwrapPayload(sealed).toString('utf8'));
  const root = path.join(fs.realpathSync(scratch), 'target'), refused = [];
  fs.mkdirSync(root);
  for (const f of files) {
    const dest = path.resolve(root, f.name);
    try {
      if (!dest.startsWith(root + path.sep)) throw new Error('name leaves the box');
      fs.mkdirSync(path.dirname(dest), { recursive: true }); fs.writeFileSync(dest, Buffer.from(f.data, 'base64'), { flag: 'wx' });
    } catch (e) { refused.push({ file: f.name, reason: `Could not be placed in the box (${e.code || e.message}).` }); }
  }
  let result;
  if (job.selftest) result = { selftest: await selftest(job.selftest) };
  else {
    const bad = new Set(refused.map((x) => x.file));
    result = await runCodeTools({ root, enginesDir: path.join(HERE, 'engines'), rules: JSON.parse(fs.readFileSync(path.join(HERE, 'attack-surface-rules.json'), 'utf8')), job: { ...job, names: files.map((f) => f.name).filter((n) => !bad.has(n)) } });
  }
  process.stdout.write(JSON.stringify(core.wrapPayload(Buffer.from(JSON.stringify({ ...result, refused })))));
}
main().catch((e) => { process.stderr.write(`code box: ${e?.message}\n`); process.exitCode = 2; });
