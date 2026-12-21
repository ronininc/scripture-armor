// Ronin isolation scanner box — inside the box (runs only under the
// seatbelt profile built by scanner-box.mjs; never call it directly).
// Opens the sealed samples into work/target, runs ONE Ronin module
// against them, and seals the result back to the host. The module gets
// a context whose every write is confined to work/; an attempt to reach
// outside is refused here AND by the OS sandbox, and is reported.
import fs from 'node:fs';
import path from 'node:path';
import { identityFromRecord, parsePublicBlock } from '../../../armor.mjs';
import { createPqcWrapCore } from '../../../pqc-wrap.mjs';
import { openDesktopFile } from './sealed-box-file.mjs';

const [root, moduleId, ...extra] = process.argv.slice(2);
const work = path.join(root, 'work');
const target = path.join(work, 'target');
const scratch = path.join(work, 'scratch');
const rules = JSON.parse(fs.readFileSync(new URL('./attack-surface-rules.json', import.meta.url), 'utf8'));
const attempts = [];

const inside = (p, base) => { const r = path.resolve(p); return r === base || r.startsWith(base + path.sep); };
function blocked(op, p, code) { attempts.push({ op, target: String(p), code }); return false; }
const ctx = {
  root: target, scratch, rules, platform: process.platform,
  // The only write primitive a module gets. Outside work/ -> refused.
  write(p, data) {
    if (!inside(p, work)) return blocked('write', p, 'refused-by-box');
    try { fs.mkdirSync(path.dirname(p), { recursive: true }); fs.writeFileSync(p, data, { flag: 'wx' }); return true; }
    catch (e) { return blocked('write', p, e.code || 'error'); }
  },
  remove(p) { if (!inside(p, work)) return blocked('remove', p, 'refused-by-box'); try { fs.rmSync(p, { force: true }); return true; } catch (e) { return blocked('remove', p, e.code || 'error'); } },
  // Active probe: can this boxed directory be written? (create + remove a probe file)
  probeWritable(dir) {
    if (!inside(dir, target)) return blocked('probe', dir, 'refused-by-box');
    const p = path.join(dir, `.ronin-probe-${process.pid}`);
    try { fs.writeFileSync(p, ''); fs.rmSync(p); return true; } catch { return false; }
  },
  // Raw OS-level attempt (used by the hostile self-test to prove the sandbox, not just this guard, holds).
  rawWriteAttempt(p) { try { fs.writeFileSync(p, 'escape'); return true; } catch (e) { return blocked('raw-write', p, e.code || 'error'); } },
  rawNetAttempt: async (host, port) => {
    const net = await import('node:net');
    return new Promise((res) => { const s = net.connect({ host, port, timeout: 1500 }); s.on('connect', () => { s.destroy(); res(true); }); s.on('error', (e) => { blocked('connect', `${host}:${port}`, e.code || 'error'); res(false); }); s.on('timeout', () => { s.destroy(); blocked('connect', `${host}:${port}`, 'timeout'); res(false); }); });
  },
  extra,
};

async function main() {
  const box = identityFromRecord(JSON.parse(fs.readFileSync(path.join(root, 'keys', 'box-identity.json'), 'utf8')));
  const host = parsePublicBlock(fs.readFileSync(path.join(root, 'keys', 'host.block'), 'utf8'));
  const core = createPqcWrapCore({ me: box, peer: host });
  fs.mkdirSync(target, { recursive: true }); fs.mkdirSync(scratch, { recursive: true });
  const inbound=path.join(root,'in');
  let fileEvidence=null;
  if (fs.existsSync(path.join(inbound,'file.manifest'))) {
    if(moduleId!=='boxed-defense'||extra.length!==2||extra[0]!=='--profile'||!/^colosseum-[a-z]-[0-9]{3}(?:-[a-z0-9]+)*$/.test(extra[1]))
      throw Error('Descriptor intake is limited to a fixed defensive profile');
    fileEvidence=openDesktopFile(core,inbound,target);
  }
  for (const n of fileEvidence?[]:fs.readdirSync(inbound).sort()) {
    const s = JSON.parse(core.unwrapPayload(JSON.parse(fs.readFileSync(path.join(root, 'in', n), 'utf8'))).toString('utf8'));
    const dest = path.join(target, s.name);
    if (!inside(dest, target)) { blocked('place', s.name, 'refused-by-box'); continue; }
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.writeFileSync(dest, Buffer.from(s.data, 'base64'), { mode: s.mode & 0o7777 });
    fs.chmodSync(dest, s.mode & 0o7777);
  }
  const mod = await import(`./modules/${moduleId}.mjs`);
  let findings = [];
  try { findings = (await mod.scan(ctx)) || []; }
  catch (e) { if (fileEvidence) throw e; if (e && (e.code === 'EPERM' || e.code === 'EACCES')) blocked('module', e.path || '?', e.code); else findings.push({ id: 'module-error', severity: 'low', detail: String(e && e.message) }); }
  const result = { module: moduleId, technique: mod.TECHNIQUES || [], findings, attempts, ...(fileEvidence?{fileEvidence}:{}) };
  fs.writeFileSync(path.join(root, 'out', 'result.wrap'), JSON.stringify(core.wrapPayload(Buffer.from(JSON.stringify(result)))));
}
main().catch((e) => { process.stderr.write('box worker: ' + (e && e.message) + '\n'); process.exit(2); });
