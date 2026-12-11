// Inside the arsenal seatbelt. Unwraps the sealed request, runs the tool,
// and writes only a sealed result. The box private key is read into memory
// and the file is removed before the tool starts. result.wrap is written
// only after the tool and its process group have exited.
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { identityFromRecord, parsePublicBlock } from './armor.mjs';
import { createPqcWrapCore } from './pqc-wrap.mjs';

const root = process.argv[2];
if (!root) process.exit(2);
const keyPath = path.join(root, 'keys', 'box-identity.json');
const box = identityFromRecord(JSON.parse(fs.readFileSync(keyPath, 'utf8')));
fs.unlinkSync(keyPath);
const hostPub = parsePublicBlock(fs.readFileSync(path.join(root, 'keys', 'host.block'), 'utf8'));
const core = createPqcWrapCore({ me: box, peer: hostPub });
const request = JSON.parse(core.unwrapPayload(JSON.parse(fs.readFileSync(path.join(root, 'in', 'request.wrap'), 'utf8'))).toString('utf8'));
const argv = Array.isArray(request.argv) ? request.argv : [];
const cap = Number(request.outputCap) > 0 ? Number(request.outputCap) : 65536;
const resultPath = path.join(root, 'out', 'result.wrap');

function writeResult(code, text) {
  const envelope = core.wrapPayload(Buffer.from(JSON.stringify({ code, out: String(text || '').slice(0, cap) })));
  fs.writeFileSync(resultPath, JSON.stringify(envelope), { mode: 0o600 });
}

if (!argv.length || typeof argv[0] !== 'string') {
  writeResult(null, '');
  process.exit(1);
}

let out = '';
let err = '';
const child = spawn(argv[0], argv.slice(1), {
  cwd: request.cwd || root,
  env: request.env && typeof request.env === 'object' ? request.env : {},
  stdio: ['ignore', 'pipe', 'pipe'],
  detached: true,
});
const take = (buf, chunk) => (buf.length < cap ? buf + chunk.toString('utf8') : buf);
child.stdout.on('data', (chunk) => { out = take(out, chunk); });
child.stderr.on('data', (chunk) => { err = take(err, chunk); });
child.on('error', () => {
  try { process.kill(-child.pid, 'SIGKILL'); } catch { /* no group yet */ }
  writeResult(null, out + err);
  process.exit(1);
});
child.on('close', (code) => {
  try { process.kill(-child.pid, 'SIGKILL'); } catch { /* the group is already gone */ }
  writeResult(code, out + err);
  process.exit(0);
});
