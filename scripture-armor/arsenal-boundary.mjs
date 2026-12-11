// Outside the tool seatbelt. Reads the box key into memory, deletes it,
// unwraps the request, and runs the tool under a profile that cannot see
// in/, keys/, or out/. result.wrap is written here only after the tool's
// process group has exited.
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { identityFromRecord, parsePublicBlock } from './armor.mjs';
import { createPqcWrapCore } from './pqc-wrap.mjs';
import { sandboxedArgv } from './arsenal-runner.mjs';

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

// The tool's seatbelt is scratch and the declared work dirs only.
// in/, keys/, and out/ stay outside that profile.
let cmd = argv;
if (request.armorRoot) {
  const boxed = sandboxedArgv(argv, request.armorRoot, process.platform, fs.existsSync, {
    scratch: request.cwd || root,
    network: request.network || 'none',
    extraWrite: Array.isArray(request.extraWrite) ? request.extraWrite : [],
    allowAddrs: Array.isArray(request.allowAddrs) ? request.allowAddrs : [],
  });
  if (boxed) cmd = boxed;
}

let out = '';
let err = '';
const child = spawn(cmd[0], cmd.slice(1), {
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
