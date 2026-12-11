// Inside the arsenal seatbelt. Unwraps the sealed request, runs the tool,
// and writes only a sealed result. Plain stdout is not the result the host reads.
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { identityFromRecord, parsePublicBlock } from './armor.mjs';
import { createPqcWrapCore } from './pqc-wrap.mjs';

const root = process.argv[2];
if (!root) process.exit(2);
const box = identityFromRecord(JSON.parse(fs.readFileSync(path.join(root, 'keys', 'box-identity.json'), 'utf8')));
const hostPub = parsePublicBlock(fs.readFileSync(path.join(root, 'keys', 'host.block'), 'utf8'));
const core = createPqcWrapCore({ me: box, peer: hostPub });
const request = JSON.parse(core.unwrapPayload(JSON.parse(fs.readFileSync(path.join(root, 'in', 'request.wrap'), 'utf8'))).toString('utf8'));
const argv = Array.isArray(request.argv) ? request.argv : [];
const cap = Number(request.outputCap) > 0 ? Number(request.outputCap) : 65536;
let out = '';
let err = '';
const child = spawn(argv[0], argv.slice(1), {
  cwd: request.cwd || root,
  env: request.env && typeof request.env === 'object' ? request.env : {},
  stdio: ['ignore', 'pipe', 'pipe'],
});
const take = (buf, chunk) => (buf.length < cap ? buf + chunk.toString('utf8') : buf);
child.stdout.on('data', (chunk) => { out = take(out, chunk); });
child.stderr.on('data', (chunk) => { err = take(err, chunk); });
child.on('error', () => {
  const envelope = core.wrapPayload(Buffer.from(JSON.stringify({ code: null, out: out + err })));
  fs.writeFileSync(path.join(root, 'out', 'result.wrap'), JSON.stringify(envelope), { mode: 0o600 });
  process.exit(1);
});
child.on('close', (code) => {
  const envelope = core.wrapPayload(Buffer.from(JSON.stringify({ code, out: (out + err).slice(0, cap) })));
  fs.writeFileSync(path.join(root, 'out', 'result.wrap'), JSON.stringify(envelope), { mode: 0o600 });
  process.exit(code === null ? 1 : 0);
});
