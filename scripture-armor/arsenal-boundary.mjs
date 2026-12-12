// Outside the tool seatbelt. Reads the box key into memory, deletes it,
// unwraps the request, and runs the tool under a profile that cannot see
// in/, keys/, or out/. result.wrap is written here only after the tool's
// process group has exited.
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { identityFromRecord, parsePublicBlock } from './armor.mjs';
import { createPqcWrapCore } from './pqc-wrap.mjs';
import { commandUnderSeatbelt, startEgressProxy, startUdpRelay } from './arsenal-runner.mjs';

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
// in/, keys/, and out/ stay outside that profile. Web egress is a loopback
// proxy; host UDP is a loopback relay. Neither opens a wildcard port.
const closers = [];
async function toolCommand() {
  if (!request.armorRoot) throw new Error('arsenal boundary: no seatbelt root — refused');
  const env = request.env && typeof request.env === 'object' ? { ...request.env } : {};
  let proxyPort = 0;
  const relayPorts = [];
  if (request.network === 'web') {
    const proxy = await startEgressProxy({ allowHost: request.allowHost || '', allowAddrs: request.allowAddrs || [] });
    closers.push(proxy.close);
    proxyPort = proxy.port;
    env.HTTP_PROXY = env.HTTPS_PROXY = env.http_proxy = env.https_proxy = proxy.url;
    env.NO_PROXY = '';
  }
  if (request.network === 'host') {
    for (const dest of [500, 161]) {
      const relay = await startUdpRelay(request.allowAddrs || [], dest);
      closers.push(relay.close);
      relayPorts.push(relay.port);
    }
  }
  return {
    env,
    cmd: commandUnderSeatbelt(argv, request.armorRoot, {
      scratch: request.cwd || root,
      network: request.network || 'none',
      extraWrite: Array.isArray(request.extraWrite) ? request.extraWrite : [],
      allowAddrs: Array.isArray(request.allowAddrs) ? request.allowAddrs : [],
      proxyPort,
      relayPorts,
    }),
  };
}

let out = '';
let err = '';
const started = await toolCommand().catch((e) => {
  writeResult(null, e.message || 'refused');
  process.exit(2);
});
const child = spawn(started.cmd[0], started.cmd.slice(1), {
  cwd: request.cwd || root,
  env: started.env,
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
  for (const close of closers) { try { close(); } catch { /* already closed */ } }
  writeResult(code, out + err);
  process.exit(0);
});
