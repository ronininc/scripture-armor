// A real vault for a test: its own identity in a short folder (a socket path may only be about 100 letters long),
// a real vaultd, and the two ways to talk to it, as the one who asks and as the owner.
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { createIdentity, ownerRpc } from '../../armor.mjs';
import { daemonSocketFor, transportFor } from '../../daemon-transport.mjs';

const HERE = path.dirname(path.dirname(path.dirname(fileURLToPath(import.meta.url))));
export const pause = (ms) => new Promise((r) => setTimeout(r, ms));
export async function until(what, probe, ms = 20_000) {
  for (const end = Date.now() + ms; Date.now() < end; await pause(40)) { const v = await probe(); if (v) return v; }
  throw new Error('waited in vain for ' + what);
}
export const shortFolder = () => fs.realpathSync(fs.mkdtempSync(process.platform === 'win32' ? path.join(process.env.TEMP, 'sa-') : '/tmp/sa-'));

/** `days`: the vault's clock runs that many days ahead, for everything that ends some day. */
export async function startVault(identityDir, flags = [], days = 0) {
  const ahead = days ? ['--import', `data:text/javascript,const now=Date.now;Date.now=()=>now()+${days * 864e5}`] : [];
  const child = spawn(process.execPath, [...ahead, path.join(HERE, 'vaultd.mjs'), 'serve', '--identity-dir', identityDir, ...flags], { stdio: ['ignore', 'ignore', 'pipe'] });
  let said = ''; child.stderr.on('data', (d) => { said += d; });
  const over = new Promise((r) => child.on('exit', r));
  await until('the vault: ' + said, () => fs.existsSync(transportFor(identityDir).ownerTokenPath) && ownerRpc(identityDir, { cmd: 'status' }).then((r) => r.ok, () => false));
  return { child, async stop() { child.kill('SIGTERM'); await over; } };
}

/** Sends one request and keeps every answer. `.next(state)` waits for one of them. */
export function ask(identityDir, request) {
  const said = [], conn = net.connect(daemonSocketFor(identityDir)); let buf = '', closed = false;
  conn.on('connect', () => conn.write(JSON.stringify(request) + '\n'));
  conn.on('data', (d) => { buf += d; let i; while ((i = buf.indexOf('\n')) >= 0) { said.push(JSON.parse(buf.slice(0, i))); buf = buf.slice(i + 1); } });
  conn.on('close', () => { closed = true; }); conn.on('error', () => { closed = true; });
  return {
    said, close: () => conn.end(), send: (o) => conn.write(JSON.stringify(o) + '\n'),
    next: (test) => until('an answer to ' + request.cmd + ', got ' + JSON.stringify(said), () => said.find((m) => (typeof test === 'string' ? m.state === test : test(m))) || (closed ? { closed, said } : null)),
  };
}

export async function realVault(t, ...flags) {
  const dir = shortFolder(), identityDir = path.join(dir, 'i');
  const me = createIdentity(identityDir, 'This computer');
  let vault = await startVault(identityDir, flags);
  t.after(async () => { await vault.stop(); fs.rmSync(dir, { recursive: true, force: true }); });
  const later = async (days) => { await vault.stop(); vault = await startVault(identityDir, flags, days); };
  const log = () => fs.readFileSync(path.join(identityDir, 'vaultd.log'), 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l));
  return { dir, identityDir, me, stop: () => vault.stop(), later, log, owner: (o) => ownerRpc(identityDir, o), ask: (o) => ask(identityDir, o) };
}
