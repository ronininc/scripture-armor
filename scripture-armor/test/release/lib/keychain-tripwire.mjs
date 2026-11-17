// TEST-ONLY KEYCHAIN TRIPWIRE (owner hold 2026-11-17: no Keychain operation of any kind may run).
// Loaded first in every harness process (static import) and with `--import` into every bundled product CLI the
// harness launches (except lb-host, which refuses module-loading flags by design; it never execs `security`).
// Any attempt in this process to execute `security` (/usr/bin/security or a PATH lookup) is blocked BEFORE it runs:
// a marker is written (HARNESS_KEYCHAIN_MARKER) and the process exits 97. The harness checks the marker after every
// section and aborts the run with a failure. A temp HOME does not isolate the Keychain, so this is the only safe guard.
import fs from 'node:fs';
import path from 'node:path';
import cp from 'node:child_process';
import { syncBuiltinESMExports } from 'node:module';
import { promisify } from 'node:util';

const isSecurity = (cmd, args) => {
  const c = String(cmd ?? '');
  if (path.basename(c) === 'security') return true;
  // shell forms: exec('security …'), spawn('/bin/sh', ['-c', 'security …'])
  const text = [c, ...(Array.isArray(args) ? args.map(String) : [])].join(' ');
  return /(^|[\s;&|/'"`(])security(\s|$)/.test(text) && /(\/bin\/(ba|z)?sh|^security|\s-c\s)/.test(text);
};
function trip(cmd, args) {
  const marker = process.env.HARNESS_KEYCHAIN_MARKER;
  const line = `${new Date().toISOString()} pid ${process.pid} BLOCKED keychain tool: ${String(cmd)} ${(Array.isArray(args) ? args : []).slice(0, 3).join(' ')} (argv: ${process.argv.slice(1, 3).join(' ')})\n`;
  try { if (marker) fs.appendFileSync(marker, line); } catch {}
  try { process.stderr.write(`KEYCHAIN TRIPWIRE: ${line}`); } catch {}
  process.exit(97);
}
// exec/execFile carry a util.promisify.custom implementation ({ stdout, stderr }); keep it (callers destructure it),
// but GUARDED too — copying the original would let promisify(execFile) bypass the tripwire.
const keepCustom = (guarded, orig, check) => {
  const custom = orig[promisify.custom];
  if (typeof custom === 'function') Object.defineProperty(guarded, promisify.custom, { value: function guardedCustom(...a) { check(...a); return custom.apply(this, a); } });
  return guarded;
};
for (const fn of ['spawn', 'spawnSync', 'execFile', 'execFileSync']) {
  const orig = cp[fn];
  const check = (cmd, args) => { if (isSecurity(cmd, args)) trip(cmd, args); };
  cp[fn] = keepCustom(function guarded(cmd, args, ...rest) { check(cmd, args); return orig.call(this, cmd, args, ...rest); }, orig, check);
}
for (const fn of ['exec', 'execSync']) {
  const orig = cp[fn];
  const check = (command) => { if (isSecurity(String(command).trim().split(/\s+/)[0], String(command).split(/\s+/))) trip(command, []); };
  cp[fn] = keepCustom(function guarded(command, ...rest) { check(command); return orig.call(this, command, ...rest); }, orig, check);
}
syncBuiltinESMExports();
export const KEYCHAIN_TRIPWIRE = true;
