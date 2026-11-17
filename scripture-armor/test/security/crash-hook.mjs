// Preload (node --import): SIGKILL this process immediately BEFORE its Nth mutating filesystem call.
//   CRASH_AT=N  -> kill before op N (1-based);  CRASH_COUNT_FILE=<file> -> write the total op count at exit.
// Only the ops that change durable state are counted (open for write, write, fsync, rename, rm, unlink, copy).
import fs from 'node:fs';
const origAppend = fs.appendFileSync, origWrite = fs.writeFileSync;
const at = Number(process.env.CRASH_AT || 0);
let n = 0;
const tick = (name, args) => {
  n += 1;
  if (at && n === at) {
    try { origAppend.call(fs, process.env.CRASH_LOG || '/dev/null', `${process.pid} SIGKILL before op ${n} ${name} ${String(args[0]).split('/').slice(-2).join('/')}\n`); } catch {}
    process.kill(process.pid, 'SIGKILL');
  }
};
const wrap = (name, pred = () => true) => {
  const orig = fs[name];
  fs[name] = function (...args) { if (pred(args)) tick(name, args); return orig.apply(this, args); };
};
wrap('openSync', (a) => typeof a[1] === 'string' && /[wa+]/.test(a[1]));
for (const k of ['writeSync', 'fsyncSync', 'renameSync', 'rmSync', 'unlinkSync', 'copyFileSync']) wrap(k);
wrap('writeFileSync', (a) => !String(a[0]).endsWith('state.json')); // the driver's own synthetic state file is not vault state
if (process.env.CRASH_COUNT_FILE) process.on('exit', () => { try { origWrite.call(fs, process.env.CRASH_COUNT_FILE, String(n)); } catch {} });
