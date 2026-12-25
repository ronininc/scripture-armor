// Sandboxed execution pass for uploaded executables.
//
// Owner ruling 2026-11-23: no blind spots that are not legal
// boundaries. The file lane inspected binaries statically but never
// ran them, so everything a program only does while running was
// invisible. This pass runs ONE uploaded executable inside the macOS
// seatbelt sandbox and records how it behaved:
//
//   deny-default profile; NO network rules at all (network is denied
//   by construction); reads confined to the file itself and the
//   system libraries a binary needs to start; the owner's protected
//   roots denied by name, exactly as in the review policy; writes
//   confined to a throwaway scratch directory that is destroyed on
//   return; the file may execute only itself (no helper programs);
//   a hard time cap with a process-group kill.
//
// Fail-closed: on any platform or privilege level without the OS
// sandbox, the pass reports itself unavailable and NOTHING runs
// unsandboxed. The static review's contract is untouched — its
// result still states targetExecuted:false for the review itself;
// this pass is a separate record (schema scripture-armor.file-execution/1)
// attached beside it.
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { spawn } from 'node:child_process';

const q = (value) => JSON.stringify(value);

export function macExecPolicy({ root, target, protectedRoots = [] }) {
  const denied = [...['.scripture-armor', '.scripture-armor.installation', '.ssh', '.codex', '.kingmaker', '.aws'].map((p) => path.join(os.homedir(), p)), ...protectedRoots];
  return `(version 1) (deny default)
(import "dyld-support.sb")
(allow syscall*) (allow mach-bootstrap) (allow system-fcntl)
(allow sysctl-read) (allow process-fork) (allow process-info* (target self))
(allow file-read-metadata) (allow file-map-executable)
(allow mach-lookup (global-name "com.apple.system.logger"))
(deny file-read-data ${denied.map((p) => `(subpath ${q(p)})`).join(' ')})
(allow file-read* (literal ${q(target)}) (subpath ${q(root)}) (subpath "/System") (subpath "/usr/lib") (subpath "/usr/share") (subpath "/private/var/db/dyld") (literal "/dev/null") (literal "/dev/random") (literal "/dev/urandom"))
(allow file-write* (subpath ${q(path.join(root, 'scratch'))}) (literal "/dev/null"))
(allow process-exec (literal ${q(target)}))`;
}

// The files it wrote: names and permissions only. Their contents stay out of the record.
function leftIn(dir) {
  const out = [];
  const walk = (d, rel) => {
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      if (out.length >= 200) return;
      const file = path.join(d, e.name), name = rel + e.name;
      if (e.isDirectory()) { try { walk(file, name + '/'); } catch { /* it closed this folder to everyone */ } continue; }
      if (!e.isFile()) continue;
      const row = { name, mode: fs.lstatSync(file).mode & 0o7777 };
      try { const fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK), b = Buffer.alloc(4096); try { if (KEY.test(b.subarray(0, fs.readSync(fd, b)).toString('latin1'))) row.key = true; } finally { fs.closeSync(fd); } } catch { /* not readable, so not open to everyone either */ }
      out.push(row);
    }
  };
  try { walk(dir, ''); } catch { /* nothing to list */ }
  return out;
}

const KEY = /-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----/;
const SECRET = new RegExp(`${KEY.source}|\\bAKIA[0-9A-Z]{16}\\b|(?:passw(?:or)?d|secret|api[_-]?key|access[_-]?key|token)[ \\t]*[=:][ \\t]*["']?(?=\\S*\\d)[^\\s"'*<\\[{$%]{8,}`, 'i');
const DAMAGE = /AddressSanitizer: |stack smashing detected|stack buffer overflow|\bmalloc(?:\(\))?: .*(?:error for object|double free|corrupt|checksum)|\bfree\(\): |corrupted (?:size|double-linked|unsorted)/i;

/** The real flaws one run gives away. Nothing is sent to the program to cause them. */
export function flawsFromRun(record, name) {
  if (!record?.ran) return [];
  const out = [], said = `${record.stdoutPreview || ''}\n${record.stderrPreview || ''}`, library = /Library not loaded: (\S+)/.exec(record.stderrPreview || '');
  const add = (rule, severity, title, detail, location = name) => out.push({ rule, severity, title, basis: 'executed', location, detail });
  if (library) {
    if (!/^[/@]/.test(library[1])) add('run-library-from-anywhere', 'high', 'It loads a library from whatever folder it is started in', `It asked the system for "${library[1]}" without saying where that library lives. Someone who can put a file with that name in the folder it is started from gets their own code run. Fix: give the library a fixed place inside the app.`);
  } else if (DAMAGE.test(said)) add('run-memory-damage', 'high', 'It damages its own memory', 'It was started once with no input, and the system or a memory checker reported damaged memory, such as memory freed twice or written past its end. Bugs like this can let crafted input take over the program. Fix: build it with AddressSanitizer, run it again and repair the line it names.');
  else if (record.signal === 'SIGSEGV' || record.signal === 'SIGBUS') add('run-memory-fault', 'moderate', 'It crashes with a memory fault', `It was started once with no input and used memory it does not own (${record.signal}). At the least it can be made to stop; some of these bugs let crafted input take over the program. Fix: find the crash with a debugger, and check every result before using it.`);
  else if (['SIGABRT', 'SIGTRAP', 'SIGILL', 'SIGFPE'].includes(record.signal)) add('run-crash', 'low', 'It crashes instead of handling a problem', `It was started once with no input and stopped itself (${record.signal}). The sandbox gives it no network and almost no files, so this may be how it meets a missing file. Fix: handle the failure and end with a message.`);
  if (SECRET.test(said)) add('run-prints-secret', 'high', 'It prints a password or key', 'What it wrote on a plain start contains a password, key or token. Output like this ends up in logs and screenshots that more people can read. The value is not repeated here. Fix: stop printing it, and change the secret.');
  for (const f of record.left || []) {
    const at = `${name} → ${f.name}`;
    if (f.mode & 0o6000) add('run-file-runs-as-owner', 'high', 'It leaves a program that runs with its owner\'s rights', 'A file it wrote has the set-user or set-group switch on. Anyone who starts that file gets the rights of the person who owns it. Fix: remove that switch.', at);
    else if (f.mode & 0o002) add('run-file-anyone-can-change', 'moderate', 'It leaves a file that anyone can change', 'It gave every user of the computer the right to change this file. Another user can alter what the program later reads or runs. Fix: allow only the owner to write to it.', at);
    if (f.key && f.mode & 0o044) add('run-key-anyone-can-read', 'high', 'It leaves a private key that others can read', 'It wrote a private key to a file that other users of the computer can open. Whoever copies the key can act as this program or its owner. Fix: create the file for the owner alone (mode 600).', at);
  }
  return out;
}

export async function executeUploadedFile(bytes, name, { protectedRoots = [], timeoutMs = 10000 } = {}) {
  const base = { schema: 'scripture-armor.file-execution/1', sandbox: 'macos-seatbelt' };
  if (!Buffer.isBuffer(bytes) || !bytes.length || bytes.length > 16 * 1024 * 1024) return { ...base, attempted: false, reason: 'The execution pass needs a single nonempty file up to 16 MiB.' };
  if (process.platform !== 'darwin' || !fs.existsSync('/usr/bin/sandbox-exec') || process.getuid?.() === 0) {
    return { ...base, attempted: false, reason: 'An unprivileged OS execution sandbox is unavailable on this system; the file was not run.' };
  }
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'armor-exec-')));
  const target = path.join(root, 'target');
  const scratch = path.join(root, 'scratch');
  try {
    fs.chmodSync(root, 0o700);
    fs.mkdirSync(scratch, { mode: 0o700 });
    fs.writeFileSync(target, bytes, { mode: 0o500, flag: 'wx' });
    const policy = macExecPolicy({ root, target, protectedRoots });
    const env = { PATH: '/usr/bin:/bin', HOME: scratch, TMPDIR: scratch, LANG: 'en_US.UTF-8' };
    return await new Promise((resolve) => {
      const startedAt = Date.now();
      let stdout = '', stderr = '', settled = false, timedOut = false;
      const child = spawn('/usr/bin/sandbox-exec', ['-p', policy, target], { env, cwd: scratch, stdio: ['ignore', 'pipe', 'pipe'], detached: true });
      const kill = () => { try { process.kill(-child.pid, 'SIGKILL'); } catch {} };
      const finish = (fields) => { if (settled) return; settled = true; clearTimeout(timer); resolve({ ...base, attempted: true, durationMs: Date.now() - startedAt, ...fields }); };
      const timer = setTimeout(() => { timedOut = true; kill(); }, timeoutMs);
      child.on('error', (error) => finish({ ran: false, reason: 'The sandbox could not start the file: ' + error.message }));
      child.stdout.on('data', (chunk) => { if (stdout.length < 65536) stdout += chunk; });
      child.stderr.on('data', (chunk) => { if (stderr.length < 65536) stderr += chunk; });
      child.on('close', (code, signal) => {
        kill(); // anything it started and left behind
        finish({ ran: true, timedOut, exitCode: code, signal: signal || null, stdoutPreview: stdout.slice(0, 2000), stderrPreview: stderr.slice(0, 2000), left: leftIn(scratch) });
      });
      try { os.setPriority(child.pid, 19); } catch {}
    });
  } finally {
    try { fs.rmSync(root, { recursive: true, force: true }); } catch {}
  }
}
