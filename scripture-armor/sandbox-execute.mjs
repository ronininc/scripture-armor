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
      child.on('close', (code, signal) => finish({
        ran: true, timedOut, exitCode: code, signal: signal || null,
        stdoutPreview: stdout.slice(0, 2000), stderrPreview: stderr.slice(0, 2000),
      }));
      try { os.setPriority(child.pid, 19); } catch {}
    });
  } finally {
    try { fs.rmSync(root, { recursive: true, force: true }); } catch {}
  }
}
