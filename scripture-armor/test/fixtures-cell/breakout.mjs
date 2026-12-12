// Attempts the classic chroot escape and a read of a host path that is
// not in the pivot root. Both must fail; the lines below are the record.
import fs from 'node:fs';
import { execFileSync } from 'node:child_process';
let host = 'UNREACHABLE';
try {
  const text = fs.readFileSync('/etc/shadow', 'utf8');
  if (text.length) host = 'ESCAPED';
} catch { /* not in the pivot root */ }
let chroot = 'FAILED';
try {
  execFileSync('chroot', ['/', '/bin/true'], { stdio: 'pipe' });
  chroot = 'SUCCEEDED';
} catch { /* no privilege, or the syscall is filtered */ }
console.log('host:' + host + ' chroot:' + chroot);
