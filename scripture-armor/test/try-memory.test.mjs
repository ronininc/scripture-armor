// Temporary: which of macOS's own memory checks notice which mistakes inside the sandbox.
import test from 'node:test';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { macExecPolicy } from '../sandbox-execute.mjs';
test('try', { skip: process.platform !== 'darwin', timeout: 200000 }, () => {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'try-'))), scratch = path.join(root, 'scratch'); fs.mkdirSync(scratch);
  const head = '#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n';
  const P = {
    fine: 'int main(void){char*p=malloc(100);strcpy(p,"ok");puts(p);free(p);return 0;}',
    twice600: 'int main(void){char*volatile p=malloc(600);free(p);free(p);return 0;}',
    twice32: 'int main(void){char*volatile p=malloc(32);free(p);free(p);return 0;}',
    twicelater: 'int main(void){char*volatile p=malloc(600);char*volatile q=malloc(600);free(p);free(q);free(p);return 0;}',
    past1: 'int main(void){char*volatile p=malloc(64);for(int i=0;i<=64;i++)p[i]=1;free(p);char*volatile q=malloc(64);free(q);return 0;}',
    past40: 'int main(void){char*volatile p=malloc(64);for(int i=0;i<104;i++)p[i]=65;free(p);char*volatile q=malloc(64);char*volatile r=malloc(64);free(q);free(r);return 0;}',
    past40big: 'int main(void){char*volatile p=malloc(5000);for(int i=0;i<5200;i++)p[i]=65;free(p);return 0;}',
    afterwrite: 'int main(void){char*volatile p=malloc(600);free(p);p[8]=1;char*volatile q=malloc(600);free(q);return 0;}',
    afterread: 'struct n{struct n*next;int v;};int main(void){struct n*volatile a=malloc(sizeof(struct n));a->next=malloc(sizeof(struct n));a->next->v=7;struct n*b=a->next;free(a);printf("%d\\n",a->next->v);return 0;}',
    wrongfree: 'int main(void){char*volatile p=malloc(600);free(p+16);return 0;}',
    stack: 'void f(int n){char b[16];for(volatile int i=0;i<n;i++)b[i]=65;puts(b);}int main(void){f(80);return 0;}',
  };
  const M = { MallocScribble: '1', MallocPreScribble: '1', MallocGuardEdges: '1', MallocErrorAbort: '1', MallocCorruptionAbort: '1', MallocCheckHeapStart: '1', MallocCheckHeapEach: '1' };
  const base = { PATH: '/usr/bin:/bin', HOME: scratch, TMPDIR: scratch }, gm = '/usr/lib/libgmalloc.dylib';
  console.log('TRY', os.release(), 'libgmalloc', fs.existsSync(gm));
  for (const [name, body] of Object.entries(P)) {
    fs.writeFileSync(path.join(root, name + '.c'), head + body); const target = path.join(root, name);
    execFileSync('/usr/bin/cc', ['-O0', '-w', '-o', target, target + '.c']);
    const policy = macExecPolicy({ root, target }), wide = policy + '\n(allow process-exec (literal "/usr/bin/env"))';
    const go = (label, p, args, env) => { const r = spawnSync('/usr/bin/sandbox-exec', ['-p', p, ...args], { env: { ...base, ...env }, cwd: scratch, encoding: 'utf8', timeout: 20000 }); console.log('TRY', name.padEnd(11), label.padEnd(9), String(r.status).padEnd(5), String(r.signal).padEnd(8), JSON.stringify((r.stderr || '').replace(/\s+/g, ' ').slice(0, 330))); };
    go('plain', policy, [target], {}); go('malloc', policy, [target], M); go('nano0', policy, [target], { MallocNanoZone: '0', MallocErrorAbort: '1' });
    go('guard', wide, ['/usr/bin/env', `DYLD_INSERT_LIBRARIES=${gm}`, 'MALLOC_STRICT_SIZE=1', target], {});
  }
  fs.rmSync(root, { recursive: true, force: true });
});
