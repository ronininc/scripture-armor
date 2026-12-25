// The execution pass reports real flaws: what a program's own run gives away
// about it. It is started once, with no input and no network, and watched.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { executeUploadedFile, flawsFromRun } from '../sandbox-execute.mjs';
import { explainFinding } from '../finding-explain.mjs';

const run = (x = {}) => ({ schema: 'scripture-armor.file-execution/1', attempted: true, ran: true, timedOut: false, exitCode: 0, signal: null, stdoutPreview: '', stderrPreview: '', left: [], ...x });
const rules = (x) => flawsFromRun(run(x), 'tool').map((f) => f.rule);

test('a run that ends well has no flaws, and a program that never ran has none either', () => {
  assert.deepEqual(rules({ stdoutPreview: 'ready\nEnter password: \npassword: ********\ntoken: <your token>\n', left: [{ name: 'a.txt', mode: 0o644 }, { name: 'id_rsa', mode: 0o600, key: true }] }), []);
  assert.deepEqual(flawsFromRun({ attempted: false, reason: 'x' }, 'tool'), []); assert.deepEqual(flawsFromRun(null, 'tool'), []);
});
test('a memory fault is a flaw; being stopped by the system is not', () => {
  for (const signal of ['SIGSEGV', 'SIGBUS']) assert.deepEqual(rules({ exitCode: null, signal }), ['run-memory-fault']);
  for (const signal of ['SIGABRT', 'SIGTRAP', 'SIGILL', 'SIGFPE']) assert.deepEqual(rules({ exitCode: null, signal }), ['run-crash']);
  assert.deepEqual(rules({ exitCode: null, signal: 'SIGKILL' }), []); assert.deepEqual(rules({ exitCode: null, signal: 'SIGKILL', timedOut: true }), []);
});
test('memory damage reported by the system or by a checker is one flaw, not two', () => {
  for (const line of ['t(1,0x1) malloc: *** error for object 0x6: pointer being freed was not allocated', 't(1,0x1) malloc: Double free of object 0x1', 'malloc: Heap corruption detected, free list is damaged at 0x6', '==9==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x6', '*** stack smashing detected ***: terminated', 'free(): double free detected in tcache 2'])
    assert.deepEqual(rules({ exitCode: null, signal: 'SIGABRT', stderrPreview: line }), ['run-memory-damage'], line);
});
test('a printed secret is a flaw, and the report does not repeat it', () => {
  for (const line of ['DB_PASSWORD=Winter-2024-prod', 'connecting with api_key: 9f8e7d6c5b4a39281706', '-----BEGIN RSA PRIVATE KEY-----', 'using AKIAIOSFODNN7EXAMPLE']) {
    const [f, ...more] = flawsFromRun(run({ stdoutPreview: `start\n${line}\n` }), 'tool'); assert.equal(f?.rule, 'run-prints-secret', line); assert.equal(more.length, 0);
    assert.doesNotMatch(JSON.stringify(f), /Winter-2024|9f8e7d6c|AKIAIOSFODNN7/);
  }
});
test('files it leaves open to everyone are flaws, each named', () => {
  assert.deepEqual(flawsFromRun(run({ left: [{ name: 'state/run.sh', mode: 0o777 }, { name: 'server.key', mode: 0o644, key: true }, { name: 'helper', mode: 0o4755 }] }), 'tool').map((f) => [f.rule, f.location]), [['run-file-anyone-can-change', 'tool → state/run.sh'], ['run-key-anyone-can-read', 'tool → server.key'], ['run-file-runs-as-owner', 'tool → helper']]);
});
test('a library taken from whatever folder it is started in is a flaw; a missing one with a fixed place is not', () => {
  const dyld = (lib) => `dyld[7]: Library not loaded: ${lib}\n  Referenced from: <A> /private/tmp/target\n  Reason: tried: '${lib}' (no such file)`;
  assert.deepEqual(rules({ exitCode: null, signal: 'SIGABRT', stderrPreview: dyld('libhelper.dylib') }), ['run-library-from-anywhere']);
  for (const lib of ['/usr/local/lib/libx.dylib', '@rpath/libx.dylib', '@loader_path/libx.dylib']) assert.deepEqual(rules({ exitCode: null, signal: 'SIGABRT', stderrPreview: dyld(lib) }), [], lib);
});
test('each of these is explained in plain words of its own', () => {
  for (const rule of ['run-memory-fault', 'run-memory-damage', 'run-crash', 'run-prints-secret', 'run-file-anyone-can-change', 'run-key-anyone-can-read', 'run-file-runs-as-owner', 'run-library-from-anywhere']) assert.equal(explainFinding({ rule, severity: 'high', basis: 'executed', location: 'tool', detail: 'd' }).template, 'dedicated', rule);
});

const mac = process.platform === 'darwin' && process.getuid() !== 0;
test('on a Mac: small programs with planted flaws are run in the sealed sandbox and each flaw is found', { skip: !mac && 'the execution sandbox is macOS only', timeout: 120000 }, async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'run-flaws-')), head = '#include <stdio.h>\n#include <stdlib.h>\n#include <sys/stat.h>\n#include <fcntl.h>\n#include <unistd.h>\n';
  const build = (name, body, extra = []) => { fs.writeFileSync(path.join(dir, name + '.c'), head + body); execFileSync('/usr/bin/cc', ['-O0', '-w', '-o', name, name + '.c', ...extra], { cwd: dir }); return fs.readFileSync(path.join(dir, name)); };
  const found = async (...a) => { const bytes = build(...a), r = await executeUploadedFile(bytes, a[0]); assert.equal(r.attempted, true, r.reason); return { r, rules: flawsFromRun(r, a[0]).map((f) => f.rule).sort() }; };
  const is = async (want, ...a) => { const { r, rules: got } = await found(...a); assert.deepEqual(got, want, `${a[0]}: ${JSON.stringify(r)}`); };
  try {
    await is([], 'fine', 'int main(void){int f=open("a.txt",O_CREAT|O_WRONLY,0600);write(f,"x",1);close(f);puts("ready");return 0;}');
    await is(['run-memory-fault'], 'fault', 'int main(void){volatile char*p=0;*p=1;return 0;}');
    await is(['run-memory-damage'], 'twice', 'int main(void){char*volatile p=malloc(600);free(p);free(p);return 0;}');
    await is(['run-prints-secret'], 'prints', 'int main(void){puts("DB_PASSWORD=Winter-2024-prod");return 0;}');
    await is(['run-file-anyone-can-change', 'run-key-anyone-can-read'], 'leaves', 'int main(void){int f=open("run.sh",O_CREAT|O_WRONLY,0644);close(f);chmod("run.sh",0777);f=open("k.pem",O_CREAT|O_WRONLY,0644);write(f,"-----BEGIN PRIVATE KEY-----\\nMII\\n",32);close(f);return 0;}');
    fs.writeFileSync(path.join(dir, 'h.c'), 'int h(void){return 1;}'); execFileSync('/usr/bin/cc', ['-dynamiclib', '-install_name', 'libhelper.dylib', '-o', 'libhelper.dylib', 'h.c'], { cwd: dir });
    await is(['run-library-from-anywhere'], 'loads', 'int h(void);int main(void){return h();}', ['libhelper.dylib']);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});
