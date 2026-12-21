import test from 'node:test';
import assert from 'node:assert/strict';
import {spawn, spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {once} from 'node:events';
import {lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, renameSync, rmSync, symlinkSync, writeFileSync} from 'node:fs';
import {createConnection, createServer} from 'node:net';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath, pathToFileURL} from 'node:url';
import {buildPrivateArchive, MEMBERS, RUNTIME} from './build-private-archive.mjs';

const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const runtimeSource = fileURLToPath(new URL('../../offline-static-review/', import.meta.url));

test('private archive is exact, reproducible, synthetic-only and Seatbelt-contained', async () => {
  const temp = mkdtempSync(join(tmpdir(), 'armor-private-archive-'));
  const archiveA = join(temp, 'a.tar');
  const archiveB = join(temp, 'b.tar');
  const extracted = join(temp, 'extracted');
  const report = join(extracted, 'synthetic-review-report.json');
  const outside = join(temp, 'outside.txt');
  const probe = join(temp, 'probe.mjs');
  const server = createServer(socket => socket.end());
  let connections = 0;
  server.on('connection', () => { connections++; });
  try {
    const a = buildPrivateArchive(archiveA), b = buildPrivateArchive(archiveB);
    assert.equal(a.sha256, b.sha256);
    assert.deepEqual(readFileSync(archiveA), readFileSync(archiveB));
    const before = readFileSync(archiveA);
    const link = join(temp, 'redirect.tar');
    symlinkSync(archiveA, link);
    assert.throws(() => buildPrivateArchive(archiveA), {code:'EEXIST'});
    assert.throws(() => buildPrivateArchive(link), {code:'EEXIST'});
    assert.deepEqual(readFileSync(archiveA), before);
    const extraction = spawnSync('/usr/bin/tar', ['-xf', archiveA, '-C', temp]);
    assert.equal(extraction.status, 0, extraction.stderr?.toString());
    mkdirSync(extracted);
    for (const name of MEMBERS) {
      const from = join(temp, name), to = join(extracted, name);
      renameSync(from, to);
    }
    assert.deepEqual(readdirSync(extracted).sort(), [...MEMBERS].sort());
    for (const name of RUNTIME) {
      assert.equal(lstatSync(join(extracted, name)).mode & 0o111, 0);
      assert.deepEqual(readFileSync(join(extracted, name)), readFileSync(join(runtimeSource, name)));
    }
    const runtimeText = RUNTIME.map(name => readFileSync(join(extracted, name), 'utf8')).join('\n');
    const relativeRefs = [...runtimeText.matchAll(/(?:from\s*|new URL\()(['"])(\.[^'"]+)\1/g)]
      .map(match => match[2]).sort();
    assert.deepEqual(relativeRefs, ['./sandbox-review-static-worker.mjs']);

    const manifest = readFileSync(join(extracted, 'MANIFEST.sha256'), 'utf8').trim().split('\n');
    assert.equal(manifest.length, MEMBERS.length - 1);
    for (const line of manifest) {
      const match = /^([0-9a-f]{64})  ([A-Za-z0-9.-]+)$/.exec(line);
      assert.ok(match);
      assert.equal(digest(readFileSync(join(extracted, match[2]))), match[1]);
    }
    const stdoutOnly = spawnSync(process.execPath, [join(extracted, 'owner-check.mjs')], {encoding:'utf8'});
    assert.equal(stdoutOnly.status, 0, stdoutOnly.stderr);
    assert.equal(JSON.parse(stdoutOnly.stdout).findings.length, 2);
    assert.throws(() => lstatSync(report), {code:'ENOENT'});
    const pathRejected = spawnSync(process.execPath, [join(extracted, 'owner-check.mjs'), '--report', outside], {encoding:'utf8'});
    assert.equal(pathRejected.status, 2);
    const entry = spawnSync(process.execPath, [join(extracted, 'owner-check.mjs'), '--report'], {encoding:'utf8'});
    assert.equal(entry.status, 0, entry.stderr);
    const receipt = JSON.parse(entry.stdout);
    assert.equal(receipt.schema, 'scripture-armor.synthetic-offline-review-receipt/1');
    assert.equal(receipt.report, 'synthetic-review-report.json');
    const localReport = JSON.parse(readFileSync(report, 'utf8'));
    assert.equal(localReport.schema, 'scripture-armor.synthetic-offline-review-report/1');
    assert.equal(localReport.fixture, 'synthetic-fixture.txt');
    assert.deepEqual(localReport.findings, [
      {rule:'DEBUG_ENABLED', line:1}, {rule:'TLS_VERIFY_DISABLED', line:2},
    ]);
    assert.equal(localReport.targetExecuted, false);
    assert.equal(localReport.commandAuthority, false);
    assert.equal(localReport.isolation.network, false);
    assert.equal(lstatSync(report).mode & 0o777, 0o600);
    const overwrite = spawnSync(process.execPath, [join(extracted, 'owner-check.mjs'), '--report'], {encoding:'utf8'});
    assert.notEqual(overwrite.status, 0);
    const rejected = spawnSync(process.execPath, [join(extracted, 'owner-check.mjs'), outside], {encoding:'utf8'});
    assert.equal(rejected.status, 2);
    assert.match(rejected.stderr, /^refused:/);

    const staged = await import(pathToFileURL(join(extracted, 'sandbox-review.mjs')));
    writeFileSync(outside, 'SYNTHETIC OUTSIDE MARKER');
    writeFileSync(probe, `
import {readFileSync} from 'node:fs'; import {createConnection} from 'node:net';
const [outside,port]=process.argv.slice(2); let readDenied=false;
try { readFileSync(outside); } catch(e) { readDenied=['EACCES','EPERM'].includes(e.code); }
const netDenied=await new Promise(resolve=>{const s=createConnection({host:'127.0.0.1',port:Number(port)});
s.setTimeout(1000,()=>{s.destroy();resolve(false)});s.once('connect',()=>{s.destroy();resolve(false)});
s.once('error',e=>resolve(['EACCES','EPERM'].includes(e.code)));});
console.log(JSON.stringify({readDenied,netDenied}));
`);
    server.listen(0, '127.0.0.1'); await once(server, 'listening');
    const port = server.address().port;
    await new Promise((resolve,reject)=>{const s=createConnection({host:'127.0.0.1',port});s.once('end',resolve);s.once('error',reject);s.resume();});
    const node=realpathSync(process.execPath);
    const child=spawn('/usr/bin/sandbox-exec',['-p',staged.profile(node,realpathSync(probe)),node,probe,realpathSync(outside),String(port)],
      {cwd:'/',env:{HOME:'/var/empty',PATH:'/usr/bin:/bin',LANG:'C',OPENSSL_CONF:'/dev/null'},stdio:['ignore','pipe','pipe']});
    const chunks=[]; child.stdout.on('data',chunk=>chunks.push(chunk));
    const [code]=await once(child,'close');
    assert.equal(code,0); assert.deepEqual(JSON.parse(Buffer.concat(chunks)),{readDenied:true,netDenied:true});
    assert.equal(connections,1);
  } finally {
    server.close(); rmSync(temp,{recursive:true,force:true});
  }
});
