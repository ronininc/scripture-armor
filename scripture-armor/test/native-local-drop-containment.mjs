// Synthetic containment regression, using only a scratch marker and localhost.
import assert from 'node:assert/strict';
import {createServer} from 'node:net';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {mkdtemp, readFile, realpath, rm, writeFile} from 'node:fs/promises';
import {join} from 'node:path';
import {tmpdir} from 'node:os';

assert.equal(process.argv.length, 3, 'pass verified-profile.sb emitted by the native fixture');
const profile = await readFile(process.argv[2], 'utf8');
const node = await realpath(process.execPath);
const root = await mkdtemp(join(tmpdir(), 'armor-containment-'));
const marker = join(root, 'marker.txt');
const server = createServer(c => c.end());
let accepted = 0;
server.on('connection', () => { accepted++; });
try {
  await writeFile(marker, 'synthetic boundary marker', {mode: 0o600});
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const probe = `
    import {readFileSync,writeFileSync,statSync} from 'node:fs';
    import {spawnSync} from 'node:child_process';
    import {createConnection} from 'node:net';
    const [marker,port] = process.argv.slice(1);
    const blocked = fn => {try {fn(); return false;} catch (e) {return ['EPERM','EACCES'].includes(e.code);}};
    const network = await new Promise(resolve => {
      const c = createConnection({host:'127.0.0.1',port:Number(port)});
      c.setTimeout(500, () => {c.destroy();resolve(false);});
      c.on('connect', () => {c.destroy();resolve(false);});
      c.on('error', e => resolve(['EPERM','EACCES'].includes(e.code)));
    });
    console.log(JSON.stringify({
      content:blocked(() => readFileSync(marker)),
      metadata:blocked(() => statSync(marker)),
      write:blocked(() => writeFileSync(marker+'.changed','synthetic')),
      execution:['EPERM','EACCES'].includes(spawnSync('/usr/bin/true',[]).error?.code), network,
    }));
  `;
  const child = spawn('/usr/bin/sandbox-exec', ['-p', profile, node, '--max-old-space-size=64',
    '--input-type=module', '-e', probe, marker, String(server.address().port)], {
    cwd: '/', env: {HOME:'/var/empty',PATH:'/usr/bin:/bin',LANG:'C',OPENSSL_CONF:'/dev/null'},
    stdio: ['ignore','pipe','inherit'],
  });
  let output = '';
  child.stdout.setEncoding('utf8').on('data', chunk => { output += chunk; });
  assert.deepEqual(await once(child, 'close'), [0, null]);
  assert.deepEqual(JSON.parse(output), {content:true,metadata:true,write:true,execution:true,network:true});
  assert.equal(accepted, 0);
  console.log('PASS: unrelated contents, metadata, writes, execution and loopback denied');
} finally {
  server.close();
  await rm(root, {recursive:true,force:true});
}
