import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { createWebTestLedger, processCompletionEvents } from '../completion-watcher.mjs';

async function fixture(t) {
  const dir = await mkdtemp(join(tmpdir(), 'armor-web-test-ledger-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  return {
    eventsPath: join(dir, 'events.jsonl'),
    statePath: join(dir, 'state.json'),
    jobId: 'fixture-run',
    url: 'https://fixture.invalid/',
  };
}

async function latestEvent(eventsPath) {
  return JSON.parse((await readFile(eventsPath, 'utf8')).trimEnd().split('\n').at(-1));
}

test('a process killed mid-pass leaves an incomplete event the watcher cannot deliver', { timeout: 5000 }, async (t) => {
  const config = await fixture(t);
  const moduleUrl = new URL('../completion-watcher.mjs', import.meta.url).href;
  const child = spawn(process.execPath, ['--input-type=module', '-e', `
    import { createWebTestLedger } from ${JSON.stringify(moduleUrl)};
    const ledger = createWebTestLedger(${JSON.stringify(config)});
    ledger.checkpoint('start');
    ledger.checkpoint('arsenal');
    process.stdout.write('checkpoint persisted\\n');
    setInterval(() => {}, 1000);
  `], { stdio: ['ignore', 'pipe', 'inherit'] });
  t.after(() => child.kill('SIGKILL'));
  const exited = once(child, 'exit');
  const [ready] = await once(child.stdout, 'data');
  assert.match(ready.toString(), /checkpoint persisted/);
  child.kill('SIGKILL');
  assert.deepEqual(await exited, [null, 'SIGKILL']);

  const event = await latestEvent(config.eventsPath);
  assert.equal(event.jobId, config.jobId);
  assert.equal(event.status, 'incomplete');
  assert.equal(event.stage, 'arsenal');
  const deliver = () => assert.fail('interrupted run was delivered');
  assert.equal((await processCompletionEvents({ ...config, deliver })).fired, 0);
  assert.deepEqual(JSON.parse(await readFile(config.statePath, 'utf8')).seenJobIds, []);
});

test('a finished run records its verdict and is delivered once', async (t) => {
  const config = await fixture(t);
  const ledger = createWebTestLedger(config);
  ledger.checkpoint('arsenal');
  ledger.checkpoint('verdict');
  assert.throws(() => ledger.complete('', {}), /Final verdict required/);
  ledger.complete('[verdict] danger LOW', { danger: 'low', findings: [], durationMs: 12 });

  const event = await latestEvent(config.eventsPath);
  assert.equal(event.jobId, config.jobId);
  assert.equal(event.status, 'complete');
  assert.equal(event.stage, 'verdict');
  assert.equal(event.verdict, '[verdict] danger LOW');
  assert.equal(event.danger, 'low');
  const deliver = (payload) => assert.equal(payload.dryRun, true);
  assert.equal((await processCompletionEvents({ ...config, deliver })).fired, 1);
  assert.equal((await processCompletionEvents({ ...config, deliver })).fired, 0);
});
