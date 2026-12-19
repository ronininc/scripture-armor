import test from 'node:test';
import assert from 'node:assert/strict';
import {
  HOST_PROFILES,
  FETCH_HARD_CEILING_BYTES,
  FETCH_FLOOR_BYTES,
  CONCURRENCY_HARD_CEILING,
  sampleHostMetrics,
  planScanCapacity,
  createAdaptiveCapacity,
  clampCrawlDepth,
  clampPageBudget,
} from '../scan-capacity.mjs';

test('constrained 8 GB high-pressure profile stays conservative', () => {
  const plan = planScanCapacity(HOST_PROFILES.constrained8gb);
  assert.equal(plan.concurrency, 1);
  assert.equal(plan.maxBytes, FETCH_FLOOR_BYTES);
  assert.equal(plan.constrained, true);
  assert.ok(plan.streamChunkBytes <= 64 * 1024);
});

test('Mac Studio Ultra low-load profile scales concurrency and byte budget up', () => {
  const plan = planScanCapacity(HOST_PROFILES.macStudioUltra);
  assert.ok(plan.concurrency >= 4);
  assert.ok(plan.concurrency <= CONCURRENCY_HARD_CEILING);
  assert.ok(plan.maxBytes > FETCH_FLOOR_BYTES);
  assert.ok(plan.maxBytes <= FETCH_HARD_CEILING_BYTES);
  assert.equal(plan.highCapacity, true);
  assert.ok(plan.streamChunkBytes >= 256 * 1024);
});

test('program RPS cap takes precedence over upward throughput scaling', () => {
  const open = planScanCapacity(HOST_PROFILES.macStudioUltra);
  const capped = planScanCapacity(HOST_PROFILES.macStudioUltra, { rps: 2 });
  assert.ok(open.concurrency > 2);
  assert.equal(capped.concurrency, 2);
  assert.equal(capped.rps, 2);
});

test('mid-run pressure backoff reduces concurrency and byte budget', () => {
  let snap = HOST_PROFILES.macStudioUltra;
  const capacity = createAdaptiveCapacity({ sample: () => snap });
  const before = capacity.current();
  assert.ok(before.concurrency > 1);
  snap = { ...HOST_PROFILES.macStudioUltra, availableMem: 400 * 1024 * 1024, freeMem: 300 * 1024 * 1024, load1: 22 };
  const after = capacity.refresh();
  assert.equal(after.concurrency, 1);
  assert.ok(after.maxBytes <= before.maxBytes);
  assert.equal(after.stressed, true);
});

test('invalid overrides and crawl bounds fail closed', () => {
  assert.throws(() => planScanCapacity(HOST_PROFILES.macStudioUltra, { maxBytes: FETCH_HARD_CEILING_BYTES + 1 }), /256 MiB/);
  assert.throws(() => planScanCapacity(HOST_PROFILES.macStudioUltra, { concurrency: 9 }), /concurrency/);
  assert.throws(() => planScanCapacity(HOST_PROFILES.macStudioUltra, { rps: 0 }), /Requests-per-second/);
  assert.throws(() => clampCrawlDepth(6), /depth/);
  assert.throws(() => clampPageBudget(0), /budget/);
  assert.equal(clampCrawlDepth(undefined), 2);
  assert.equal(clampPageBudget(undefined), 8);
});

test('live host sampling degrades without throwing when a metric source fails', () => {
  const metrics = sampleHostMetrics({
    cpus: () => { throw Error('no cpus'); },
    loadavg: () => { throw Error('no load'); },
    totalmem: () => { throw Error('no mem'); },
    freemem: () => { throw Error('no free'); },
    platform: 'linux',
    readFile: () => { throw Error('no proc'); },
  });
  assert.equal(metrics.cpuCount, 1);
  assert.ok(metrics.totalMem >= 1);
  const live = sampleHostMetrics();
  assert.ok(live.cpuCount >= 1);
  assert.ok(live.totalMem > 1);
});
