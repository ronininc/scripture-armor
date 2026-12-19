// Adaptive scan capacity from live host signals. No external binaries and
// no privileges: Node's os module, plus /proc/meminfo when Linux exposes it.
// Missing metrics degrade to conservative defaults. Explicit overrides exist
// only as optional advanced/test parameters.
import fs from 'node:fs';
import os from 'node:os';

export const FETCH_HARD_CEILING_BYTES = 256 * 1024 * 1024;
export const FETCH_FLOOR_BYTES = 16 * 1024 * 1024;
export const CONCURRENCY_HARD_CEILING = 8;
export const STREAM_CHUNK_MIN_BYTES = 64 * 1024;
export const STREAM_CHUNK_MAX_BYTES = 1024 * 1024;
export const CRAWL_DEPTH_DEFAULT = 2;
export const CRAWL_DEPTH_HARD_MAX = 5;
export const CRAWL_PAGE_BUDGET_DEFAULT = 8;
export const CRAWL_PAGE_BUDGET_HARD_MAX = 32;
export const SANDBOX_REVIEW_BYTES = 16 * 1024 * 1024;

export const HOST_PROFILES = Object.freeze({
  constrained8gb: Object.freeze({
    cpuCount: 8,
    load1: 7.4,
    totalMem: 8 * 1024 * 1024 * 1024,
    freeMem: Math.round(0.55 * 1024 * 1024 * 1024),
    availableMem: Math.round(0.72 * 1024 * 1024 * 1024),
    platform: 'darwin',
  }),
  macStudioUltra: Object.freeze({
    cpuCount: 24,
    load1: 1.2,
    totalMem: 192 * 1024 * 1024 * 1024,
    freeMem: 140 * 1024 * 1024 * 1024,
    availableMem: 150 * 1024 * 1024 * 1024,
    platform: 'darwin',
  }),
});

function finiteNumber(value, fallback) {
  const n = Number(value);
  return Number.isFinite(n) ? n : fallback;
}

export function readLinuxAvailableMemory(readFile = (file, enc) => fs.readFileSync(file, enc)) {
  try {
    const text = readFile('/proc/meminfo', 'utf8');
    const match = /^MemAvailable:\s+(\d+)\s+kB/m.exec(String(text));
    if (!match) return null;
    const bytes = Number(match[1]) * 1024;
    return Number.isSafeInteger(bytes) && bytes >= 0 ? bytes : null;
  } catch {
    return null;
  }
}

export function normalizeHostMetrics(input = {}) {
  const cpuCount = Math.max(1, Math.min(1024, Math.floor(finiteNumber(input.cpuCount, 1))));
  const totalMem = Math.max(1, finiteNumber(input.totalMem, 1));
  const freeMem = Math.max(0, finiteNumber(input.freeMem, 0));
  const availableMem = Math.max(0, finiteNumber(input.availableMem, freeMem));
  const load1 = Math.max(0, finiteNumber(input.load1, 0));
  return {
    cpuCount,
    load1,
    totalMem,
    freeMem,
    availableMem,
    platform: typeof input.platform === 'string' ? input.platform : 'unknown',
  };
}

export function sampleHostMetrics({ snapshot, readFile, cpus, loadavg, totalmem, freemem, platform } = {}) {
  if (snapshot) return normalizeHostMetrics(snapshot);
  let cpuCount = 1;
  try { cpuCount = (cpus ? cpus() : os.cpus())?.length || 1; } catch { cpuCount = 1; }
  let load1 = 0;
  try { load1 = (loadavg ? loadavg() : os.loadavg())?.[0] || 0; } catch { load1 = 0; }
  let totalMem = 1;
  try { totalMem = (totalmem ? totalmem() : os.totalmem()) || 1; } catch { totalMem = 1; }
  let freeMem = 0;
  try { freeMem = (freemem ? freemem() : os.freemem()) || 0; } catch { freeMem = 0; }
  const plat = platform || process.platform;
  const linuxAvailable = plat === 'linux' ? readLinuxAvailableMemory(readFile) : null;
  return normalizeHostMetrics({
    cpuCount,
    load1,
    totalMem,
    freeMem,
    availableMem: linuxAvailable == null ? freeMem : linuxAvailable,
    platform: plat,
  });
}

function clampInt(value, min, max) {
  return Math.max(min, Math.min(max, value));
}

export function memoryPressureRatio(metrics) {
  const m = normalizeHostMetrics(metrics);
  const availableRatio = m.availableMem / m.totalMem;
  return Math.max(0, Math.min(1, 1 - availableRatio));
}

export function cpuPressureRatio(metrics) {
  const m = normalizeHostMetrics(metrics);
  return Math.max(0, m.load1 / m.cpuCount);
}

export function planScanCapacity(metrics, { rps = null, maxBytes, concurrency, streamChunkBytes } = {}) {
  const m = normalizeHostMetrics(metrics);
  const memPressure = memoryPressureRatio(m);
  const cpuPressure = cpuPressureRatio(m);
  const constrained = m.totalMem <= 8.5 * 1024 * 1024 * 1024 || m.availableMem < 1.25 * 1024 * 1024 * 1024;
  const highCapacity = m.totalMem >= 64 * 1024 * 1024 * 1024 && m.availableMem >= 32 * 1024 * 1024 * 1024 && cpuPressure < 0.45 && memPressure < 0.45;
  const stressed = memPressure >= 0.82 || cpuPressure >= 0.9 || m.availableMem < 768 * 1024 * 1024;

  let plannedConcurrency = 2;
  let plannedMaxBytes = 32 * 1024 * 1024;
  let plannedChunk = 128 * 1024;
  let timeoutMs = 15000;

  if (constrained || stressed) {
    plannedConcurrency = 1;
    plannedMaxBytes = FETCH_FLOOR_BYTES;
    plannedChunk = STREAM_CHUNK_MIN_BYTES;
    timeoutMs = 15000;
  } else if (highCapacity) {
    plannedConcurrency = clampInt(Math.floor(m.cpuCount / 3), 4, CONCURRENCY_HARD_CEILING);
    plannedMaxBytes = m.totalMem >= 128 * 1024 * 1024 * 1024 ? FETCH_HARD_CEILING_BYTES : 128 * 1024 * 1024;
    plannedChunk = STREAM_CHUNK_MAX_BYTES;
    timeoutMs = 60000;
  } else if (m.totalMem >= 16 * 1024 * 1024 * 1024 && memPressure < 0.7 && cpuPressure < 0.75) {
    plannedConcurrency = clampInt(Math.floor(m.cpuCount / 2), 2, 4);
    plannedMaxBytes = 64 * 1024 * 1024;
    plannedChunk = 256 * 1024;
    timeoutMs = 30000;
  }

  if (stressed) {
    plannedConcurrency = 1;
    plannedMaxBytes = Math.min(plannedMaxBytes, FETCH_FLOOR_BYTES);
    plannedChunk = STREAM_CHUNK_MIN_BYTES;
  } else if (memPressure >= 0.7 || cpuPressure >= 0.8) {
    plannedConcurrency = Math.max(1, Math.floor(plannedConcurrency / 2));
    plannedMaxBytes = Math.max(FETCH_FLOOR_BYTES, Math.floor(plannedMaxBytes / 2));
    plannedChunk = Math.max(STREAM_CHUNK_MIN_BYTES, Math.floor(plannedChunk / 2));
  }

  if (maxBytes !== undefined) {
    if (!Number.isSafeInteger(maxBytes) || maxBytes < 1 || maxBytes > FETCH_HARD_CEILING_BYTES) {
      throw Error('Review limit must be between 1 byte and 256 MiB.');
    }
    plannedMaxBytes = maxBytes;
  }
  if (concurrency !== undefined) {
    if (!Number.isSafeInteger(concurrency) || concurrency < 1 || concurrency > CONCURRENCY_HARD_CEILING) {
      throw Error('Scan concurrency must be between 1 and 8.');
    }
    plannedConcurrency = concurrency;
  }
  if (streamChunkBytes !== undefined) {
    if (!Number.isSafeInteger(streamChunkBytes) || streamChunkBytes < 4096 || streamChunkBytes > STREAM_CHUNK_MAX_BYTES) {
      throw Error('Stream chunk size is outside the allowed bounds.');
    }
    plannedChunk = streamChunkBytes;
  }

  plannedMaxBytes = clampInt(plannedMaxBytes, 1, FETCH_HARD_CEILING_BYTES);
  plannedConcurrency = clampInt(plannedConcurrency, 1, CONCURRENCY_HARD_CEILING);
  plannedChunk = clampInt(plannedChunk, STREAM_CHUNK_MIN_BYTES, STREAM_CHUNK_MAX_BYTES);

  if (rps != null) {
    if (!Number.isFinite(rps) || rps <= 0 || rps > 20) throw Error('Requests-per-second cap must be greater than 0 and at most 20.');
    plannedConcurrency = Math.max(1, Math.min(plannedConcurrency, Math.max(1, Math.floor(rps))));
  }

  return {
    concurrency: plannedConcurrency,
    maxBytes: plannedMaxBytes,
    streamChunkBytes: plannedChunk,
    timeoutMs,
    constrained: constrained || stressed,
    highCapacity,
    stressed,
    memoryPressure: memPressure,
    cpuPressure,
    metrics: m,
    rps: rps == null ? null : rps,
  };
}

export function createAdaptiveCapacity({ sample = () => sampleHostMetrics(), rps = null, maxBytes, concurrency, streamChunkBytes } = {}) {
  let current = planScanCapacity(sample(), { rps, maxBytes, concurrency, streamChunkBytes });
  return {
    current() { return current; },
    refresh() {
      current = planScanCapacity(sample(), { rps, maxBytes, concurrency, streamChunkBytes });
      return current;
    },
  };
}

export function clampCrawlDepth(value) {
  if (value === undefined || value === null || value === '') return CRAWL_DEPTH_DEFAULT;
  if (!Number.isSafeInteger(value) || value < 0 || value > CRAWL_DEPTH_HARD_MAX) {
    throw Error('Crawl depth must be an integer between 0 and 5.');
  }
  return value;
}

export function clampPageBudget(value) {
  if (value === undefined || value === null || value === '') return CRAWL_PAGE_BUDGET_DEFAULT;
  if (!Number.isSafeInteger(value) || value < 1 || value > CRAWL_PAGE_BUDGET_HARD_MAX) {
    throw Error('Page budget must be an integer between 1 and 32.');
  }
  return value;
}
