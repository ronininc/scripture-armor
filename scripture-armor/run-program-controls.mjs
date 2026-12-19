// Optional per-run authorized-program controls: custom headers, User-Agent,
// and a strict requests-per-second cap. Invalid input fails closed.
const HEADER_NAME = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const CONTROL_CHARS = /[\0-\x1F\x7F]/;
const FORBIDDEN_HEADERS = new Set([
  'host',
  'content-length',
  'transfer-encoding',
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'proxy-connection',
  'te',
  'trailer',
  'upgrade',
  'accept-encoding',
  'cookie2',
]);

export const DEFAULT_USER_AGENT = 'Scripture-Armor-Review/1';
export const MAX_CUSTOM_HEADERS = 16;
export const MAX_HEADER_VALUE_LENGTH = 1024;
export const MAX_USER_AGENT_LENGTH = 256;
export const RPS_HARD_MAX = 20;

export function sanitizeUserAgent(value) {
  if (value === undefined || value === null || value === '') return DEFAULT_USER_AGENT;
  if (typeof value !== 'string') throw Error('Custom User-Agent must be a string.');
  if (value.length > MAX_USER_AGENT_LENGTH) throw Error('Custom User-Agent is too long.');
  if (CONTROL_CHARS.test(value) || /[\r\n]/.test(value)) throw Error('Custom User-Agent contains forbidden control characters.');
  const trimmed = value.trim();
  if (!trimmed) throw Error('Custom User-Agent is empty.');
  return trimmed;
}

export function validateCustomHeaders(input) {
  if (input === undefined || input === null || input === '') return {};
  let entries;
  if (typeof input === 'string') {
    entries = [];
    for (const rawLine of input.split(/\n/)) {
      const line = rawLine.trim();
      if (!line) continue;
      const idx = line.indexOf(':');
      if (idx <= 0) throw Error('Custom headers must use Name: value lines.');
      entries.push([line.slice(0, idx).trim(), line.slice(idx + 1).trim()]);
    }
  } else if (Array.isArray(input)) {
    entries = input.map((item) => {
      if (!item || typeof item !== 'object') throw Error('Custom header entries are invalid.');
      return [item.name, item.value];
    });
  } else if (typeof input === 'object') {
    entries = Object.entries(input);
  } else {
    throw Error('Custom headers must be an object, list, or Name: value text.');
  }
  if (entries.length > MAX_CUSTOM_HEADERS) throw Error('Too many custom headers.');
  const headers = {};
  const seen = new Set();
  for (const [rawName, rawValue] of entries) {
    if (typeof rawName !== 'string' || typeof rawValue !== 'string') throw Error('Custom header names and values must be strings.');
    if (CONTROL_CHARS.test(rawName) || /[\r\n]/.test(rawName)) throw Error('Custom header name is invalid.');
    const name = rawName.trim();
    const value = rawValue;
    if (!HEADER_NAME.test(name) || CONTROL_CHARS.test(name) || /[\r\n]/.test(name)) throw Error('Custom header name is invalid.');
    const lower = name.toLowerCase();
    if (FORBIDDEN_HEADERS.has(lower)) throw Error('Custom header ' + name + ' is not allowed.');
    if (seen.has(lower)) throw Error('Duplicate custom header ' + name + '.');
    if (value.length > MAX_HEADER_VALUE_LENGTH) throw Error('Custom header value is too long.');
    if (CONTROL_CHARS.test(value) || /[\r\n]/.test(value)) throw Error('Custom header value contains forbidden control characters.');
    seen.add(lower);
    headers[name] = value;
  }
  return headers;
}

export function parseRpsCap(value) {
  if (value === undefined || value === null || value === '') return null;
  const n = typeof value === 'string' && value.trim() !== '' ? Number(value) : value;
  if (!Number.isFinite(n) || n <= 0 || n > RPS_HARD_MAX) throw Error('Requests-per-second cap must be greater than 0 and at most 20.');
  return n;
}

export function redactHeadersForLog(headers) {
  const names = Object.keys(headers || {}).sort((a, b) => a.localeCompare(b));
  return names.map((name) => name + ': [redacted]');
}

export function headersForDestination({ customHeaders, destination, inScopeHosts, requestOrigin }) {
  const headers = {};
  if (!customHeaders || !Object.keys(customHeaders).length) return headers;
  let dest;
  try { dest = destination instanceof URL ? destination : new URL(destination); } catch { return headers; }
  const host = dest.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  const allowed = new Set((inScopeHosts || []).map((h) => String(h).toLowerCase()));
  if (!allowed.has(host)) return headers;
  if (requestOrigin) {
    try {
      const origin = requestOrigin instanceof URL ? requestOrigin : new URL(requestOrigin);
      if (origin.origin !== dest.origin) return headers;
    } catch {
      return headers;
    }
  }
  return { ...customHeaders };
}

export function createRateLimiter({ rps = null, now = () => Date.now(), sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms)) } = {}) {
  const cap = rps == null ? null : parseRpsCap(rps);
  const windowMs = 1000;
  const stamps = [];
  let chain = Promise.resolve();
  return {
    rps: cap,
    async acquire() {
      if (cap == null) return;
      const run = chain.then(async () => {
        for (;;) {
          const t = now();
          while (stamps.length && t - stamps[0] >= windowMs) stamps.shift();
          if (stamps.length < cap) {
            stamps.push(t);
            return;
          }
          const wait = Math.max(1, windowMs - (t - stamps[0]));
          await sleep(wait);
        }
      });
      chain = run.catch(() => {});
      await run;
    },
    snapshot() {
      return { rps: cap, recent: stamps.length };
    },
  };
}

export function normalizeRunControls(input = {}) {
  const headers = validateCustomHeaders(input.headers ?? input.customHeaders);
  const userAgent = sanitizeUserAgent(input.userAgent ?? input.user_agent);
  const rps = parseRpsCap(input.rps ?? input.requestsPerSecond);
  return {
    headers,
    userAgent,
    rps,
    headerLog: redactHeadersForLog(headers),
  };
}
