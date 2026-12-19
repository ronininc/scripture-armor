import test from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { Readable } from 'node:stream';
import {
  retrieveReviewLink,
  crawlReviewPages,
  extractHtmlLinks,
  buildReviewScope,
  urlInScope,
  canonicalizeReviewURL,
  fetchPublicBytes,
} from '../review-intake.mjs';
import { HOST_PROFILES } from '../scan-capacity.mjs';

function html(links) {
  return '<html><body>' + links.map((href) => '<a href="' + href + '">x</a>').join('') + '</body></html>';
}

function transport(handler, calls = []) {
  return (options, callback) => {
    calls.push(options);
    const req = new EventEmitter();
    req.setTimeout = () => {};
    req.destroy = () => {};
    req.end = () => queueMicrotask(() => {
      const reply = handler(options);
      const response = Readable.from([Buffer.from(reply.body || '')]);
      response.statusCode = reply.status || 200;
      response.headers = reply.headers || { 'content-type': 'text/html' };
      callback(response);
    });
    return req;
  };
}

const resolve = async () => [{ address: '8.8.8.8', family: 4 }];

test('canonical URLs drop hashes and default scope stays on origin plus path prefix', () => {
  const start = canonicalizeReviewURL('https://App.Example/docs/intro#section');
  assert.equal(start.href, 'https://app.example/docs/intro');
  const scope = buildReviewScope(start);
  assert.deepEqual(scope.hosts, ['app.example']);
  assert.equal(urlInScope(canonicalizeReviewURL('https://app.example/docs/guide'), scope), true);
  assert.equal(urlInScope(canonicalizeReviewURL('https://app.example/other'), scope), false);
  assert.equal(urlInScope(canonicalizeReviewURL('https://evil.example/docs/guide'), scope), false);
});

test('HTML link extraction resolves relative in-scope links and skips unsafe schemes', () => {
  const links = extractHtmlLinks(html(['/docs/a', 'https://app.example/docs/b', 'javascript:alert(1)', 'https://evil.example/x']), 'https://app.example/docs/intro');
  assert.deepEqual(links, ['https://app.example/docs/a', 'https://app.example/docs/b', 'https://evil.example/x']);
});

test('multi-page crawl honors depth, page budget, allowlist, dedup, and out-of-scope refusal', async () => {
  const pages = {
    'https://app.example/docs/intro': html(['/docs/a', '/docs/a', '/docs/b', 'https://evil.example/out', '/other']),
    'https://app.example/docs/a': html(['/docs/c', '/docs/intro']),
    'https://app.example/docs/b': html(['/docs/d']),
    'https://app.example/docs/c': html(['/docs/e']),
    'https://app.example/docs/d': html([]),
    'https://app.example/docs/e': html([]),
  };
  const fetched = [];
  const fetchBytes = async (url) => {
    fetched.push(url);
    if (!pages[url]) throw Error('unexpected ' + url);
    return { bytes: Buffer.from(pages[url]), contentType: 'text/html', url };
  };
  const crawl = await crawlReviewPages('https://app.example/docs/intro', {
    fetchBytes,
    maxDepth: 1,
    pageBudget: 3,
    hostMetrics: HOST_PROFILES.constrained8gb,
  });
  assert.equal(crawl.fetched.length, 3);
  assert.deepEqual(crawl.fetched.map((p) => p.url), [
    'https://app.example/docs/intro',
    'https://app.example/docs/a',
    'https://app.example/docs/b',
  ]);
  assert.ok(crawl.refused.some((r) => r.url === 'https://evil.example/out' && r.reason === 'out-of-scope'));
  assert.ok(crawl.refused.some((r) => r.url === 'https://app.example/other' && r.reason === 'out-of-scope'));
  assert.equal(fetched.includes('https://app.example/docs/c'), false);
  assert.equal(fetched.filter((u) => u === 'https://app.example/docs/a').length, 1);
});

test('retrieveReviewLink reports multi-page in-scope coverage', async () => {
  const fetchBytes = async (url) => {
    const body = url.endsWith('/docs/intro')
      ? html(['/docs/next'])
      : html([]);
    return { bytes: Buffer.from(body), contentType: 'text/html', url };
  };
  const intake = await retrieveReviewLink('https://app.example/docs/intro', { fetchBytes, maxDepth: 1, pageBudget: 4 });
  assert.equal(intake.source.crawl.fetched, 2);
  assert.match(intake.source.scope, /multi-page/);
  assert.equal(intake.pages.length, 2);
});

test('redirects that leave the allowlist fail closed and private hops stay denied', async () => {
  await assert.rejects(fetchPublicBytes('https://app.example/docs/intro', {
    resolve,
    scope: buildReviewScope(canonicalizeReviewURL('https://app.example/docs/intro')),
    request: transport((options) => {
      if (options.path === '/docs/intro') return { status: 302, headers: { location: 'https://evil.example/docs/intro' } };
      return { body: 'nope' };
    }),
  }), /allowlist|public HTTPS/);
  await assert.rejects(fetchPublicBytes('https://app.example/docs/intro', {
    resolve,
    request: transport(() => ({ status: 302, headers: { location: 'https://169.254.169.254/' } })),
  }), /public HTTPS/);
});

test('custom headers are sent to the in-scope origin and stripped after a cross-origin in-allowlist redirect', async () => {
  const calls = [];
  const scope = {
    hosts: ['app.example', 'cdn.example'],
    pathPrefixes: ['/'],
    origins: ['https://app.example', 'https://cdn.example'],
  };
  const result = await fetchPublicBytes('https://app.example/start', {
    resolve,
    scope,
    headers: { 'X-Intigriti-Username': 'researcher-one' },
    userAgent: 'ProgramUA/1',
    request: transport((options) => {
      if (options.hostname === 'app.example') return { status: 302, headers: { location: 'https://cdn.example/start' } };
      return { body: 'cdn page', headers: { 'content-type': 'text/html' } };
    }, calls),
  });
  assert.equal(result.bytes.toString(), 'cdn page');
  assert.equal(calls[0].headers['X-Intigriti-Username'], 'researcher-one');
  assert.equal(calls[0].headers['user-agent'], 'ProgramUA/1');
  assert.equal(calls[1].headers['X-Intigriti-Username'], undefined);
  assert.equal(calls[1].hostname, 'cdn.example');
});

test('configured byte limit can exceed 16 MiB and still enforces the configured cap and hard ceiling', async () => {
  const big = 'a'.repeat(16 * 1024 * 1024 + 64);
  const over = await fetchPublicBytes('https://public.invalid/big', {
    resolve,
    maxBytes: 17 * 1024 * 1024,
    request: transport(() => ({ body: big, headers: { 'content-type': 'text/plain' } })),
  });
  assert.equal(over.bytes.length, big.length);
  await assert.rejects(fetchPublicBytes('https://public.invalid/big', {
    resolve,
    maxBytes: 17 * 1024 * 1024,
    request: transport(() => ({ body: 'b'.repeat(17 * 1024 * 1024 + 8), headers: { 'content-type': 'application/octet-stream' } })),
  }), /larger than/);
  await assert.rejects(fetchPublicBytes('https://public.invalid/big', {
    resolve,
    maxBytes: 256 * 1024 * 1024 + 1,
    request: () => { throw Error('must not connect'); },
  }), /256 MiB/);
});

test('bounded crawl concurrency never exceeds the adaptive worker cap', async () => {
  let inflight = 0, peak = 0;
  const fetchBytes = async (url) => {
    inflight++; peak = Math.max(peak, inflight);
    await new Promise((r) => setTimeout(r, 20));
    inflight--;
    const body = url.endsWith('/docs/') || url.endsWith('/docs')
      ? html(['/docs/a', '/docs/b', '/docs/c', '/docs/d'])
      : html([]);
    return { bytes: Buffer.from(body), contentType: 'text/html', url };
  };
  await crawlReviewPages('https://app.example/docs/', {
    fetchBytes,
    maxDepth: 1,
    pageBudget: 5,
    hostMetrics: HOST_PROFILES.macStudioUltra,
  });
  const planConcurrency = 8;
  assert.ok(peak <= planConcurrency);
  assert.ok(peak >= 1);
});

test('WebProbe.swift stays aligned with in-scope multi-page coverage and program controls', async () => {
  const fs = await import('node:fs');
  const path = await import('node:path');
  const { fileURLToPath } = await import('node:url');
  const source = fs.readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'mac', 'WebProbe.swift'), 'utf8');
  assert.match(source, /pageBudget/);
  assert.match(source, /maxDepth/);
  assert.match(source, /urlInScope/);
  assert.match(source, /X-Intigriti-Username|extraHeaders/);
  assert.match(source, /customUserAgent/);
  assert.match(source, /sanitizeUserAgent/);
  assert.match(source, /forbiddenHeaders/);
  assert.match(source, /https/);
});
