// Read what a live, in-scope site serves to every visitor: pages, scripts and
// source maps. Armor's own fetcher makes plain read requests and nothing else:
// no forms, no made-up values, no guessed addresses. The tools never touch the
// site; they read the copies in the sealed box.
import { crawlReviewPages, fetchPublicBytes, canonicalizeReviewURL } from './review-intake.mjs';
import { urlAllowed } from './bounty.mjs';
import crypto from 'node:crypto';
import { memorySource } from './code-scan-loop.mjs';

// A link can do something even when it is only opened.
const ACTS = /log-?_?out|sign-?_?out|log-?off|delete|remove|destroy|unsubscribe|deactivate|disable|cancel|revoke|reset|purchase|checkout|\/pay\b|confirm|approve|accept|reject|vote|add[-_]?to|action=|\bdo=/i;

export async function liveSource({ url, program, username, maxPages = 32, maxScripts = 60, fetchBytes = fetchPublicBytes, wait, signal = null, onProgress = () => {} }) {
  if (!program?.confirmed) throw new Error('Confirm the program’s rules before reading a live site.');
  if (program.automation === 'forbidden') throw new Error('This program does not allow automated tools, so Armor will not open the site.');
  const start = canonicalizeReviewURL(url);
  if (!urlAllowed(program, start.href)) throw new Error('That address is not in the program’s scope.');
  if (!username && /\{username\}/.test(JSON.stringify([program.userAgent, program.headers]))) throw new Error('This program needs your researcher name on every request.');
  const fill = (s) => s.replace(/\{\s*username\s*\}|<username>/gi, username || '');
  const rps = Math.min(program.maxPerSecond || 1, 2);
  const headers = Object.fromEntries(Object.entries(program.headers || {}).map(([k, v]) => [k, fill(v)])), userAgent = program.userAgent ? fill(program.userAgent) : undefined;
  const files = {}, skipped = [], pause = wait || ((ms) => new Promise((r) => { const t = setTimeout(done, ms); function done() { clearTimeout(t); signal?.removeEventListener('abort', done); r(); } signal?.addEventListener('abort', done, { once: true }); }));
  const live = () => { if (signal?.aborted) throw new Error('Stopped.'); };
  // Runs before every request, redirects included.
  const allowUrl = (u) => {
    live();
    if (!urlAllowed(program, u.href)) { skipped.push({ file: u.href, reason: 'Out of scope.' }); throw new Error('out of scope'); }
    if (u.href !== start.href && ACTS.test(u.pathname + u.search)) { skipped.push({ file: u.href, reason: 'Opening this link might change something.' }); throw new Error('skipped'); }
  };
  let last = 0, chain = Promise.resolve(), count = 0;
  // One request at a time, never faster than the program allows.
  const get = (href, opts = {}) => (chain = chain.catch(() => {}).then(async () => {
    const u = canonicalizeReviewURL(href);
    allowUrl(u);
    const due = last + 1000 / rps - Date.now(); if (due > 0) await pause(due); live(); last = Date.now();
    const r = await fetchBytes(u.href, { ...opts, allowUrl, headers, userAgent, rps, allowPartial: true, maxBytes: 8 * 1024 * 1024, scope: opts.scope ?? { hosts: [u.hostname], origins: [u.origin], pathPrefixes: ['/'] }, requestOrigin: u.href, inScopeHosts: [u.hostname] });
    onProgress({ fetched: ++count, url: u.href });
    return r;
  }));
  const nameOf = (href, type = '') => { const u = new URL(href); let p = u.pathname.replace(/\/$/, '/index.html').replace(/(^|\/)\.\.?(?=\/)/g, '$1_').slice(0, 200); if (/html/.test(type) && !/\.\w{1,5}$/.test(p)) p += '.html';
    if (!u.search) return `${u.hostname}${p}`;
    const tag = crypto.createHash('sha256').update(u.search).digest('hex').slice(0, 8), dot = p.lastIndexOf('.') > p.lastIndexOf('/') ? p.lastIndexOf('.') : p.length;
    return `${u.hostname}${p.slice(0, dot)}~${tag}${p.slice(dot)}`;
  };

  const crawl = await crawlReviewPages(start.href, { fetchBytes: get, pageBudget: maxPages, maxDepth: 3, rps, headers, userAgent, scope: { hosts: [start.hostname], pathPrefixes: ['/'] } });
  for (const r of crawl.refused) if (!skipped.some((s) => s.file === r.url)) skipped.push({ file: r.url, reason: r.reason === 'out-of-scope' ? 'Out of scope.' : r.reason });
  live();
  const scripts = new Set();
  for (const page of crawl.fetched) {
    files[nameOf(page.url, page.contentType)] = page.bytes;
    if (/html/.test(page.contentType)) for (const m of page.bytes.toString('utf8').matchAll(/<script\b[^>]*\bsrc\s*=\s*["']?([^"'\s>]+)/gi)) { try { scripts.add(canonicalizeReviewURL(m[1], page.url).href); } catch { /* not a public https address */ } }
  }
  for (const href of [...scripts].slice(0, maxScripts)) {
    let r; try { r = await get(href); } catch (e) { if (!skipped.some((s) => s.file === href)) skipped.push({ file: href, reason: e.message }); continue; }
    const text = r.bytes.toString('utf8'); files[nameOf(href)] = r.bytes;
    const map = /[#@]\s*sourceMappingURL=(\S+)\s*$/.exec(text.slice(-2000))?.[1];
    if (!map || map.startsWith('data:')) continue;
    try {
      const at = canonicalizeReviewURL(map, href), json = JSON.parse((await get(at.href)).bytes.toString('utf8'));
      (json.sources || []).forEach((s, i) => { const body = json.sourcesContent?.[i]; if (typeof body === 'string' && !/node_modules/.test(s)) files[`${at.hostname}/original/${String(s).replace(/^\w+:\/+/, '').split('/').filter((x) => x && x !== '..' && x !== '.').join('/').slice(0, 200)}`] = Buffer.from(body); });
    } catch { /* no public source map */ }
  }
  live();
  if (scripts.size > maxScripts) skipped.push({ file: `${scripts.size - maxScripts} more scripts`, reason: 'Script limit reached.' });
  return memorySource(files, { kind: 'live', label: start.hostname, skipped });
}
