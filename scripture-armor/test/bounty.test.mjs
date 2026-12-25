// Program rules, live reading and individual bug reports.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readProgram, confirmProgram, hostAllowed, buildReports, confirmReport, renderReport, cvss } from '../bounty.mjs';
import { liveSource } from '../live-source.mjs';
import { fetchPublicBytes } from '../review-intake.mjs';
import { urlAllowed } from '../bounty.mjs';
import { EventEmitter } from 'node:events';

const PAGE = `Acme Shop bug bounty
Rules of engagement
Automated tooling is limited to 5 requests/second.
User-Agent: Intigriti-Researcher/{username}
Please add the header X-Bug-Bounty: {username}
In scope
*.shop.example.com  Tier 1
api.example.com  Tier 2
https://github.com/acme/shop
Out of scope
blog.shop.example.com
- Missing security headers
- Open redirects without additional impact
- Self-XSS
`;
const program = () => confirmProgram(readProgram(PAGE, { name: 'Acme' }));
const scan = (findings) => ({ schema: 'scripture-armor.code-scan/1', target: { kind: 'live', label: 'www.shop.example.com' }, findings });
const F = (o) => ({ id: 'a1', cls: 'sql-injection', severity: 'critical', confidence: 'high', file: 'src/db.js', line: 4, detail: 'Outside input is placed into a database query.', fix: 'Use parameters.', tools: ['source-scan'], ...o });
const proof = { reproduced: true, understood: true, asset: 'www.shop.example.com', endpoint: 'https://www.shop.example.com/items?id=1', steps: ['Sign in with my own test account.', 'Open the items page and change the id value.'], observed: 'The page returned an item that belongs to my second test account.', impact: 'Any visitor can read other customers’ orders.' };

test('reads scope, speed limit, headers and exclusions from a program page', () => {
  const p = readProgram(PAGE, { name: 'Acme' });
  assert.deepEqual(p.inScope, ['*.shop.example.com', 'api.example.com', 'github.com/acme/shop']);
  assert.deepEqual(p.outOfScope, ['blog.shop.example.com']);
  assert.equal(p.maxPerSecond, 5);
  assert.equal(p.userAgent, 'Intigriti-Researcher/{username}');
  assert.deepEqual(p.headers, { 'X-Bug-Bounty': '{username}' });
  assert.ok(p.excluded.includes('open-redirect'));
  assert.equal(p.automation, 'limited');
  assert.equal(p.confirmed, false);
  assert.equal(readProgram('Limit: 45 requests per minute').maxPerSecond, 0.75);
  assert.equal(readProgram('The use of automated scanners is not allowed.').automation, 'forbidden');
  assert.equal(readProgram('hello').automation, 'unknown');
  assert.ok(readProgram('hello').unsure.length >= 2);
});

test('scope: wildcards match, exclusions win, look-alike hosts do not', () => {
  const p = program();
  assert.equal(hostAllowed(p, 'www.shop.example.com'), true);
  assert.equal(hostAllowed(p, 'blog.shop.example.com'), false);
  for (const h of ['example.com', 'evilshop.example.com', 'www.shop.example.com.evil.test', 'api.example.com.evil.test']) assert.equal(hostAllowed(p, h), false, h);
});

test('live reading: plain reads only, inside scope, at the program speed, skipping links that do things', async () => {
  const calls = [];
  const page = (body, type = 'text/html') => ({ bytes: Buffer.from(body), contentType: type });
  const site = {
    'https://www.shop.example.com/': page('<a href="/about">a</a><a href="/logout">x</a><a href="/cart/delete?id=3">y</a><a href="https://blog.shop.example.com/">b</a><script src="/app.js"></script><script src="https://cdn.other.test/x.js"></script>'),
    'https://www.shop.example.com/about': page('<p>about</p>'),
    'https://www.shop.example.com/app.js': page('el.innerHTML = location.hash;\n//# sourceMappingURL=app.js.map', 'text/javascript'),
    'https://www.shop.example.com/app.js.map': page(JSON.stringify({ sources: ['../src/a.ts'], sourcesContent: ['eval(location.hash)'] }), 'application/json'),
  };
  const fetchBytes = async (url, o) => { calls.push({ url, ...o }); const r = site[url]; if (!r) throw new Error('404'); return { ...r, url }; };
  const src = await liveSource({ url: 'https://www.shop.example.com/', program: program(), username: 'ronin', fetchBytes, wait: async () => {} });
  const names = src.list().map((f) => f.name);
  assert.ok(names.some((n) => n.endsWith('app.js')) && names.some((n) => /src\/a\.ts$/.test(n)), names.join());
  assert.ok(!calls.some((c) => /logout|delete|blog|cdn\.other/.test(c.url)), calls.map((c) => c.url).join());
  assert.ok(calls.every((c) => c.userAgent === 'Intigriti-Researcher/ronin' && c.headers['X-Bug-Bounty'] === 'ronin' && c.rps <= 2 && !c.method && !c.body));
  assert.ok(src.skipped.some((s) => /logout/.test(s.file)) && src.skipped.some((s) => /blog/.test(s.file)));
});

test('live reading refuses: unconfirmed rules, out of scope, and programs that forbid tools', async () => {
  const fetchBytes = async () => { throw new Error('must not be called'); };
  await assert.rejects(liveSource({ url: 'https://www.shop.example.com/', program: readProgram(PAGE), username: 'r', fetchBytes }), /confirm/i);
  await assert.rejects(liveSource({ url: 'https://other.test/', program: program(), username: 'r', fetchBytes }), /scope/i);
  await assert.rejects(liveSource({ url: 'https://blog.shop.example.com/', program: program(), username: 'r', fetchBytes }), /scope/i);
  const no = confirmProgram({ ...readProgram(PAGE), automation: 'forbidden' });
  await assert.rejects(liveSource({ url: 'https://www.shop.example.com/', program: no, username: 'r', fetchBytes }), /automated/i);
});

test('a report names every tool that found the bug, once, and keeps that out of the text you send', () => {
  const [r] = buildReports(scan([F({ foundBy: ['Source scan', 'sqlmap'] }), F({ id: 'b2', file: 'src/view.js', line: 9, sink: { file: 'src/db.js', line: 4 }, foundBy: ['sqlmap', 'Ghauri'] })]), program());
  assert.match(r.title, /^[A-Z].{4,}: [\w.-]+$/, 'the kind of flaw, then the file: reads well for "lets strangers in" too');
  assert.deepEqual(r.foundBy, ['Source scan', 'sqlmap', 'Ghauri']); assert.doesNotMatch(renderReport(r), /Ghauri/); assert.deepEqual(buildReports(scan([F()]), program())[0].foundBy, []);
});

test('one report per bug, each fitted to the rules, none ready before a person proves it', () => {
  const reports = buildReports(scan([F(), F({ id: 'a2', line: 9, sink: { file: 'src/lib.js', line: 3 } }), F({ id: 'a3', file: 'src/x.js', sink: { file: 'src/lib.js', line: 3 } }), F({ id: 'b', cls: 'open-redirect', severity: 'medium', line: 7 }), F({ id: 'c', cls: 'quantum-crypto', severity: 'medium', line: 8 })]), program(), { username: 'ronin' });
  assert.equal(reports.filter((r) => r.cls === 'sql-injection').length, 2, 'two callers of one broken helper are one bug');
  assert.match(reports.find((r) => r.cls === 'open-redirect').blocked[0], /program/i);
  assert.match(reports.find((r) => r.cls === 'quantum-crypto').blocked[0], /reject|theor/i);
  const r = reports.find((x) => x.cls === 'sql-injection');
  assert.equal(r.status, 'needs-proof');
  assert.match(renderReport(r), /DRAFT/);
  for (const [k, v] of Object.entries({ reproduced: false, understood: false, steps: ['x'], observed: 'ok', impact: '', asset: 'other.test' })) assert.throws(() => confirmReport(r, { ...proof, [k]: v }, program()), Error, k);
  const ready = confirmReport(r, proof, program());
  const text = renderReport(ready);
  assert.equal(ready.status, 'ready');
  assert.doesNotMatch(text, /DRAFT/);
  for (const s of ['## Asset', '## Endpoint', '## Type', '## Severity', '## Proof of concept', '## Impact', '## Where the flaw is', '## How someone could get in', '## Recommended fix', '## Use of AI', 'CWE-89', 'src/db.js', proof.observed]) assert.ok(text.includes(s), s);
  assert.throws(() => confirmReport(reports.find((x) => x.cls === 'open-redirect'), proof, program()), /rules/i);
});

test('severity score follows CVSS 3.1', () => {
  assert.equal(cvss('AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'), 9.8);
  assert.equal(cvss('AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N'), 6.1);
  assert.equal(cvss('AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N'), 6.5);
  assert.equal(cvss('AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H'), 10);
});

test('scope with a path covers only that path, for sites and repositories alike', async () => {
  const p = confirmProgram(readProgram('In scope\nhttps://github.com/acme/shop\nhttps://www.example.com/app\n*.api.example.com\nOut of scope\nhttps://www.example.com/app/admin\nAutomated tools are allowed'));
  for (const u of ['https://github.com/acme/shop', 'https://github.com/acme/shop/blob/x.js', 'https://www.example.com/app', 'https://www.example.com/app/a?b=1', 'https://v1.api.example.com/x']) assert.equal(urlAllowed(p, u), true, u);
  for (const u of ['https://github.com/other/project', 'https://github.com/acme/shop-private', 'https://github.com/', 'https://www.example.com/', 'https://www.example.com/application', 'https://www.example.com/app/admin/x', 'https://www.example.com/app/%2e%2e/secret', 'https://www.example.com/app/..%2fsecret']) assert.equal(urlAllowed(p, u), false, u);
  let hit = 0;
  await assert.rejects(liveSource({ url: 'https://github.com/other/project', program: p, username: 'r', fetchBytes: async () => { hit++; } }), /scope/i);
  assert.equal(hit, 0);
});

test('every redirect is checked before it is requested: no action links, no leaving scope', async () => {
  for (const location of ['/delete?id=1', '/logout', 'https://blog.shop.example.com/']) {
    const asked = [];
    const request = (url, opts, cb) => {
      const href = typeof url === 'string' ? url : url.href || `https://${opts?.host || url.hostname}${url.path}`; asked.push(String(href));
      const req = new EventEmitter(); req.end = () => {}; req.setTimeout = () => {}; req.destroy = () => {};
      const reply = cb || opts; setImmediate(() => { const res = new EventEmitter(); res.statusCode = 302; res.headers = { location }; res.resume = () => {}; res.destroy = () => {}; reply(res); setImmediate(() => res.emit('end')); });
      return req;
    };
    const fetchBytes = (u, o) => fetchPublicBytes(u, { ...o, request, resolve: async () => [{ address: '93.184.216.34', family: 4 }] });
    await assert.rejects(liveSource({ url: 'https://www.shop.example.com/', program: program(), username: 'r', fetchBytes, wait: async () => {} }));
    assert.equal(asked.length, 1, `${location}: ${asked.join(' ')}`);
  }
});

test('stop during a speed-limit wait sends nothing more and returns at once', async () => {
  const slow = confirmProgram(readProgram('In scope\nwww.shop.example.com\nAutomated tools: at most 1 request per hour'));
  const ac = new AbortController(); let calls = 0;
  const fetchBytes = async (url) => { calls++; setTimeout(() => ac.abort(), 20); return { url, contentType: 'text/html', bytes: Buffer.from('<a href="/two">2</a>') }; };
  const t = Date.now();
  await assert.rejects(liveSource({ url: 'https://www.shop.example.com/', program: slow, username: 'r', fetchBytes, signal: ac.signal }), /Stopped/);
  assert.equal(calls, 1);
  assert.ok(Date.now() - t < 2000);
});

test('addresses that differ only by their query are both kept', async () => {
  const site = { '/': '<script src="/a.php?id=one"></script><script src="/a.php?id=two"></script>', '/a.php?id=one': 'one()', '/a.php?id=two': 'two()' };
  const fetchBytes = async (url) => { const u = new URL(url); return { url, contentType: u.pathname === '/' ? 'text/html' : 'text/javascript', bytes: Buffer.from(site[u.pathname + u.search]) }; };
  const src = await liveSource({ url: 'https://www.shop.example.com/', program: program(), username: 'r', fetchBytes, wait: async () => {} });
  const all = src.list().map((f) => String(src.read(f.name)));
  assert.ok(all.includes('one()') && all.includes('two()'), all.join('|'));
});

test('a ban on automated tools is kept even beside a request limit', () => {
  const of = (t) => readProgram(t).automation;
  assert.equal(of('Automated scanning is prohibited. Manual testing is limited to 2 requests per second.'), 'forbidden');
  assert.equal(of('Do not use automated scanners. Max 5 requests per second.'), 'forbidden');
  assert.equal(of('Automated tools must not exceed 5 requests per second.'), 'limited');
  assert.equal(of('Do not run automated tools at more than 5 requests per second.'), 'limited');
  assert.equal(of('Automated tooling is limited to 5 requests/second.'), 'limited');
});
