// Behavioural tests for ADMITTED supply artifacts only (2026-11-17). Every run goes through runSandboxed():
// network denied except one 127.0.0.1 fixture port, writes only to a fresh temp dir, never a real target.
// Results: pass / partial / blocked / not-available, with the exact evidence. A help/version line alone is never a pass.
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { runSandboxed, linkedLibraries } from '../../lb-supply-gate.mjs';

const FIXTURE_HTML = '<html><head><title>LB fixture</title></head><body><a href="/a?q=1">a</a><form action="/s"><input name="q"></form></body></html>';
async function withFixture(fn) {
  const srv = http.createServer((q, r) => {
    const u = new URL(q.url, 'http://x');
    if (u.pathname === '/') { r.setHeader('content-type', 'text/html'); return r.end(FIXTURE_HTML); }
    if (u.pathname === '/admin') { r.writeHead(301, { location: '/admin/' }); return r.end(); }
    if (u.pathname === '/admin/') return r.end('admin area');
    if (u.pathname === '/a' || u.pathname === '/s') { r.setHeader('content-type', 'text/html'); return r.end(`<p>${String(u.searchParams.get('q') ?? '').replace(/[<>"'&]/g, '')}</p>`); }
    r.statusCode = 404; r.end('nf');
  });
  await new Promise((res) => srv.listen(0, '127.0.0.1', res));
  try { return await fn(srv.address().port); } finally { srv.close(); }
}
const tmp = () => fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'lb-beh-')));
const findBin = (root, name) => {
  const hits = []; const walk = (d) => { for (const e of fs.readdirSync(d, { withFileTypes: true })) { const p = path.join(d, e.name); if (e.isDirectory()) walk(p); else if (e.name === name) hits.push(p); } };
  walk(root); return hits[0] ?? null;
};
const tail = (s, n = 400) => String(s ?? '').trim().slice(-n);

function goTool(name, mkArgs, expect) {
  return async ({ root }) => {
    const bin = findBin(root, name); if (!bin) return { result: 'not-available', evidence: `${name} not found in the admitted tree` };
    const deps = linkedLibraries(bin);
    const work = tmp();
    return withFixture(async (port) => {
      const words = path.join(work, 'words.txt'); fs.writeFileSync(words, 'admin\nnothing\nindex\n');
      const argv = [bin, ...mkArgs({ port, words, work })];
      const r = await runSandboxed(argv, { writable: [work], loopbackPort: port, timeoutMs: 120000 });
      const ok = expect.test(r.stdout + r.stderr);
      return { result: ok ? (deps.status === 'ok' ? 'pass' : 'partial') : 'blocked', argv: argv.map((a) => a.replace(work, '<tmp>')), exit: r.code, evidence: tail(r.stdout || r.stderr), otool: deps,
        sandbox: `network denied except 127.0.0.1:${port} (fixture), writes only to a temp dir` };
    });
  };
}

const B = {
  ffuf: goTool('ffuf', ({ port, words }) => ['-u', `http://127.0.0.1:${port}/FUZZ`, '-w', words, '-mc', '200,301', '-s'], /admin/),
  gobuster: goTool('gobuster', ({ port, words }) => ['dir', '-u', `http://127.0.0.1:${port}/`, '-w', words, '-q', '--no-color'], /admin/),
  httpx: goTool('httpx', ({ port }) => ['-u', `http://127.0.0.1:${port}/`, '-title', '-silent', '-disable-update-check'], /LB fixture/),
  katana: goTool('katana', ({ port }) => ['-u', `http://127.0.0.1:${port}/`, '-silent', '-disable-update-check'], /\/a\?q=1/),
  nuclei: goTool('nuclei', ({ port, work }) => { fs.writeFileSync(path.join(work, 't.yaml'), 'id: lb-fixture-title\ninfo: {name: lb, author: lb, severity: info}\nhttp:\n  - method: GET\n    path: ["{{BaseURL}}/"]\n    matchers: [{type: word, words: ["LB fixture"]}]\n'); return ['-u', `http://127.0.0.1:${port}`, '-t', path.join(work, 't.yaml'), '-silent', '-disable-update-check', '-duc', '-ni']; }, /lb-fixture-title/),
  dalfox: goTool('dalfox', ({ port }) => ['url', `http://127.0.0.1:${port}/a?q=1`, '--silence'], /./),
  subfinder: async () => ({ result: 'not-available', evidence: 'subfinder only queries public passive sources on the internet; no safe local fixture exists, and the sandbox denies the network. Not claimed to work.' }),
};
export function behaviourFor(tool) {
  return B[tool] ?? (async () => ({ result: 'not-available', evidence: `no sandboxed behavioural harness implemented for ${tool} yet` }));
}
