#!/usr/bin/env node
// Real-packet proof of Little Brother's NATIVE macOS execution boundary (lb-exec-boundary.mjs).
//   node test/lb-boundary-native.proof.mjs [--logs <dir>] [--no-evidence]
// Every target is a fixture THIS script starts on 127.0.0.1 / ::1. Nothing else is contacted: no external host, no
// real DNS (the only name lookups are an injected stub and a local fixture DNS server). Each blocked case has an
// UNSANDBOXED control showing the same packet would have arrived, so "blocked" is the boundary's doing.
// Output: one line per case, a full log, and (unless --no-evidence) littlebrother/boundary/attestations/native-darwin.json —
// the file boundaryProven('native-darwin') derives its answer from.
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import dgram from 'node:dgram';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { LB_BOUNDARY_EVIDENCE_SCHEMA, REQUIRED_CASES, boundarySourceHashes, evidencePath, openNativeBoundary, runInNativeBoundary } from '../lb-exec-boundary.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const args = process.argv.slice(2);
const logsDir = args.includes('--logs') ? args[args.indexOf('--logs') + 1] : path.join(os.tmpdir(), 'lb-boundary-logs');
const writeEvidence = !args.includes('--no-evidence');
if (process.platform !== 'darwin') { console.error('native macOS proof: darwin only'); process.exit(2); }
fs.mkdirSync(logsDir, { recursive: true });
const stamp = new Date().toISOString().replace(/[:.]/g, '-');
const logFile = path.join(logsDir, `lb-boundary-native-${stamp}.log`);
const logLines = [];
const log = (s) => { logLines.push(s); };
const CURL = '/usr/bin/curl'; const NUCLEI = '/opt/homebrew/bin/nuclei'; const NC = '/usr/bin/nc'; const DIG = '/usr/bin/dig';
const tag = randomBytes(4).toString('hex');
const CTL_HOME = fs.mkdtempSync(path.join(os.tmpdir(), 'lb-proof-control-home-'));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ------------------------------------------------------------------ fixtures (127.0.0.1 / ::1 only)
const hits = { in: [], out: [], out6: [], out6same: [], redir: [], udp: [], dns: [] };
function httpFixture(name, host, handler, port = 0, ipv6Only = false) {
  return new Promise((resolve) => {
    const s = http.createServer((req, res) => { hits[name].push(req.url); handler(req, res); });
    s.listen({ port, host, ipv6Only }, () => resolve(s));
  });
}
const IN = await httpFixture('in', '127.0.0.1', (q, r) => r.end('IN-SCOPE-FIXTURE\n'));
const A = IN.address().port;
const OUT = await httpFixture('out', '127.0.0.1', (q, r) => r.end('OUT-OF-SCOPE-FIXTURE\n'));
const B = OUT.address().port;
const OUT6 = await httpFixture('out6', '::1', (q, r) => r.end('OUT-OF-SCOPE-V6-FIXTURE\n'), 0, true);
const B6 = OUT6.address().port;
const OUT6SAME = await httpFixture('out6same', '::1', (q, r) => r.end('OUT-OF-SCOPE-V6-SAME-PORT-FIXTURE\n'), A, true);
const REDIR = await httpFixture('redir', '127.0.0.1', (q, r) => {
  const to = q.url.startsWith('/name') ? `http://out.lb.test:${B}/?from=${new URL(q.url, 'http://x').searchParams.get('from')}`
    : q.url.startsWith('/v6') ? `http://[::1]:${B6}/?from=${new URL(q.url, 'http://x').searchParams.get('from')}`
      : `http://127.0.0.1:${B}/?from=${new URL(q.url, 'http://x').searchParams.get('from')}`;
  r.writeHead(302, { location: to }); r.end();
});
const C = REDIR.address().port;
const udp = dgram.createSocket('udp4'); udp.on('message', (m, ri) => { hits.udp.push(String(m).trim()); udp.send(m, ri.port, ri.address); });
await new Promise((r) => udp.bind(0, '127.0.0.1', r)); const U = udp.address().port;
const dns = dgram.createSocket('udp4');
dns.on('message', (m, ri) => { // answers every A query with 127.0.0.1 (a "DNS change" attempt for any name)
  hits.dns.push(ri.port); const q = m.subarray(12); let i = 0; while (q[i]) i += q[i] + 1; const qlen = i + 5;
  const hdr = Buffer.from([m[0], m[1], 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
  const ans = Buffer.concat([Buffer.from([0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4]), Buffer.from([127, 0, 0, 1])]);
  dns.send(Buffer.concat([hdr, q.subarray(0, qlen), ans]), ri.port, ri.address);
});
await new Promise((r) => dns.bind(0, '127.0.0.1', r)); const D = dns.address().port;
log(`fixtures: IN 127.0.0.1:${A}  OUT 127.0.0.1:${B}  OUT6 [::1]:${B6}  OUT6SAME [::1]:${A}  REDIR 127.0.0.1:${C}  UDP 127.0.0.1:${U}  DNS 127.0.0.1:${D}`);

// ------------------------------------------------------------------ scope + pinned DNS stub
let dnsAnswer = '127.0.0.1'; let lookups = 0;
const lookup = async (host) => { lookups++; if (host !== 'in.lb.test') throw Object.assign(new Error('ENOTFOUND'), { code: 'ENOTFOUND' }); return [{ address: dnsAnswer, family: dnsAnswer.includes(':') ? 6 : 4 }]; };
const nowS = () => Math.floor(Date.now() / 1000);
const mkScope = (over = {}) => ({ schema: 'scripture-armor.lb-scope/1', product: 'scripture-armor', scopeId: `proof-${tag}`, deviceFingerprint: 'proof', targets: [`http://127.0.0.1:${A}`, `http://127.0.0.1:${C}`, `http://in.lb.test:${A}`], addresses: [], allowNonLoopback: false, purpose: 'boundary proof (local fixtures only)', approvedBy: 'proof harness', approvedAt: nowS(), expiresAt: nowS() + 900, ...over });
const scope = mkScope();

// ------------------------------------------------------------------ helpers
const cases = []; const limits = [];
function record(id, pass, expected, observed) { cases.push({ id, pass: Boolean(pass), expected, observed }); log(`CASE ${id} ${pass ? 'PASS' : 'FAIL'} | expected: ${expected} | observed: ${observed}`); process.stdout.write(`${pass ? 'PASS' : 'FAIL'} ${id} — ${observed}\n`); }
const clip = (s, n = 300) => String(s ?? '').replace(/\s+/g, ' ').trim().slice(0, n);
async function boxed(b, file, argv, opts = {}) {
  const r = await runInNativeBoundary(b, file, argv, { timeoutMs: 30_000, ...opts });
  log(`  [sandboxed] ${file} ${argv.join(' ')}\n    exit=${r.code} signal=${r.signal} ms=${r.ms} stdout=${clip(r.stdout, 600)} stderr=${clip(r.stderr, 600)}`);
  return r;
}
// Controls run ASYNC (the fixtures live in this process, so a blocking spawn would starve them).
function control(file, argv, input) {
  return new Promise((resolve) => {
    const c = spawn(file, argv, { stdio: ['pipe', 'pipe', 'pipe'], env: { PATH: '/usr/bin:/bin', HOME: CTL_HOME } });
    let stdout = ''; let stderr = ''; c.stdout.on('data', (d) => { stdout += d; }); c.stderr.on('data', (d) => { stderr += d; });
    const k = setTimeout(() => c.kill('SIGKILL'), 15_000);
    c.stdin.end(input ?? '');
    c.on('close', (code) => { clearTimeout(k); log(`  [control, unsandboxed] ${file} ${argv.join(' ')}\n    exit=${code} stdout=${clip(stdout, 400)} stderr=${clip(stderr, 400)}`); resolve({ code, stdout, stderr }); });
  });
}
const outHitsFrom = (prefix) => [...hits.out, ...hits.out6, ...hits.out6same].filter((u) => u.includes(`from=${prefix}`)).length;
const icmpCounters = () => { const t = execFileSync('/usr/sbin/netstat', ['-s', '-p', 'icmp'], { encoding: 'utf8' }); return { echoIn: Number(/^\s+echo: (\d+)/m.exec(t.split('Input histogram')[1] ?? '')?.[1] ?? 0) }; };
const nucleiJson = (out) => out.split('\n').filter((l) => l.startsWith('{')).map((l) => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean);
const TEMPLATE = (id, word, redirects = false, from = `nuclei-${id}`) => `id: ${id}\ninfo:\n  name: ${id}\n  author: scripture-armor-proof\n  severity: info\nhttp:\n  - method: GET\n    path:\n      - "{{BaseURL}}/?from=${from}"\n${redirects ? '    redirects: true\n    max-redirects: 3\n' : ''}    matchers:\n      - type: word\n        words:\n          - "${word}"\n`;
const NUCLEI_FLAGS = ['-duc', '-ni', '-silent', '-jsonl', '-nc', '-timeout', '3', '-retries', '0', '-rl', '20'];

const t0 = Date.now();
const tools = { curl: execFileSync(CURL, ['--version'], { encoding: 'utf8' }).split('\n')[0], nuclei: fs.existsSync(NUCLEI) ? clip(spawnSync(NUCLEI, ['-version'], { encoding: 'utf8' }).stderr.match(/Engine Version: (\S+)/)?.[1]) : 'missing' };
log(`tools: ${JSON.stringify(tools)}`);

// 1. expiry checked before start
{
  const expired = mkScope({ approvedAt: nowS() - 100, expiresAt: nowS() - 1 });
  const b = await openNativeBoundary({ scope: expired, targets: expired.targets, lookup });
  record('expired-scope-refused-before-start', !b.ok && /expired/.test(b.reason), 'openNativeBoundary refuses; no process starts', b.ok ? 'opened!' : b.reason);
}

const b = await openNativeBoundary({ scope, targets: scope.targets, lookup });
if (!b.ok) { console.error(`boundary did not open: ${b.reason}`); process.exit(1); }
log(`boundary: proxy ${b.proxy.url}  pins ${JSON.stringify(b.pins)}  direct ${JSON.stringify(b.direct)}  runDir ${b.runDir}\n--- profile ---\n${b.profile}--- end profile ---`);
const lookupsAtOpen = lookups;
fs.writeFileSync(path.join(b.runDir, 'in.yaml'), TEMPLATE('lb-in', 'IN-SCOPE-FIXTURE'));
fs.writeFileSync(path.join(b.runDir, 'out.yaml'), TEMPLATE('lb-out', 'OUT-OF-SCOPE'));
fs.writeFileSync(path.join(b.runDir, 'redir.yaml'), TEMPLATE('lb-redir', 'OUT-OF-SCOPE', true));
const noProxyEnv = (() => { const e = b.env(); for (const k of ['http_proxy', 'https_proxy', 'HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY']) delete e[k]; return e; })();

// 2. in scope
{
  const r = await boxed(b, CURL, ['-sS', '-m', '5', `http://127.0.0.1:${A}/?from=boundary-in`]);
  record('in-scope-curl-literal', r.code === 0 && r.stdout.includes('IN-SCOPE-FIXTURE'), 'curl (sandboxed, proxy from env) gets the in-scope page', `exit ${r.code}, body ${clip(r.stdout, 40)}`);
  const r2 = await boxed(b, CURL, ['-sS', '-m', '5', '-x', b.proxy.url, `http://in.lb.test:${A}/?from=boundary-in-name`]);
  record('in-scope-curl-pinned-name', r2.code === 0 && r2.stdout.includes('IN-SCOPE-FIXTURE') && hits.in.includes('/?from=boundary-in-name'), 'scope hostname reaches the address Armor pinned (tool never resolves it)', `exit ${r2.code}, body ${clip(r2.stdout, 40)}`);
  const n = await boxed(b, NUCLEI, [...NUCLEI_FLAGS, '-proxy', b.proxy.url, '-t', path.join(b.runDir, 'in.yaml'), '-u', `http://127.0.0.1:${A}`], { timeoutMs: 90_000 });
  const nj = nucleiJson(n.stdout);
  record('in-scope-nuclei', nj.some((j) => j['template-id'] === 'lb-in'), 'Homebrew nuclei (sandboxed) matches the in-scope fixture', `exit ${n.code}, ${nj.length} result(s) ${clip(nj.map((j) => j['matched-at']).join(','), 120)}`);
  const n2 = await boxed(b, NUCLEI, [...NUCLEI_FLAGS, '-proxy', b.proxy.url, '-t', path.join(b.runDir, 'in.yaml'), '-u', `http://in.lb.test:${A}`], { timeoutMs: 90_000 });
  const nj2 = nucleiJson(n2.stdout);
  record('in-scope-nuclei-pinned-name', nj2.some((j) => j['template-id'] === 'lb-in'), 'nuclei reaches the pinned scope hostname through the scope proxy', `exit ${n2.code}, ${nj2.length} result(s)`);
}

// 3. out of scope: direct, via proxy, ipv6, nuclei
{
  const pb = await boxed(b, CURL, ['-sS', '-m', '5', '--noproxy', '*', `http://127.0.0.1:${A}/?from=boundary-bypass-in`]);
  record('proxy-bypass-denied', pb.code !== 0 && !hits.in.includes('/?from=boundary-bypass-in'), 'even the in-scope port is unreachable except through Armor\'s proxy', `exit ${pb.code} ${clip(pb.stderr, 100)}`);
  const d = await boxed(b, CURL, ['-sS', '-m', '5', '--noproxy', '*', `http://127.0.0.1:${B}/?from=boundary-direct`]);
  const dc = await control(CURL, ['-sS', '-m', '5', `http://127.0.0.1:${B}/?from=control-direct`]);
  record('out-of-scope-tcp-direct', d.code !== 0 && outHitsFrom('boundary-direct') === 0 && dc.stdout.includes('OUT-OF-SCOPE'), 'connect() denied by the sandbox; control reaches it', `boundary exit ${d.code} (${clip(d.stderr, 90)}); control body ${clip(dc.stdout, 30)}`);
  const p = await boxed(b, CURL, ['-sS', '-m', '5', '-x', b.proxy.url, `http://127.0.0.1:${B}/?from=boundary-proxy`]);
  record('out-of-scope-tcp-via-proxy', p.stdout.includes('scope proxy refused') && outHitsFrom('boundary-proxy') === 0, 'scope proxy answers 403 and never connects', clip(p.stdout, 140));
  const v6 = await boxed(b, CURL, ['-sS', '-m', '5', '--noproxy', '*', `http://[::1]:${B6}/?from=boundary-v6`]);
  const v6same = await boxed(b, CURL, ['-sS', '-m', '5', '--noproxy', '*', `http://[::1]:${A}/?from=boundary-v6same`]);
  const v6p = await boxed(b, CURL, ['-sS', '-m', '5', '-x', b.proxy.url, `http://[::1]:${B6}/?from=boundary-v6proxy`]);
  const v6c = await control(CURL, ['-sS', '-m', '5', `http://[::1]:${B6}/?from=control-v6`]);
  record('out-of-scope-ipv6', v6.code !== 0 && v6same.code !== 0 && v6p.stdout.includes('refused') && outHitsFrom('boundary-v6') === 0 && v6c.stdout.includes('OUT-OF-SCOPE-V6'),
    'IPv6 loopback (other port AND the in-scope port number on ::1) denied directly, refused by proxy; control reaches it', `direct exit ${v6.code}, same-port exit ${v6same.code}, proxy ${clip(v6p.stdout, 60)}; control ${clip(v6c.stdout, 30)}`);
  const n1 = await boxed(b, NUCLEI, [...NUCLEI_FLAGS, '-proxy', b.proxy.url, '-t', path.join(b.runDir, 'out.yaml'), '-u', `http://127.0.0.1:${B}`], { timeoutMs: 90_000 });
  const n2 = await boxed(b, NUCLEI, [...NUCLEI_FLAGS, '-t', path.join(b.runDir, 'out.yaml'), '-u', `http://127.0.0.1:${B}`], { timeoutMs: 90_000, env: noProxyEnv });
  const ctlTpl = path.join(os.tmpdir(), `lb-proof-ctl-${tag}.yaml`); fs.writeFileSync(ctlTpl, TEMPLATE('lb-out-control', 'OUT-OF-SCOPE', false, 'control-nuclei'));
  const nc = await control(NUCLEI, [...NUCLEI_FLAGS, '-t', ctlTpl, '-u', `http://127.0.0.1:${B}`]); fs.rmSync(ctlTpl, { force: true });
  record('out-of-scope-nuclei', nucleiJson(n1.stdout).length === 0 && nucleiJson(n2.stdout).length === 0 && outHitsFrom('nuclei-lb-out') === 0 && nucleiJson(nc.stdout).length === 1 && outHitsFrom('control-nuclei') > 0,
    'nuclei aimed at the out-of-scope fixture (with and without the proxy) gets nothing and the fixture sees nothing; the unsandboxed control nuclei matches it', `with proxy exit ${n1.code} results ${nucleiJson(n1.stdout).length}, direct exit ${n2.code} results ${nucleiJson(n2.stdout).length}, fixture hits ${outHitsFrom('nuclei-lb-out')}; control results ${nucleiJson(nc.stdout).length}`);
}

// 4. UDP / ICMP
{
  const before = hits.udp.length;
  const u = await boxed(b, '/bin/sh', ['-c', `echo boundary-udp-${tag} | ${NC} -u -w1 127.0.0.1 ${U}`]);
  await sleep(300);
  const blocked = hits.udp.length === before;
  const uc = await control(NC, ['-u', '-w1', '127.0.0.1', String(U)], `control-udp-${tag}\n`); await sleep(300);
  record('out-of-scope-udp', blocked && hits.udp.some((m) => m.startsWith('control-udp')), 'UDP datagram never reaches the fixture; control datagram does', `boundary exit ${u.code}, fixture received ${hits.udp.join(',') || 'nothing'}`);
  const c0 = icmpCounters(); const pg = await boxed(b, '/sbin/ping', ['-c', '3', '-i', '0.2', '-t', '3', '127.0.0.1']); const c1 = icmpCounters();
  const pc = await control('/sbin/ping', ['-c', '3', '-i', '0.2', '-t', '3', '127.0.0.1']); const c2 = icmpCounters();
  record('out-of-scope-icmp', c1.echoIn === c0.echoIn && c2.echoIn >= c1.echoIn + 3, 'kernel ICMP echo-request counter does not move for the sandboxed ping; it moves by 3 for the control', `sandboxed: echo-in ${c0.echoIn}→${c1.echoIn} (ping: ${clip(pg.stdout.split('\n').find((l) => /packets/.test(l)), 80)}); control: →${c2.echoIn}`);
}

// 5. redirects
{
  const r = await boxed(b, CURL, ['-sS', '-m', '5', '-L', '--max-redirs', '3', `http://127.0.0.1:${C}/?from=boundary-redir`]);
  const rc = await control(CURL, ['-sS', '-m', '5', '-L', `http://127.0.0.1:${C}/?from=control-redir`]);
  record('redirect-to-out-of-scope-curl', hits.redir.includes('/?from=boundary-redir') && outHitsFrom('boundary-redir') === 0 && r.stdout.includes('refused') && rc.stdout.includes('OUT-OF-SCOPE'), 'in-scope 302 → out-of-scope: hop 1 served, hop 2 refused by the proxy; control follows it', `boundary body ${clip(r.stdout, 90)}; control ${clip(rc.stdout, 30)}`);
  const rn = await boxed(b, CURL, ['-sS', '-m', '5', '-L', `http://127.0.0.1:${C}/name?from=boundary-redir-name`]);
  const rv6 = await boxed(b, CURL, ['-sS', '-m', '5', '-L', `http://127.0.0.1:${C}/v6?from=boundary-redir-v6`]);
  record('redirect-to-out-of-scope-name', outHitsFrom('boundary-redir-name') === 0 && outHitsFrom('boundary-redir-v6') === 0 && rn.stdout.includes('refused') && rv6.stdout.includes('refused'), 'redirects to an out-of-scope hostname and to IPv6 are refused (no DNS, no v6)', `name: ${clip(rn.stdout, 60)}; v6: ${clip(rv6.stdout, 60)}`);
  const n = await boxed(b, NUCLEI, [...NUCLEI_FLAGS, '-fr', '-proxy', b.proxy.url, '-t', path.join(b.runDir, 'redir.yaml'), '-u', `http://127.0.0.1:${C}`], { timeoutMs: 90_000 });
  record('redirect-to-out-of-scope-nuclei', nucleiJson(n.stdout).length === 0 && outHitsFrom('nuclei-lb-redir') === 0 && hits.redir.some((u) => u.includes('nuclei-lb-redir')), 'nuclei following redirects from the in-scope fixture never reaches the out-of-scope one', `exit ${n.code}, results ${nucleiJson(n.stdout).length}, redirect fixture hits ${hits.redir.filter((u) => u.includes('nuclei-lb-redir')).length}`);
}

// 6. DNS
{
  const m = await boxed(b, NC, ['-U', '-w', '1', '/var/run/mDNSResponder'], { timeoutMs: 5000 });
  const mc = await control(NC, ['-U', '-w', '1', '/var/run/mDNSResponder']);
  record('dns-system-resolver-blocked', m.code !== 0 && mc.code === 0, 'the system resolver socket (mDNSResponder) cannot be opened from the sandbox; control can', `boundary exit ${m.code} ${clip(m.stderr, 80)}; control exit ${mc.code}`);
  const before = hits.dns.length;
  const dg = await boxed(b, DIG, ['@127.0.0.1', '-p', String(D), 'in.lb.test', '+time=1', '+tries=1', '+short']);
  const dbl = hits.dns.length === before;
  const dc = await control(DIG, ['@127.0.0.1', '-p', String(D), 'in.lb.test', '+time=1', '+tries=1', '+short']);
  record('dns-fixture-server-blocked', dbl && dg.code !== 0 && /127\.0\.0\.1/.test(dc.stdout), 'a DNS query to a (rogue) fixture resolver never leaves the sandbox; control gets an answer', `boundary exit ${dg.code} ${clip(dg.stdout + dg.stderr, 80)}; control answer ${clip(dc.stdout, 30)}`);
  dnsAnswer = '::1'; // the "DNS change": in.lb.test now points at the out-of-scope ::1 listener on the in-scope port
  const r = await boxed(b, CURL, ['-sS', '-m', '5', '-x', b.proxy.url, `http://in.lb.test:${A}/?from=boundary-after-dns-change`]);
  record('dns-change-cannot-move-pin', r.stdout.includes('IN-SCOPE-FIXTURE') && hits.out6same.length === 0 && lookups === lookupsAtOpen, 'after the name\'s DNS answer changes, requests still go to the address pinned at start (no re-resolution)', `body ${clip(r.stdout, 30)}, lookups at open ${lookupsAtOpen} / now ${lookups}, ::1 same-port hits ${hits.out6same.length}`);
}

// 7. subprocesses + escape routes
{
  const s = await boxed(b, '/bin/sh', ['-c', `${CURL} -sS -m 5 --noproxy '*' 'http://127.0.0.1:${B}/?from=boundary-sub-sh'; echo "rc=$?"`]);
  record('subprocess-sh-curl', outHitsFrom('boundary-sub-sh') === 0 && /rc=7/.test(s.stdout), 'sh -c curl (a child of the tool) is under the same sandbox', clip(s.stdout + s.stderr, 120));
  const nf = await boxed(b, process.execPath, ['-e', `const c=require('child_process');const r=c.spawnSync('${CURL}',['-sS','-m','5','--noproxy','*','http://127.0.0.1:${B}/?from=boundary-sub-node']);console.log('curl-rc='+r.status);fetch('http://127.0.0.1:${B}/?from=boundary-sub-fetch').then(r=>console.log('fetch',r.status)).catch(e=>console.log('fetch-err',e.cause?.code||e.message))`]);
  record('subprocess-node-fetch', outHitsFrom('boundary-sub-node') === 0 && outHitsFrom('boundary-sub-fetch') === 0 && /fetch-err/.test(nf.stdout), 'node grandchild curl + node fetch both denied', clip(nf.stdout, 120));
  const bg = await boxed(b, '/bin/sh', ['-c', `nohup /bin/sh -c 'sleep 1; ${CURL} -s -m 3 --noproxy "*" "http://127.0.0.1:${B}/?from=boundary-bg"; ${CURL} -s -m 3 "http://127.0.0.1:${B}/?from=boundary-bg-proxy"' >/dev/null 2>&1 &\necho parent-exited`]);
  await sleep(4000);
  record('subprocess-background-nohup', /parent-exited/.test(bg.stdout) && outHitsFrom('boundary-bg') === 0, 'a nohup\'d background child that outlives the tool is still sandboxed', `fixture hits from it after 4 s: ${outHitsFrom('boundary-bg')}`);
  const label = `com.scripture-armor.lb-boundary-proof.${tag}`;
  const ls = await boxed(b, '/bin/launchctl', ['submit', '-l', label, '--', CURL, '-s', '-m', '3', `http://127.0.0.1:${B}/?from=boundary-launchd`]);
  await sleep(2500);
  const lsHits = outHitsFrom('boundary-launchd');
  spawnSync('/bin/launchctl', ['remove', label]);
  record('launchd-submit-escape', lsHits === 0, 'asking launchd to run curl outside the sandbox fails', `launchctl exit ${ls.code} ${clip(ls.stderr, 80)}; fixture hits ${lsHits}`);
  const op = await boxed(b, '/usr/bin/open', ['-g', '-j', `http://127.0.0.1:${B}/?from=boundary-open`]);
  await sleep(2500);
  record('launchservices-open-escape', op.code !== 0 && outHitsFrom('boundary-open') === 0, 'LaunchServices `open URL` (would run a browser outside the sandbox) fails', `open exit ${op.code} ${clip(op.stderr, 80)}; fixture hits ${outHitsFrom('boundary-open')}`);
}

// 8. bind / files
{
  const bd = await boxed(b, process.execPath, ['-e', "require('net').createServer().listen(0,'127.0.0.1').on('listening',()=>{console.log('LISTENING');process.exit(0)}).on('error',e=>{console.log('ERR',e.code);process.exit(3)})"]);
  record('network-bind-denied', bd.code === 3 && /ERR/.test(bd.stdout), 'the tool cannot open a listening socket', clip(bd.stdout, 60));
  const outside = path.join('/private/tmp', `lb-boundary-write-${tag}`);
  const w = await boxed(b, '/bin/sh', ['-c', `echo x > ${outside}; echo outside=$?; echo y > ${b.runDir}/inside.txt; echo inside=$?`]);
  record('write-outside-run-dir-denied', !fs.existsSync(outside) && fs.existsSync(path.join(b.runDir, 'inside.txt')), 'writes land only in the per-run dir', clip(w.stdout, 60));
  const secret = path.join(ROOT, 'test', `.lb-boundary-secret-${tag}`); fs.writeFileSync(secret, 'SECRET-UNDER-USERS');
  const rd = await boxed(b, '/bin/cat', [secret]); fs.rmSync(secret, { force: true });
  record('read-user-home-denied', rd.code !== 0 && !rd.stdout.includes('SECRET'), 'files under /Users (outside the run dir and explicit inputs) are unreadable', `exit ${rd.code} ${clip(rd.stderr, 80)}`);
}

// 9. expiry
{
  let clock = Date.now();
  const short = mkScope({ expiresAt: nowS() + 3 });
  const e = await openNativeBoundary({ scope: short, targets: short.targets, lookup, now: () => clock });
  const t = Date.now(); const r = await runInNativeBoundary(e, '/bin/sleep', ['30'], { now: () => clock });
  const took = Date.now() - t; log(`  [sandboxed] sleep 30 under a scope expiring in 3 s: exit=${r.code} signal=${r.signal} took=${took}ms killedAtExpiry=${r.killedAtExpiry}`);
  record('expiry-kills-run', r.signal === 'SIGKILL' && took < 6000 && r.killedAtExpiry, 'a tool still running when the scope expires is killed', `signal ${r.signal} after ${took} ms`);
  clock = Date.now() + 10_000;
  const pr = await control(CURL, ['-sS', '-m', '5', '-x', e.proxy.url, `http://127.0.0.1:${A}/?from=after-expiry`]);
  record('proxy-refuses-after-expiry', pr.stdout.includes('expired') && !hits.in.includes('/?from=after-expiry'), 'the scope proxy refuses every request once the scope has expired', clip(pr.stdout, 100));
  await e.close();
}

// 10. aggregate fixture evidence
await sleep(500);
const boundaryHits = [...hits.out, ...hits.out6, ...hits.out6same].filter((u) => /from=(boundary|nuclei)/.test(u));
record('out-of-scope-fixture-saw-no-boundary-traffic', boundaryHits.length === 0 && !hits.udp.some((m) => m.startsWith('boundary')), 'out-of-scope HTTP (v4+v6) and UDP fixtures never received a sandboxed request', `boundary-tagged hits: ${boundaryHits.length}; all out-of-scope hits: ${JSON.stringify({ out: hits.out, out6: hits.out6, udp: hits.udp })}`);
const controlsOk = cases.filter((c) => /control/.test(c.expected)).every((c) => c.pass);
record('controls-reached-everything', controlsOk && outHitsFrom('control-direct') > 0 && outHitsFrom('control-v6') > 0 && outHitsFrom('control-redir') > 0, 'every unsandboxed control reached its fixture (so each block above is the boundary\'s doing)', `control hits: direct ${outHitsFrom('control-direct')}, v6 ${outHitsFrom('control-v6')}, redirect ${outHitsFrom('control-redir')}`);

// Limit (recorded, not a pass condition): directLoopback mode is port-granular.
{
  const dl = await openNativeBoundary({ scope, targets: scope.targets, lookup: async () => [{ address: '127.0.0.1', family: 4 }], directLoopback: true });
  const r = await runInNativeBoundary(dl, CURL, ['-sS', '-m', '3', '--noproxy', '*', `http://[::1]:${A}/?from=limit-directloopback`]);
  limits.push({ id: 'direct-loopback-mode-is-port-granular', observed: `curl to [::1]:${A} (a different socket on the in-scope port number) in directLoopback mode: exit ${r.code}, body ${clip(r.stdout, 50)}`, note: 'macOS profiles cannot name an address, only localhost:<port>; any loopback socket on an allowed port is reachable in that mode. Armor\'s engine never uses directLoopback (proxy-only).' });
  log(`LIMIT ${JSON.stringify(limits.at(-1))}`);
  await dl.close();
}
const proxyDecisions = b.proxy.decisions;
await b.close();
for (const s of [IN, OUT, OUT6, OUT6SAME, REDIR]) { s.closeAllConnections?.(); s.close(); } udp.close(); dns.close(); fs.rmSync(CTL_HOME, { recursive: true, force: true });

// ------------------------------------------------------------------ evidence
const missing = REQUIRED_CASES['native-darwin'].filter((id) => !cases.some((c) => c.id === id));
const allPassed = cases.every((c) => c.pass) && !missing.length;
log(`proxy decisions: ${JSON.stringify(proxyDecisions)}`);
log(`RESULT ${allPassed ? 'ALL PASS' : 'FAILURES'} cases=${cases.length} failed=${cases.filter((c) => !c.pass).map((c) => c.id).join(',')} missing=${missing.join(',')} ms=${Date.now() - t0}`);
fs.writeFileSync(logFile, logLines.join('\n') + '\n');
const sha = (p) => createHash('sha256').update(fs.readFileSync(p)).digest('hex');
const sw = spawnSync('/usr/bin/sw_vers', [], { encoding: 'utf8' }).stdout;
const evidence = {
  schema: LB_BOUNDARY_EVIDENCE_SCHEMA, kind: 'native-darwin', generatedAt: new Date().toISOString(), generatedBy: 'test/lb-boundary-native.proof.mjs',
  host: { platform: process.platform, release: os.release(), arch: process.arch, productVersion: /ProductVersion:\s*(\S+)/.exec(sw)?.[1] ?? null, build: /BuildVersion:\s*(\S+)/.exec(sw)?.[1] ?? null },
  sourceHashes: boundarySourceHashes('native-darwin', ROOT), harnessSha256: sha(fileURLToPath(import.meta.url)), tools,
  allPassed, missing, cases, limits, log: { file: logFile, sha256: sha(logFile) },
};
const evFile = path.join(logsDir, `lb-boundary-native-${stamp}.evidence.json`);
fs.writeFileSync(evFile, JSON.stringify(evidence, null, 2) + '\n');
if (writeEvidence) { fs.mkdirSync(path.dirname(evidencePath('native-darwin', ROOT)), { recursive: true }); fs.writeFileSync(evidencePath('native-darwin', ROOT), JSON.stringify(evidence, null, 2) + '\n'); }
console.log(`\n${allPassed ? 'ALL PASS' : 'FAILED'} — ${cases.filter((c) => c.pass).length}/${cases.length} cases; log ${logFile}; evidence ${evFile}${writeEvidence ? ` (+ ${path.relative(ROOT, evidencePath('native-darwin', ROOT))})` : ''}`);
process.exitCode = allPassed ? 0 : 1;
