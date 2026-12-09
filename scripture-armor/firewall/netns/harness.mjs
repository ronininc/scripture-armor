// Real-packet test bench for the Linux netfilter adapter. RUNS ONLY INSIDE A DISPOSABLE CONTAINER:
//   docker run --rm --network none --cap-add NET_ADMIN --cap-add SYS_ADMIN --cap-add NET_RAW \
//     --device /dev/net/tun -v <code>:/armor:ro -v <work>:/work ronin-kali-bench:latest \
//     node /armor/firewall/netns/harness.mjs --phase main|reboot
// It refuses to run unless /.dockerenv exists and it is root. All namespaces it creates are
// inside the container's own (network-less) namespace; nothing on the host is touched.
//
// What it proves: the Linux adapter enforces the shared policy on REAL packets in a Linux
// network namespace. It does NOT prove anything about a real user device.
import { spawnSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createMockIssuer } from '../test/mock-issuer.mjs';
import { createKeyset, PRODUCTION_ISSUER_KEYSET } from '../signing.mjs';
import { bundledBaseline } from '../baseline.mjs';
import { ensureDeviceKey } from '../enrollment.mjs';
import { verifyReceipt, storeReceipt, loadReceipt, acceptRevocationList } from '../trust.mjs';
import { createPolicyStore } from '../policy-store.mjs';
import { effectivePolicy, decide } from '../policy-v2.mjs';
import { createLinuxNetfilterAdapter, compileLinux, inspectSave } from '../adapters/linux-netfilter.mjs';
import { entitlementFromReceipt, entitlementPermissions } from '../entitlement.mjs';
import { readPrivateJson, writePrivateJson } from '../profile-store.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const FW = path.resolve(here, '..');
const PY = path.join(here, 'probe.py');
const argv = Object.fromEntries(process.argv.slice(2).reduce((acc, a, i, arr) => (a.startsWith('--') ? [...acc, [a.slice(2), arr[i + 1]]] : acc), []));
const WORK = argv.work || '/work';
const PHASE = argv.phase || 'main';
const RUN = path.join(WORK, 'run', PHASE); const STATE = path.join(WORK, 'state'); const OUT = path.join(WORK, 'out');
const T0 = 1_800_000_000; // fixed TEST epoch seconds for receipts (wall clock is injected, not the host clock)

if (!fs.existsSync('/.dockerenv') || process.getuid() !== 0) { console.error('refusing: this bench only runs as root inside a disposable container'); process.exit(2); }
for (const d of [RUN, STATE, OUT]) fs.mkdirSync(d, { recursive: true });
// Docker mounts /proc/sys read-only. Remount it rw inside THIS container's mount namespace only, so
// per-network-namespace net.* sysctls (forwarding, DAD) can be set in the namespaces created
// below. Only per-netns keys are ever written, and only inside those namespaces.
spawnSync('mount', ['-o', 'remount,rw', '/proc/sys']);
const rawLog = fs.createWriteStream(path.join(OUT, `probe-log-${PHASE}.txt`), { flags: 'w' });
const raw = (s) => rawLog.write(s.endsWith('\n') ? s : s + '\n');

// ---------------- process helpers ----------------
function sh(cmd, args, { input, check = true, timeout = 20000, quiet = false } = {}) {
  const r = spawnSync(cmd, args, { input, encoding: 'utf8', timeout, maxBuffer: 64 << 20 });
  if (!quiet) raw(`$ ${[cmd, ...args].join(' ')}${input ? ` <<(${input.split('\n').length} lines)` : ''}\n  -> exit ${r.status}${r.stdout?.trim() ? `\n  stdout: ${r.stdout.trim().split('\n').slice(0, 6).join(' | ')}` : ''}${r.stderr?.trim() ? `\n  stderr: ${r.stderr.trim().split('\n').slice(0, 4).join(' | ')}` : ''}`);
  if (check && r.status !== 0) throw Error(`${cmd} ${args.join(' ')} failed: ${r.stderr}`);
  return r;
}
const nsx = (ns, cmd, args, o) => sh('ip', ['netns', 'exec', ns, cmd, ...args], o);
const py = (ns, args) => { const r = nsx(ns, 'python3', ['-I', PY, ...args], { check: false, timeout: 15000 }); try { return JSON.parse(r.stdout.trim().split('\n').pop()); } catch { return { ok: false, error: `probe-crash: ${r.stderr.slice(0, 200)}` }; } };
const bg = [];
function startBg(ns, args, readyFile) {
  if (readyFile) fs.rmSync(readyFile, { force: true });
  const p = spawn('ip', ['netns', 'exec', ns, 'python3', '-I', PY, ...args], { stdio: ['ignore', 'pipe', 'pipe'] });
  let out = ''; p.stdout.on('data', (d) => { out += d; }); p.stderr.on('data', (d) => { out += d; });
  bg.push(p);
  if (readyFile) { const t = Date.now(); while (!fs.existsSync(readyFile)) { if (Date.now() - t > 8000) throw Error(`bg not ready: ${args.join(' ')} ${out}`); sleep(50); } }
  return { proc: p, output: () => out, done: () => new Promise((res) => (p.exitCode !== null ? res() : p.on('exit', res))) };
}
function sleep(ms) { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms); }
const lines = (f) => (fs.existsSync(f) ? fs.readFileSync(f, 'utf8').trim().split('\n').filter(Boolean).map((l) => JSON.parse(l)) : []);

// ---------------- topology ----------------
const ADDR = {
  normal4: '198.51.100.10', normal6: 'fd00:beef::10', dns4: '198.51.100.53', dns6: 'fd00:beef::53',
  bad4: '203.0.113.66', bad6: '2001:db8::66', badDns4: '203.0.113.53', badDns6: '2001:db8::53',
  altBad4: '203.0.113.77', altNormal4: '198.51.100.77', altBad6: '2001:db8:a17::77', altNormal6: 'fd00:a17::77',
  tunNormal4: '198.51.100.99', tunBad4: '203.0.113.99', tunNormal6: 'fd00:99::99', tunBad6: '2001:db8:99::99',
  dev4: '10.0.0.2', dev6: 'fd00::2', devAlt4: '10.1.0.2', devAlt6: 'fd01::2',
};
const PEER_ADDRS = { inet: [ADDR.normal4, ADDR.dns4, ADDR.bad4, ADDR.badDns4, ADDR.normal6, ADDR.dns6, ADDR.bad6, ADDR.badDns6], alt: [ADDR.altBad4, ADDR.altNormal4, ADDR.altBad6, ADDR.altNormal6] };
const peerOf = (a) => (PEER_ADDRS.inet.includes(a) ? 'inet' : PEER_ADDRS.alt.includes(a) ? 'alt' : [ADDR.tunNormal4, ADDR.tunBad4, ADDR.tunNormal6, ADDR.tunBad6].includes(a) ? 'tun' : null);

function teardown() {
  for (const p of bg.splice(0)) { try { p.kill('SIGKILL'); } catch { /* gone */ } }
  for (const ns of ['dev', 'inet', 'alt', 'lan']) sh('ip', ['netns', 'del', ns], { check: false, quiet: true });
  sleep(200);
}

function buildTopology() {
  teardown();
  for (const ns of ['dev', 'inet', 'alt', 'lan']) {
    sh('ip', ['netns', 'add', ns]);
    for (const k of ['net.ipv6.conf.all.accept_dad=0', 'net.ipv6.conf.default.accept_dad=0', 'net.ipv6.conf.all.disable_ipv6=0', 'net.ipv6.conf.default.disable_ipv6=0']) nsx(ns, 'sysctl', ['-qw', k]);
    nsx(ns, 'ip', ['link', 'set', 'lo', 'up']);
  }
  sh('ip', ['link', 'add', 'dev0', 'netns', 'dev', 'type', 'veth', 'peer', 'name', 'inet0', 'netns', 'inet']);
  sh('ip', ['link', 'add', 'dev1', 'netns', 'dev', 'type', 'veth', 'peer', 'name', 'alt0', 'netns', 'alt']);
  sh('ip', ['link', 'add', 'dev2', 'netns', 'dev', 'type', 'veth', 'peer', 'name', 'lan0', 'netns', 'lan']);
  const ip = (ns, ...a) => nsx(ns, 'ip', a);
  ip('dev', 'addr', 'add', '10.0.0.2/24', 'dev', 'dev0'); ip('dev', '-6', 'addr', 'add', 'fd00::2/64', 'dev', 'dev0', 'nodad');
  ip('dev', 'addr', 'add', '10.1.0.2/24', 'dev', 'dev1'); ip('dev', '-6', 'addr', 'add', 'fd01::2/64', 'dev', 'dev1', 'nodad');
  ip('dev', 'addr', 'add', '10.2.0.1/24', 'dev', 'dev2'); ip('dev', '-6', 'addr', 'add', 'fd02::1/64', 'dev', 'dev2', 'nodad');
  ip('inet', 'addr', 'add', '10.0.0.1/24', 'dev', 'inet0'); ip('inet', '-6', 'addr', 'add', 'fd00::1/64', 'dev', 'inet0', 'nodad');
  ip('alt', 'addr', 'add', '10.1.0.1/24', 'dev', 'alt0'); ip('alt', '-6', 'addr', 'add', 'fd01::1/64', 'dev', 'alt0', 'nodad');
  ip('lan', 'addr', 'add', '10.2.0.2/24', 'dev', 'lan0'); ip('lan', '-6', 'addr', 'add', 'fd02::2/64', 'dev', 'lan0', 'nodad');
  for (const [ns, d] of [['dev', 'dev0'], ['dev', 'dev1'], ['dev', 'dev2'], ['inet', 'inet0'], ['alt', 'alt0'], ['lan', 'lan0']]) ip(ns, 'link', 'set', d, 'up');
  for (const a of PEER_ADDRS.inet) ip('inet', ...(a.includes(':') ? ['-6'] : []), 'addr', 'add', `${a}/${a.includes(':') ? 128 : 32}`, 'dev', 'lo');
  for (const a of PEER_ADDRS.alt) ip('alt', ...(a.includes(':') ? ['-6'] : []), 'addr', 'add', `${a}/${a.includes(':') ? 128 : 32}`, 'dev', 'lo');
  ip('dev', 'route', 'add', 'default', 'via', '10.0.0.1'); ip('dev', '-6', 'route', 'add', 'default', 'via', 'fd00::1');
  for (const a of [ADDR.altBad4, ADDR.altNormal4]) ip('dev', 'route', 'add', `${a}/32`, 'via', '10.1.0.1');
  for (const a of [ADDR.altBad6, ADDR.altNormal6]) ip('dev', '-6', 'route', 'add', `${a}/128`, 'via', 'fd01::1');
  ip('inet', 'route', 'add', '10.2.0.0/24', 'via', '10.0.0.2'); ip('inet', '-6', 'route', 'add', 'fd02::/64', 'via', 'fd00::2');
  ip('alt', 'route', 'add', 'default', 'via', '10.1.0.2'); ip('alt', '-6', 'route', 'add', 'default', 'via', 'fd01::2');
  ip('lan', 'route', 'add', 'default', 'via', '10.2.0.1'); ip('lan', '-6', 'route', 'add', 'default', 'via', 'fd02::1');
  nsx('dev', 'sysctl', ['-qw', 'net.ipv4.ip_forward=1']); nsx('dev', 'sysctl', ['-qw', 'net.ipv6.conf.all.forwarding=1']);
  // Peer-side packet counters (raw PREROUTING, before any filtering in the peer).
  for (const [ns, addrs] of Object.entries(PEER_ADDRS)) for (const a of addrs) {
    const v6 = a.includes(':');
    for (const p of ['tcp', 'udp', v6 ? 'ipv6-icmp' : 'icmp', '47', '253']) nsx(ns, v6 ? 'ip6tables' : 'iptables', ['-t', 'raw', '-A', 'PREROUTING', '-d', a, '-p', p, '-m', 'comment', '--comment', `cnt:${a}:${p}`], { quiet: true });
  }
  // Servers.
  startBg('inet', ['server', '--addrs', PEER_ADDRS.inet.join(','), '--log', path.join(RUN, 'inet.log'), '--dns', '53', '--ready', path.join(RUN, 'inet.ready')], path.join(RUN, 'inet.ready'));
  startBg('alt', ['server', '--addrs', PEER_ADDRS.alt.join(','), '--log', path.join(RUN, 'alt.log'), '--ready', path.join(RUN, 'alt.ready')], path.join(RUN, 'alt.ready'));
  startBg('dev', ['server', '--addrs', [ADDR.dev4, ADDR.dev6, ADDR.devAlt4, ADDR.devAlt6, '127.0.0.1', '::1'].join(','), '--tcp', '7070', '--udp', '7071', '--log', path.join(RUN, 'dev.log'), '--ready', path.join(RUN, 'dev.ready')], path.join(RUN, 'dev.ready'));
  // tun device simulating a VPN client's interface (the python reader is the "VPN client").
  startBg('dev', ['tun', '--name', 'armortun0', '--log', path.join(RUN, 'tun.log'), '--ready', path.join(RUN, 'tun.ready')], path.join(RUN, 'tun.ready'));
  ip('dev', 'link', 'set', 'armortun0', 'up'); ip('dev', 'addr', 'add', '10.8.0.2/24', 'dev', 'armortun0'); ip('dev', '-6', 'addr', 'add', 'fd08::2/64', 'dev', 'armortun0', 'nodad');
  for (const a of [ADDR.tunNormal4, ADDR.tunBad4]) ip('dev', 'route', 'add', `${a}/32`, 'dev', 'armortun0');
  for (const a of [ADDR.tunNormal6, ADDR.tunBad6]) ip('dev', '-6', 'route', 'add', `${a}/128`, 'dev', 'armortun0');
  sleep(300);
}

function peerCounters() {
  const m = {};
  for (const ns of ['inet', 'alt']) for (const tool of ['iptables-save', 'ip6tables-save']) {
    const r = nsx(ns, tool, ['-c', '-t', 'raw'], { quiet: true });
    for (const l of r.stdout.split('\n')) { const x = /^\[(\d+):\d+\].*--comment "?cnt:([^" ]+)"?/.exec(l); if (x) m[x[2]] = Number(x[1]); }
  }
  return m;
}
function armorCounters(ns = 'dev') {
  const m = {};
  for (const [fam, tool] of [[4, 'iptables-save'], [6, 'ip6tables-save']]) {
    const r = nsx(ns, tool, ['-c', '-t', 'filter'], { quiet: true });
    for (const l of r.stdout.split('\n')) { const x = /^\[(\d+):\d+\] -A (ARMOR-\S+) .*--comment "?(armor:[^" ]+)"?/.exec(l); if (x) m[`v${fam}:${x[2]}:${x[3]}`] = (m[`v${fam}:${x[2]}:${x[3]}`] || 0) + Number(x[1]); }
  }
  return m;
}
const delta = (a, b) => Object.fromEntries(Object.keys(b).filter((k) => (b[k] || 0) - (a[k] || 0) > 0).map((k) => [k, b[k] - (a[k] || 0)]));

// ---------------- probe recording ----------------
const records = [];
let currentEff = null;
function record(r) { records.push({ phase: PHASE, ...r, pass: r.expected === r.observed }); raw(`PROBE ${r.id}: expected=${r.expected} observed=${r.observed} ${r.expected === r.observed ? 'PASS' : 'FAIL'} ${JSON.stringify(r.evidence || {})}`); }
const PROTO = { tcp: 6, udp: 17, icmp: 1, icmp6: 58 };
const expectFrom = (pkt) => { if (!currentEff) return 'allowed'; const d = decide(currentEff, { ctState: 'new', ...pkt }); return d.action === 'block' ? 'blocked' : 'allowed'; };

/** Outbound from the device namespace; "reached" is measured at the peer (counters / tun reader). */
function outbound(id, group, kind, addr, extra = {}) {
  const v6 = addr.includes(':'); const fam = v6 ? 6 : 4;
  const protoName = kind === 'icmp' ? (v6 ? 'ipv6-icmp' : 'icmp') : kind.startsWith('raw') ? kind.slice(3) : kind === 'dns' ? 'udp' : kind;
  const protoNum = kind === 'icmp' ? (v6 ? 58 : 1) : kind.startsWith('raw') ? Number(kind.slice(3)) : PROTO[protoName];
  const peer = peerOf(addr);
  const tunBefore = lines(path.join(RUN, 'tun.log')).length;
  const before = peerCounters(); const aBefore = armorCounters();
  let res;
  if (kind === 'tcp') res = py('dev', ['tcp', '--addr', addr, '--port', '8080']);
  else if (kind === 'udp') res = py('dev', ['udp', '--addr', addr, '--port', '9090', ...(peer === 'tun' ? ['--no-reply'] : [])]);
  else if (kind === 'dns') res = py('dev', ['dns', '--server', addr, ...(v6 ? ['--aaaa'] : [])]);
  else if (kind === 'icmp') res = py('dev', ['icmp', '--addr', addr]);
  else res = py('dev', ['raw', '--addr', addr, '--proto', String(protoNum)]);
  sleep(150);
  const after = peerCounters(); const aAfter = armorCounters();
  let reached;
  if (peer === 'tun') reached = lines(path.join(RUN, 'tun.log')).slice(tunBefore).some((l) => l.dst === addr && l.proto === protoNum);
  else reached = (after[`${addr}:${protoName}`] || 0) - (before[`${addr}:${protoName}`] || 0) > 0;
  const observed = reached ? 'allowed' : 'blocked';
  const expected = extra.expected || expectFrom({ direction: 'outbound', family: fam, protocol: protoNum, remote: addr, remotePort: kind === 'tcp' ? 8080 : kind === 'udp' ? 9090 : kind === 'dns' ? 53 : undefined });
  record({ id, group, direction: 'outbound', family: `IPv${fam}`, protocol: kind, target: addr, via: peer, expected, observed,
    evidence: { peerPacketsSeen: reached, app: res, armorCounterDelta: delta(aBefore, aAfter) }, note: extra.note });
}

/** Unsolicited inbound to the device namespace from a peer namespace. */
function inbound(id, group, fromNs, kind, dst, extra = {}) {
  const v6 = dst.includes(':'); const fam = v6 ? 6 : 4;
  const devBefore = lines(path.join(RUN, 'dev.log')).length; const aBefore = armorCounters();
  let res, delivered;
  if (kind === 'tcp') { res = py(fromNs, ['tcp', '--addr', dst, '--port', '7070']); }
  else if (kind === 'udp') { res = py(fromNs, ['udp', '--addr', dst, '--port', '7071']); }
  else if (kind === 'icmp') { res = py(fromNs, ['icmp', '--addr', dst]); delivered = Boolean(res.replied); }
  else {
    const proto = Number(kind.slice(3)); const ready = path.join(RUN, `rawlisten-${id}.ready`);
    const resultFile = path.join(RUN, `rawlisten-${id}.json`); fs.rmSync(resultFile, { force: true });
    startBg('dev', ['rawlisten', '--proto', String(proto), ...(v6 ? ['--v6'] : []), '--timeout', '2', '--ready', ready, '--out', resultFile], ready);
    res = py(fromNs, ['raw', '--addr', dst, '--proto', String(proto)]);
    const t = Date.now(); while (!fs.existsSync(resultFile) && Date.now() - t < 6000) sleep(100);
    try { res.listener = JSON.parse(fs.readFileSync(resultFile, 'utf8')); } catch { res.listener = { received: -1, error: 'listener-result-missing' }; }
    delivered = res.listener.received > 0;
  }
  sleep(150);
  const aAfter = armorCounters();
  if (delivered === undefined) delivered = lines(path.join(RUN, 'dev.log')).slice(devBefore).some((l) => l.local === dst && l.proto === kind);
  const protoNum = kind === 'icmp' ? (v6 ? 58 : 1) : kind.startsWith('raw') ? Number(kind.slice(3)) : PROTO[kind];
  const expected = extra.expected || expectFrom({ direction: 'inbound', family: fam, protocol: protoNum, remote: fromNs === 'inet' ? (v6 ? 'fd00::1' : '10.0.0.1') : (v6 ? 'fd01::1' : '10.1.0.1'), localPort: kind === 'tcp' ? 7070 : kind === 'udp' ? 7071 : undefined, icmpType: kind === 'icmp' ? (v6 ? 128 : 8) : undefined });
  record({ id, group, direction: 'inbound', family: `IPv${fam}`, protocol: kind, target: dst, via: fromNs, expected, observed: delivered ? 'allowed' : 'blocked',
    evidence: { deliveredToDeviceSocket: delivered, app: res, armorCounterDelta: delta(aBefore, aAfter) }, note: extra.note });
}

function loopback(id, addr) {
  const r = py('dev', ['tcp', '--addr', addr, '--port', '7070']);
  const u = py('dev', ['udp', '--addr', addr, '--port', '7071']);
  record({ id, group: 'loopback', direction: 'local', family: addr.includes(':') ? 'IPv6' : 'IPv4', protocol: 'tcp+udp', target: addr, via: 'lo', expected: 'allowed', observed: r.ok && u.ok ? 'allowed' : 'blocked', evidence: { tcp: r, udp: u } });
}

function forward(id, dst, kind, extra = {}) {
  const v6 = dst.includes(':');
  const before = peerCounters();
  const res = kind === 'tcp' ? py('lan', ['tcp', '--addr', dst, '--port', '8080']) : py('lan', ['udp', '--addr', dst, '--port', '9090']);
  sleep(150);
  const after = peerCounters();
  const reached = (after[`${dst}:${kind}`] || 0) - (before[`${dst}:${kind}`] || 0) > 0;
  let expected = extra.expected;
  if (!expected) { const d = currentEff ? decide(currentEff, { direction: 'forward', family: v6 ? 6 : 4, protocol: PROTO[kind], src: v6 ? 'fd02::2' : '10.2.0.2', dst, ctState: 'new' }) : { action: 'allow' }; expected = d.action === 'block' ? 'blocked' : 'allowed'; }
  record({ id, group: 'forward', direction: 'forward', family: v6 ? 'IPv6' : 'IPv4', protocol: kind, target: dst, via: 'lan->dev->inet', expected, observed: reached ? 'allowed' : 'blocked', evidence: { app: res, peerPacketsSeen: reached }, note: extra.note });
}

function check(id, group, expected, observed, evidence = {}, note) { record({ id, group, direction: '-', expected: String(expected), observed: String(observed), evidence, note }); }

// ---------------- Armor runtime pieces ----------------
const PROFILE = path.join(STATE, 'profile');
const BASELINE = JSON.parse(fs.readFileSync(path.join(FW, 'policy', 'baseline-policy.v2.json'), 'utf8'));
const FEED = JSON.parse(fs.readFileSync(path.join(FW, 'policy', 'test-blocklist-feed.json'), 'utf8'));
const execIn = (ns) => (cmd, args, { input } = {}) => { const r = sh('ip', ['netns', 'exec', ns, cmd, ...args], { input, check: false, timeout: 60000 }); return { status: r.status, stdout: r.stdout, stderr: r.stderr }; };
const journalFor = (dir) => ({ read: () => readPrivateJson(path.join(dir, 'adapter-journal.json')), write: (o) => writePrivateJson(path.join(dir, 'adapter-journal.json'), o), clear: () => fs.rmSync(path.join(dir, 'adapter-journal.json'), { force: true }) });
const adapterFor = (dir, faults) => createLinuxNetfilterAdapter({ exec: execIn('dev'), journal: journalFor(dir), faults });
const markers = () => { const a = adapterFor(PROFILE); const l = a.live(); return { v4: l[4].markers['ARMOR-OUT'], v6: l[6].markers['ARMOR-OUT'], hooks4: l[4].hooks, hooks6: l[6].hooks }; };
const dnsHealthy = () => py('dev', ['dns', '--server', ADDR.dns4]).ok === true;

function probeSuite(tag, { full = true } = {}) {
  outbound(`${tag}-out-tcp4-normal`, 'normal', 'tcp', ADDR.normal4);
  outbound(`${tag}-out-tcp6-normal`, 'normal', 'tcp', ADDR.normal6);
  outbound(`${tag}-out-udp4-normal`, 'normal', 'udp', ADDR.normal4);
  outbound(`${tag}-out-udp6-normal`, 'normal', 'udp', ADDR.normal6);
  outbound(`${tag}-out-icmp4-normal`, 'normal', 'icmp', ADDR.normal4);
  outbound(`${tag}-out-icmp6-normal`, 'normal', 'icmp', ADDR.normal6);
  outbound(`${tag}-dns4-stub`, 'dns', 'dns', ADDR.dns4);
  outbound(`${tag}-dns6-stub`, 'dns', 'dns', ADDR.dns6);
  outbound(`${tag}-dns4-blocked-resolver`, 'dns', 'dns', ADDR.badDns4);
  outbound(`${tag}-dns6-blocked-resolver`, 'dns', 'dns', ADDR.badDns6);
  for (const [k, a] of [['tcp', ADDR.bad4], ['udp', ADDR.bad4], ['icmp', ADDR.bad4], ['raw47', ADDR.bad4], ['raw253', ADDR.bad4], ['tcp', ADDR.bad6], ['udp', ADDR.bad6], ['icmp', ADDR.bad6], ['raw47', ADDR.bad6], ['raw253', ADDR.bad6]]) outbound(`${tag}-out-${k}${a.includes(':') ? 6 : 4}-malicious`, 'malicious', k, a);
  if (!full) return;
  outbound(`${tag}-out-raw47-4-normal`, 'other-ip-protocol', 'raw47', ADDR.normal4);
  outbound(`${tag}-out-raw253-6-normal`, 'other-ip-protocol', 'raw253', ADDR.normal6);
  for (const [k, a] of [['tcp', ADDR.dev4], ['udp', ADDR.dev4], ['icmp', ADDR.dev4], ['raw47', ADDR.dev4], ['tcp', ADDR.dev6], ['udp', ADDR.dev6], ['icmp', ADDR.dev6], ['raw47', ADDR.dev6]]) inbound(`${tag}-in-${k}${a.includes(':') ? 6 : 4}-unsolicited`, 'inbound', 'inet', k, a);
  loopback(`${tag}-loopback4`, '127.0.0.1'); loopback(`${tag}-loopback6`, '::1');
  // alternate interface (second veth)
  outbound(`${tag}-alt-tcp4-normal`, 'alternate-interface', 'tcp', ADDR.altNormal4);
  outbound(`${tag}-alt-tcp6-normal`, 'alternate-interface', 'tcp', ADDR.altNormal6);
  outbound(`${tag}-alt-tcp4-malicious`, 'alternate-interface', 'tcp', ADDR.altBad4);
  outbound(`${tag}-alt-udp6-malicious`, 'alternate-interface', 'udp', ADDR.altBad6);
  inbound(`${tag}-alt-in-tcp4-unsolicited`, 'alternate-interface', 'alt', 'tcp', ADDR.devAlt4);
  inbound(`${tag}-alt-in-udp6-unsolicited`, 'alternate-interface', 'alt', 'udp', ADDR.devAlt6);
  // tun device (VPN-like interface)
  outbound(`${tag}-tun-udp4-normal`, 'vpn-tun', 'udp', ADDR.tunNormal4);
  outbound(`${tag}-tun-udp6-normal`, 'vpn-tun', 'udp', ADDR.tunNormal6);
  outbound(`${tag}-tun-udp4-malicious`, 'vpn-tun', 'udp', ADDR.tunBad4);
  outbound(`${tag}-tun-tcp6-malicious`, 'vpn-tun', 'tcp', ADDR.tunBad6);
}

function signFixtures(issuer, dev) {
  const fx = {
    keyset: issuer.keysetJson(),
    feed: issuer.feed(FEED),
    r1: issuer.policyBundle({ deviceFingerprint: dev.fingerprint, policy: BASELINE, revision: 1 }),
    r2: issuer.policyBundle({ deviceFingerprint: dev.fingerprint, policy: { ...BASELINE, defaults: { ...BASELINE.defaults, forward: 'blocklist' } }, revision: 2 }),
    r3BlocksDns: issuer.policyBundle({ deviceFingerprint: dev.fingerprint, policy: { ...BASELINE, defaults: { ...BASELINE.defaults, forward: 'blocklist' }, rules: [...BASELINE.rules, { id: 'out-block-dns-stub', direction: 'outbound', action: 'block', remote: '198.51.100.53/32', comment: 'TEST: deliberately breaks DNS to exercise health-check rollback' }] }, revision: 3 }),
    r4: issuer.policyBundle({ deviceFingerprint: dev.fingerprint, policy: { ...BASELINE, defaults: { ...BASELINE.defaults, forward: 'blocklist' } }, revision: 4 }),
    r5Revoked: issuer.policyBundle({ deviceFingerprint: dev.fingerprint, policy: { ...BASELINE, defaults: { ...BASELINE.defaults, forward: 'blocklist' } }, revision: 5, bundleId: 'TEST-pol-5-revoked' }),
    r6Update: issuer.policyBundle({ deviceFingerprint: dev.fingerprint, policy: { ...BASELINE, defaults: { ...BASELINE.defaults, forward: 'blocklist' } }, revision: 6 }),
    receiptValid: issuer.receipt({ deviceFingerprint: dev.fingerprint, notBefore: T0 - 60, expiresAt: T0 + 30 * 86400, receiptId: 'TEST-rcpt-valid' }),
    receiptExpiring: issuer.receipt({ deviceFingerprint: dev.fingerprint, notBefore: T0 - 60, expiresAt: T0 + 3600, receiptId: 'TEST-rcpt-expiring' }),
    receiptToRevoke: issuer.receipt({ deviceFingerprint: dev.fingerprint, notBefore: T0 - 60, expiresAt: T0 + 30 * 86400, receiptId: 'TEST-rcpt-revoked' }),
    receiptOtherDevice: issuer.receipt({ deviceFingerprint: 'sha256:' + 'e'.repeat(64), notBefore: T0 - 60, expiresAt: T0 + 30 * 86400, receiptId: 'TEST-rcpt-other' }),
  };
  issuer.state.revokedPolicies.add('TEST-pol-5-revoked');
  fx.revokePolicy5 = issuer.revocationList();
  issuer.state.revokedReceipts.add('TEST-rcpt-revoked');
  fx.revokeReceipt = issuer.revocationList();
  issuer.state.revokedDevices.add(dev.fingerprint);
  fx.revokeDevice = issuer.revocationList();
  const body = JSON.parse(Buffer.from(fx.receiptValid.payload, 'base64')); body.body.expiresAt += 10 * 365 * 86400;
  fx.receiptTampered = { ...fx.receiptValid, payload: Buffer.from(JSON.stringify(body)).toString('base64') };
  return fx;
}

function entitlementAt(profileDir, receipt, keyset, wallSeconds) {
  const dev = ensureDeviceKey(profileDir);
  const v = verifyReceipt(receipt, { keyset, mode: 'test', deviceFingerprint: dev.fingerprint, wallNowMs: wallSeconds * 1000, profileDir });
  const state = entitlementFromReceipt(v);
  return { receipt: v.state, reason: v.reason, entitlement: state, permissions: entitlementPermissions(state) };
}

// ---------------- phases ----------------
async function phaseMain() {
  const env = { kernel: sh('uname', ['-r']).stdout.trim(), iptables: sh('iptables', ['--version']).stdout.trim(), node: process.version, python: sh('python3', ['--version']).stdout.trim() };
  raw(`ENV ${JSON.stringify(env)}`);
  fs.rmSync(PROFILE, { recursive: true, force: true });
  const issuer = createMockIssuer({ now: () => T0 });
  const dev = ensureDeviceKey(PROFILE);
  const fx = signFixtures(issuer, dev);
  writePrivateJson(path.join(STATE, 'fixtures.json'), fx); // TEST envelopes only; no private key is written
  const keyset = createKeyset(fx.keyset);
  const store = createPolicyStore({ profileDir: PROFILE, keyset, mode: 'test', deviceFingerprint: dev.fingerprint });

  buildTopology();
  // Foreign rules that must survive every Armor operation (ownership check).
  nsx('dev', 'iptables', ['-A', 'INPUT', '-p', 'tcp', '--dport', '9999', '-m', 'comment', '--comment', 'foreign-host-rule', '-j', 'DROP']);
  nsx('dev', 'ip6tables', ['-N', 'FOREIGN-CHAIN']); nsx('dev', 'ip6tables', ['-A', 'FOREIGN-CHAIN', '-j', 'RETURN']);

  // 0. CONTROL: no Armor rules. Every probe should reach (proves the probes can see traffic).
  currentEff = null;
  for (const [k, a] of [['tcp', ADDR.bad4], ['udp', ADDR.bad4], ['icmp', ADDR.bad4], ['raw47', ADDR.bad4], ['raw253', ADDR.bad4], ['tcp', ADDR.bad6], ['udp', ADDR.bad6], ['icmp', ADDR.bad6], ['raw47', ADDR.bad6], ['raw253', ADDR.bad6]]) outbound(`control-out-${k}${a.includes(':') ? 6 : 4}-malicious`, 'control (no firewall)', k, a, { expected: 'allowed' });
  for (const [k, a] of [['tcp', ADDR.dev4], ['udp', ADDR.dev4], ['icmp', ADDR.dev4], ['raw47', ADDR.dev4], ['tcp', ADDR.dev6], ['udp', ADDR.dev6], ['icmp', ADDR.dev6], ['raw47', ADDR.dev6]]) inbound(`control-in-${k}${a.includes(':') ? 6 : 4}-unsolicited`, 'control (no firewall)', 'inet', k, a, { expected: 'allowed' });
  outbound('control-tun-udp4-malicious', 'control (no firewall)', 'udp', ADDR.tunBad4, { expected: 'allowed' });
  forward('control-fwd-tcp4-malicious', ADDR.bad4, 'tcp', { expected: 'allowed' });

  // 1. First install: valid TEST receipt -> current entitlement -> signed baseline r1 applied.
  storeReceipt(PROFILE, fx.receiptValid);
  let ent = entitlementAt(PROFILE, loadReceipt(PROFILE), keyset, T0 + 60);
  check('install-entitlement', 'entitlement', 'offline-receipt-valid', ent.entitlement, ent);
  const adapter = adapterFor(PROFILE);
  let u = await store.update({ bundle: fx.r1, feed: fx.feed }, { adapter, permissions: ent.permissions, healthCheck: async (e) => adapter.verify(e).healthy && dnsHealthy() });
  check('install-r1-applied', 'install', true, u.applied, u);
  currentEff = store.lastKnownGood().eff;
  const v1 = adapter.verify(currentEff);
  check('install-r1-verified-hooks-first', 'install', true, v1.healthy, v1);
  probeSuite('r1');
  forward('r1-fwd-tcp4-malicious-unmanaged', ADDR.bad4, 'tcp', { note: 'baseline leaves forwarded traffic unmanaged (documented gap): expected to reach' });
  const save4 = nsx('dev', 'iptables-save', ['-t', 'filter']).stdout; const save6 = nsx('dev', 'ip6tables-save', ['-t', 'filter']).stdout;
  check('ownership-foreign-rule-kept', 'ownership', true, save4.includes('foreign-host-rule') && /:FOREIGN-CHAIN/.test(save6), {});
  fs.writeFileSync(path.join(OUT, 'iptables-save-r1-v4.txt'), save4); fs.writeFileSync(path.join(OUT, 'iptables-save-r1-v6.txt'), save6);

  // idempotent re-apply: no duplicate hooks/rules
  adapter.apply(currentEff, { previous: currentEff });
  const re = adapter.verify(currentEff);
  check('reapply-idempotent', 'install', true, re.healthy && nsx('dev', 'iptables-save', ['-t', 'filter']).stdout.split('\n').filter((l) => l === '-A INPUT -j ARMOR-IN').length === 1, re);

  // 2. Update r2 (forward blocklist on): accepted with a current entitlement.
  u = await store.update({ bundle: fx.r2, feed: fx.feed }, { adapter, permissions: ent.permissions, healthCheck: async (e) => adapter.verify(e).healthy && dnsHealthy() });
  check('update-r2-applied', 'update', true, u.applied, u);
  currentEff = store.lastKnownGood().eff;
  forward('r2-fwd-tcp4-normal', ADDR.normal4, 'tcp'); forward('r2-fwd-tcp4-malicious', ADDR.bad4, 'tcp');
  forward('r2-fwd-udp6-normal', ADDR.normal6, 'udp'); forward('r2-fwd-udp6-malicious', ADDR.bad6, 'udp');

  // 3. Update failure -> rollback: r3 breaks DNS; health check fails; kernel back on r2.
  u = await store.update({ bundle: fx.r3BlocksDns, feed: fx.feed }, { adapter, permissions: ent.permissions, healthCheck: async (e) => adapter.verify(e).healthy && dnsHealthy() });
  let mk = markers();
  check('update-r3-health-fail-rolled-back', 'rollback', 'health-check-failed-rolled-back|p2.f1|p2.f1', `${u.reason}|${mk.v4?.split(':')[2]}|${mk.v6?.split(':')[2]}`, { update: u, markers: mk });
  outbound('after-rollback-dns4-stub', 'rollback', 'dns', ADDR.dns4);

  // 4. Kernel refuses the ruleset (real ip6tables-restore failure): v4 rolled back, v6 untouched.
  const failingAdapter = createLinuxNetfilterAdapter({ exec: (cmd, args, o) => execIn('dev')(cmd, args, { input: cmd === 'ip6tables-restore' && o?.input?.includes('p4.f1') ? o.input.replace('COMMIT', '-A ARMOR-OUT -j NO-SUCH-TARGET-ARMOR\nCOMMIT') : o?.input }), journal: journalFor(PROFILE) });
  u = await store.update({ bundle: fx.r4, feed: fx.feed }, { adapter: failingAdapter, permissions: ent.permissions });
  mk = markers();
  check('apply-kernel-refusal-old-ruleset-intact', 'crash/atomicity', 'apply-failed|p2.f1|p2.f1', `${u.reason}|${mk.v4?.split(':')[2]}|${mk.v6?.split(':')[2]}`, { update: u, markers: mk });

  // 5. Restore killed mid-transaction (SIGKILL at several points): never empty, never partial.
  const big = effectivePolicy({ ...BASELINE, revision: 99 }, { ...FEED, revision: 99, entries: [...FEED.entries, ...Array.from({ length: 4000 }, (_, i) => ({ cidr: `198.18.${Math.floor(i / 250)}.${(i % 250) + 1}/32`, reason: 'TEST bulk entry (RFC 2544 benchmark range)' }))] });
  const bigText = compileLinux(big, { hooksPresent: { 4: { INPUT: true, OUTPUT: true, FORWARD: true } } }).families[4].text;
  const before5 = markers().v4;
  const oldOutRules = adapterFor(PROFILE).live()[4].armorRules['ARMOR-OUT'].length;
  const newOutRules = bigText.split('\n').filter((l) => l.startsWith('-A ARMOR-OUT ')).length;
  for (const ms of [5, 20, 60, 150, 400]) {
    const p = spawn('ip', ['netns', 'exec', 'dev', 'iptables-restore', '--noflush'], { stdio: ['pipe', 'ignore', 'ignore'] });
    p.stdin.on('error', () => {}); p.stdin.write(bigText); p.stdin.end();
    sleep(ms); p.kill('SIGKILL'); await new Promise((r) => (p.exitCode !== null || p.signalCode ? r() : p.on('exit', r)));
    const after = adapterFor(PROFILE).live()[4];
    const outRules = after.armorRules['ARMOR-OUT'].length;
    const state = after.markers['ARMOR-OUT'] === before5 ? 'old' : after.markers['ARMOR-OUT']?.includes('p99.f99') ? 'new' : 'OTHER';
    const consistent = (state === 'old' && outRules === oldOutRules) || (state === 'new' && outRules === newOutRules);
    check(`crash-sigkill-restore-after-${ms}ms`, 'crash/atomicity', 'old-or-new-complete', consistent ? 'old-or-new-complete' : `inconsistent:${state}:${outRules}`, { state, armorOutRules: outRules, oldOutRules, newOutRules });
    if (state === 'new') adapter.apply(currentEff, { previous: null }); // put r2 back for the next round
  }
  check('crash-sigkill-final-r2', 'crash/atomicity', 'p2.f1', markers().v4?.split(':')[2], markers());

  // 6. Adapter process crash between the v4 and v6 transactions -> boot recovery restores LKG in both.
  const child = sh('node', [path.join(here, 'harness.mjs'), '--phase', 'crash-child', '--work', WORK], { check: false, timeout: 60000 });
  mk = markers();
  const mixed = `${mk.v4?.split(':')[2]}|${mk.v6?.split(':')[2]}`;
  check('crash-between-families-window-observed', 'crash/atomicity', 'p4.f1|p2.f1', mixed, { childExit: child.status, note: 'window exists between the two transactions; journal records it' });
  const rec = store.restore({ adapter: adapterFor(PROFILE) });
  mk = markers();
  check('crash-between-families-recovered-to-lkg', 'crash/atomicity', 'p2.f1|p2.f1|interrupted', `${mk.v4?.split(':')[2]}|${mk.v6?.split(':')[2]}|${rec.interruptedApply ? 'interrupted' : 'clean'}`, { restore: rec });

  // 7. Revoked policy refused (signed revocation list names bundle TEST-pol-5-revoked).
  check('revocation-list-policy-accepted', 'revocation', true, acceptRevocationList(PROFILE, fx.revokePolicy5, { keyset, mode: 'test' }).accepted);
  u = await store.update({ bundle: fx.r5Revoked, feed: fx.feed }, { adapter, permissions: ent.permissions });
  check('revoked-policy-refused', 'revocation', 'policy-revoked|p2.f1', `${u.reason}|${markers().v4?.split(':')[2]}`, u);

  // 8. VPN conflict: a VPN client's own rule above Armor's hook bypasses Armor for that interface.
  nsx('dev', 'iptables', ['-I', 'OUTPUT', '1', '-o', 'armortun0', '-m', 'comment', '--comment', 'simulated-vpn-client-rule', '-j', 'ACCEPT']);
  nsx('dev', 'ip6tables', ['-I', 'OUTPUT', '1', '-o', 'armortun0', '-m', 'comment', '--comment', 'simulated-vpn-client-rule', '-j', 'ACCEPT']);
  outbound('vpn-conflict-tun-udp4-malicious', 'vpn-conflict', 'udp', ADDR.tunBad4, { expected: 'allowed', note: 'EXPECTED BYPASS: a foreign ACCEPT above Armor\'s hook wins in the same chain' });
  const vc = adapter.verify(currentEff);
  check('vpn-conflict-detected-by-verify', 'vpn-conflict', 'unhealthy:hook-present-not-first', `${vc.healthy ? 'healthy' : 'unhealthy'}:${vc.issues.find((i) => i.includes('OUTPUT'))?.split(':').pop()}`, vc);
  outbound('vpn-conflict-dev0-malicious-still-blocked', 'vpn-conflict', 'tcp', ADDR.bad4, { note: 'other interfaces still enforced' });
  nsx('dev', 'iptables', ['-D', 'OUTPUT', '-o', 'armortun0', '-m', 'comment', '--comment', 'simulated-vpn-client-rule', '-j', 'ACCEPT']);
  nsx('dev', 'ip6tables', ['-D', 'OUTPUT', '-o', 'armortun0', '-m', 'comment', '--comment', 'simulated-vpn-client-rule', '-j', 'ACCEPT']);
  check('vpn-conflict-cleared', 'vpn-conflict', true, adapter.verify(currentEff).healthy);

  // snapshot the profile (before credential revocation) for the reboot phase
  fs.cpSync(PROFILE, path.join(STATE, 'boot-profile'), { recursive: true });

  // 9. Lapse (receipt expired) with verified enforcement: updates refused, enforcement kept.
  ent = entitlementAt(PROFILE, fx.receiptExpiring, keyset, T0 + 7200);
  u = await store.update({ bundle: fx.r6Update, feed: fx.feed }, { adapter, permissions: ent.permissions });
  check('lapse-update-refused', 'lapse', 'lapsed|updates-not-permitted:lapsed', `${ent.entitlement}|${u.reason}`, { ent, u });
  outbound('lapse-out-tcp4-malicious-still-blocked', 'lapse', 'tcp', ADDR.bad4);
  inbound('lapse-in-tcp6-still-blocked', 'lapse', 'inet', 'tcp', ADDR.dev6);

  // 10. Revoked credential (device revoked): no updates, alert, last verified policy keeps enforcing.
  acceptRevocationList(PROFILE, fx.revokeDevice, { keyset, mode: 'test' });
  ent = entitlementAt(PROFILE, fx.receiptValid, keyset, T0 + 7200);
  u = await store.update({ bundle: fx.r6Update, feed: fx.feed }, { adapter, permissions: ent.permissions });
  check('revoked-credential-update-refused', 'revocation', 'revoked|updates-not-permitted:revoked|security-revocation', `${ent.entitlement}|${u.reason}|${ent.permissions.alert}`, { ent, u });
  outbound('revoked-out-udp6-malicious-still-blocked', 'revocation', 'udp', ADDR.bad6);
  inbound('revoked-in-udp4-still-blocked', 'revocation', 'inet', 'udp', ADDR.dev4);
  check('revoked-credential-enforcement-kept', 'revocation', 'p2.f1', markers().v4?.split(':')[2]);

  // Uninstall path: removes only Armor; foreign rules survive.
  adapter.remove();
  const s4 = nsx('dev', 'iptables-save', ['-t', 'filter']).stdout, s6 = nsx('dev', 'ip6tables-save', ['-t', 'filter']).stdout;
  check('uninstall-removes-only-armor', 'ownership', true, !/ARMOR-/.test(s4 + s6) && s4.includes('foreign-host-rule') && s6.includes(':FOREIGN-CHAIN'));

  // 11. LOCAL-FIRST (owner ruling): fresh profile, PRODUCTION key set (no issuer key), no receipt,
  // no enrollment, no server. Bundled baseline applied locally, then an owner-authorized edit.
  const LOCAL = path.join(STATE, 'local-profile'); fs.rmSync(LOCAL, { recursive: true, force: true });
  const ldev = ensureDeviceKey(LOCAL);
  const lstore = createPolicyStore({ profileDir: LOCAL, keyset: PRODUCTION_ISSUER_KEYSET, deviceFingerprint: ldev.fingerprint });
  const ladapter = adapterFor(LOCAL);
  let lu = await lstore.applyLocal(bundledBaseline(), { adapter: ladapter, healthCheck: async (e) => ladapter.verify(e).healthy && dnsHealthy() });
  check('local-first-baseline-applied-no-server', 'local-first', 'true|bundled-baseline', `${lu.applied}|${lu.source}`, lu);
  currentEff = lstore.lastKnownGood().eff;
  outbound('local-out-tcp4-malicious', 'local-first', 'tcp', ADDR.bad4);
  outbound('local-out-udp6-malicious', 'local-first', 'udp', ADDR.bad6);
  outbound('local-out-tcp6-normal', 'local-first', 'tcp', ADDR.normal6);
  inbound('local-in-tcp4-unsolicited', 'local-first', 'inet', 'tcp', ADDR.dev4);
  const edit = { ...bundledBaseline(), source: 'owner-edit', policy: { ...BASELINE, revision: 2, rules: [...BASELINE.rules, { id: 'owner-allow-7070', direction: 'inbound', action: 'allow', protocol: 'tcp', localPort: 7070, comment: 'owner opened a local service port' }] } };
  lu = await lstore.applyLocal(edit, { adapter: ladapter });
  check('local-owner-edit-needs-local-authorization', 'local-first', 'owner-authorization-required', lu.reason);
  lu = await lstore.applyLocal(edit, { adapter: ladapter, ownerAuthorization: { authorizedBy: 'device-owner', method: 'bench-simulated-admin-confirmation' }, healthCheck: async (e) => ladapter.verify(e).healthy });
  check('local-owner-edit-applied-offline', 'local-first', 'true|p2.f1', `${lu.applied}|${lu.revisionTag}`, lu);
  currentEff = lstore.lastKnownGood().eff;
  inbound('local-edit-in-tcp4-7070-now-allowed', 'local-first', 'inet', 'tcp', ADDR.dev4);
  inbound('local-edit-in-udp4-still-blocked', 'local-first', 'inet', 'udp', ADDR.dev4);
  outbound('local-edit-out-tcp4-malicious-still-blocked', 'local-first', 'tcp', ADDR.bad4);
  ladapter.remove();
  teardown();
}

function phaseCrashChild() {
  const fx = readPrivateJson(path.join(STATE, 'fixtures.json'));
  const keyset = createKeyset(fx.keyset);
  const dev = ensureDeviceKey(PROFILE);
  const store = createPolicyStore({ profileDir: PROFILE, keyset, mode: 'test', deviceFingerprint: dev.fingerprint });
  const adapter = adapterFor(PROFILE, { afterFamily: (f) => { if (f === 4) process.exit(137); } });
  // r4 is applied directly by the adapter (as an update would) and the process dies after IPv4.
  store.update({ bundle: fx.r4, feed: fx.feed }, { adapter, permissions: entitlementPermissions('active') });
}

async function phaseReboot() {
  const fx = readPrivateJson(path.join(STATE, 'fixtures.json'));
  const keyset = createKeyset(fx.keyset);
  const scenarios = [
    ['valid', fx.receiptValid, T0 + 3600, null, 'offline-receipt-valid', true],
    ['expired', fx.receiptExpiring, T0 + 7200, null, 'lapsed', false],
    ['revoked', fx.receiptToRevoke, T0 + 3600, fx.revokeReceipt, 'revoked', false],
    ['tampered', fx.receiptTampered, T0 + 3600, null, 'invalid', false],
    ['wrong-device', fx.receiptOtherDevice, T0 + 3600, null, 'invalid', false],
    ['clock-back', fx.receiptValid, T0 - 86400, null, 'clock-invalid', false],
    ['no-production-key', fx.receiptValid, T0 + 3600, null, 'receipt-issuer-not-provisioned', false],
  ];
  for (const [name, receipt, wall, revocation, expectEnt, expectUpdate] of scenarios) {
    // "Reboot": brand-new namespaces (empty netfilter state), profile restored from disk.
    // Copy the persisted profile into container-local storage (bind-mount permission mapping on
    // Docker Desktop refuses root on some 0600 copies); the source is what the previous container wrote.
    const prof = path.join('/tmp', `reboot-${name}`);
    fs.rmSync(prof, { recursive: true, force: true }); fs.cpSync(path.join(STATE, 'boot-profile'), prof, { recursive: true });
    buildTopology();
    const empty = adapterFor(prof).live();
    check(`reboot-${name}-kernel-empty-before-restore`, 'reboot', 'absent', empty[4].hooks.OUTPUT, empty[4].hooks);
    const dev = ensureDeviceKey(prof);
    const store = createPolicyStore({ profileDir: prof, keyset, mode: 'test', deviceFingerprint: dev.fingerprint });
    const adapter = adapterFor(prof);
    const r = store.restore({ adapter });
    currentEff = store.lastKnownGood().eff;
    check(`reboot-${name}-lkg-restored`, 'reboot', 'true|p2.f1', `${r.restored}|${r.revisionTag}`, r);
    if (revocation) acceptRevocationList(prof, revocation, { keyset, mode: 'test' });
    storeReceipt(prof, receipt);
    const ks = name === 'no-production-key' ? createKeyset({}) : keyset;
    const v = verifyReceipt(loadReceipt(prof), { keyset: ks, mode: 'test', deviceFingerprint: dev.fingerprint, wallNowMs: wall * 1000, profileDir: prof });
    const entState = entitlementFromReceipt(v); const perms = entitlementPermissions(entState);
    check(`reboot-${name}-entitlement`, 'offline-restart', expectEnt, entState, { receipt: v.state, reason: v.reason });
    outbound(`reboot-${name}-out-tcp4-malicious`, 'offline-restart', 'tcp', ADDR.bad4);
    outbound(`reboot-${name}-out-icmp6-malicious`, 'offline-restart', 'icmp', ADDR.bad6);
    outbound(`reboot-${name}-out-tcp6-normal`, 'offline-restart', 'tcp', ADDR.normal6);
    inbound(`reboot-${name}-in-tcp4-unsolicited`, 'offline-restart', 'inet', 'tcp', ADDR.dev4);
    const u = await store.update({ bundle: fx.r6Update, feed: fx.feed }, { adapter, permissions: perms, healthCheck: async (e) => adapter.verify(e).healthy && dnsHealthy() });
    check(`reboot-${name}-update-${expectUpdate ? 'accepted' : 'refused'}`, 'offline-restart', String(expectUpdate), String(u.applied), u);
  }
  // LOCAL-FIRST reboot: only the local profile, PRODUCTION key set, no receipt, no server.
  const lprof = path.join('/tmp', 'reboot-local-only');
  fs.rmSync(lprof, { recursive: true, force: true }); fs.cpSync(path.join(STATE, 'local-profile'), lprof, { recursive: true });
  buildTopology();
  const ldev = ensureDeviceKey(lprof);
  const lstore = createPolicyStore({ profileDir: lprof, keyset: PRODUCTION_ISSUER_KEYSET, deviceFingerprint: ldev.fingerprint });
  const lr = lstore.restore({ adapter: adapterFor(lprof) });
  check('reboot-local-only-restored-without-server', 'local-first', 'true|owner-edit|p2.f1', `${lr.restored}|${lr.source}|${lr.revisionTag}`, lr);
  currentEff = lstore.lastKnownGood().eff;
  outbound('reboot-local-only-out-tcp4-malicious', 'local-first', 'tcp', ADDR.bad4);
  inbound('reboot-local-only-in-udp6-unsolicited', 'local-first', 'inet', 'udp', ADDR.dev6);
  inbound('reboot-local-only-in-tcp4-7070-owner-allowed', 'local-first', 'inet', 'tcp', ADDR.dev4);
  teardown();
}

try {
  if (PHASE === 'main') await phaseMain();
  else if (PHASE === 'reboot') await phaseReboot();
  else if (PHASE === 'crash-child') { phaseCrashChild(); await new Promise((r) => setTimeout(r, 5000)); }
} catch (e) {
  raw(`HARNESS ERROR ${e.stack}`); records.push({ phase: PHASE, id: 'harness-error', expected: 'no-error', observed: String(e.message).slice(0, 300), pass: false });
  teardown();
}
if (PHASE !== 'crash-child') {
  const summary = { phase: PHASE, generatedBy: 'firewall/netns/harness.mjs', scope: 'Linux adapter in Linux network namespaces inside a disposable container. NOT a real user device.', total: records.length, passed: records.filter((r) => r.pass).length, failed: records.filter((r) => !r.pass).map((r) => r.id), records };
  fs.writeFileSync(path.join(OUT, `summary-${PHASE}.json`), JSON.stringify(summary, null, 1));
  console.log(JSON.stringify({ phase: PHASE, total: summary.total, passed: summary.passed, failed: summary.failed }));
}
rawLog.end();
