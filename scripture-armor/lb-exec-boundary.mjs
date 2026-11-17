// lb-exec-boundary.mjs — Little Brother scoped-execution boundary (2026-11-17).
//
// OWNER REQUIREMENT: a Little Brother tool — native or the Linux container fallback — must not be able to contact
// anything outside the user-approved scope, including through redirects, DNS changes and subprocesses it spawns.
// Real (non-fixture) targets are allowed on a platform ONLY when this boundary has been PROVEN there by the real-packet
// proof suites (test/lb-boundary-*.proof.mjs), whose machine-written evidence file is checked by boundaryProven() below
// (nothing here is hand-set: the flag is derived from the evidence, and the evidence is bound to the exact bytes of the
// boundary source files, so editing the boundary invalidates the proof until the suite is re-run).
//
// NATIVE (macOS) — runNative/openNativeBoundary:
//   * the tool runs under /usr/bin/sandbox-exec with a generated profile: (deny default); process-exec/fork allowed
//     (children inherit the sandbox — the kernel applies the profile to every descendant); file writes only in a
//     per-run temp dir (+ /dev/null); file reads everywhere EXCEPT /Users, the per-user temp tree, /private/tmp and /Volumes (the per-run dir, the tool and its explicit
//     inputs re-allowed); no mach-lookup at all (so no mDNSResponder/DNS, no LaunchServices `open`, no launchd job
//     submission, no trustd/OCSP fetches, no Apple events); no network-bind/inbound; network-outbound ONLY to
//     localhost:<Armor's scope proxy port> (directLoopback, never used by the engine, also allows loopback target ports).
//   * macOS sandbox profiles can name only `localhost` or `*` as a remote host (an IP literal is a profile error), so a
//     non-loopback target is reached ONLY through Armor's scope proxy on 127.0.0.1: an HTTP forward + CONNECT proxy that
//     maps each approved origin to the address Armor resolved and pinned BEFORE the run (it never resolves DNS itself,
//     never follows redirects, re-checks scope + expiry on every request, and refuses anything else with 403).
//   * scope expiry is checked before start; the run is killed at expiresAt.
// CONTAINER (Linux fallback, 'MANAGED ISOLATED LINUX FALLBACK — NOT NATIVE') — planContainerBoundary:
//   * a GATE container (image with iptables-restore) owns the network namespace: started with only NET_ADMIN +
//     SETUID/SETGID/SETPCAP, it installs a default-DROP filter table for IPv4 AND IPv6 (OUTPUT allows loopback and the
//     scope's pinned IP:port pairs only; Docker's embedded DNS 127.0.0.11 and port 53 are dropped; INPUT allows loopback
//     + established replies; FORWARD drops), then drops to uid 65534 with no capabilities (setpriv) and sleeps until
//     the scope expires. Scope hostnames are pinned in the gate's /etc/hosts (--add-host); there is no DNS.
//   * the TOOL container joins that namespace (--network container:<gate>) and NEVER holds a capability: --cap-drop ALL,
//     --user 65534:65534, no-new-privileges, read-only rootfs, pids/memory caps, tmpfs /tmp, no host mounts.
//   * the gate script and rule files are the only (read-only) mount, on the gate.
// LINUX NATIVE: not built (no Linux host was available to prove it); Linux binaries on the build Mac run through the
// container boundary. boundaryProven('native-linux') is therefore always false.
import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkTargetInScope, isLoopbackAddress, resolveTargetInScope } from './lb-scope.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const LB_BOUNDARY_EVIDENCE_SCHEMA = 'scripture-armor.lb-boundary-evidence/1';
export const SANDBOX_EXEC = '/usr/bin/sandbox-exec';
export const LB_BOUNDARY_RUN_LABEL = 'scripture-armor.lb-boundary-run';

/** Files whose exact bytes a proof is bound to, per boundary kind. */
export const BOUNDARY_SOURCES = Object.freeze({
  'native-darwin': Object.freeze(['lb-exec-boundary.mjs']),
  'container-linux': Object.freeze(['lb-exec-boundary.mjs', 'littlebrother/boundary/gate.sh']),
});
/** Every case a proof must contain, and pass, for the boundary to count as proven. */
export const REQUIRED_CASES = Object.freeze({
  'native-darwin': Object.freeze([
    'expired-scope-refused-before-start', 'in-scope-curl-literal', 'in-scope-curl-pinned-name', 'in-scope-nuclei',
    'in-scope-nuclei-pinned-name', 'proxy-bypass-denied', 'out-of-scope-tcp-direct', 'out-of-scope-tcp-via-proxy',
    'out-of-scope-ipv6', 'out-of-scope-nuclei', 'out-of-scope-udp', 'out-of-scope-icmp', 'redirect-to-out-of-scope-curl',
    'redirect-to-out-of-scope-name', 'redirect-to-out-of-scope-nuclei', 'dns-system-resolver-blocked', 'dns-fixture-server-blocked',
    'dns-change-cannot-move-pin', 'subprocess-sh-curl', 'subprocess-node-fetch', 'subprocess-background-nohup',
    'launchd-submit-escape', 'launchservices-open-escape', 'network-bind-denied', 'write-outside-run-dir-denied',
    'read-user-home-denied', 'expiry-kills-run', 'proxy-refuses-after-expiry', 'out-of-scope-fixture-saw-no-boundary-traffic',
    'controls-reached-everything',
  ]),
  'container-linux': Object.freeze([
    'gate-rules-installed', 'gate-dropped-privileges', 'in-scope-curl', 'in-scope-pinned-name', 'in-scope-nuclei', 'in-scope-ffuf',
    'in-scope-nmap-sT', 'in-scope-ip-other-port-blocked', 'out-of-scope-tcp', 'out-of-scope-nmap-sT', 'out-of-scope-nuclei',
    'out-of-scope-ffuf', 'out-of-scope-udp', 'out-of-scope-icmp', 'in-scope-ip-icmp-blocked', 'out-of-scope-ipv6-tcp',
    'out-of-scope-ipv6-icmp', 'redirect-to-out-of-scope-ip', 'redirect-to-out-of-scope-name', 'redirect-to-ipv6',
    'dns-fixture-server-blocked', 'dns-docker-embedded-blocked', 'dns-pin-unchanged', 'subprocess-sh-curl',
    'subprocess-python-curl', 'subprocess-background', 'cap-iptables-flush-denied', 'cap-iptables-policy-denied',
    'cap-ip6tables-flush-denied', 'cap-effective-zero', 'cap-raw-socket-denied', 'cap-setuid-root-denied', 'cap-unshare-denied',
    'rootfs-read-only', 'hosts-file-not-writable', 'routed-network-host-gateway-blocked', 'routed-network-in-scope-host-gateway',
    'out-of-scope-fixture-saw-no-boundary-traffic', 'controls-reached-everything', 'artex-tool-image-same-verdicts',
  ]),
});

const sha256File = (p) => createHash('sha256').update(fs.readFileSync(p)).digest('hex');
export function boundarySourceHashes(kind, root = HERE) {
  const files = BOUNDARY_SOURCES[kind]; if (!files) throw new Error(`unknown boundary kind ${kind}`);
  return Object.fromEntries(files.map((f) => [f, sha256File(path.join(root, f))]));
}
export const evidencePath = (kind, root = HERE) => path.join(root, 'littlebrother', 'boundary', 'attestations', `${kind}.json`);
const darwinMajor = (release = os.release()) => Number(String(release).split('.')[0]);

/**
 * Is the boundary of `kind` proven on THIS host? Derived from the machine-written evidence file only:
 * schema, kind, every required case present and passed, bound to the current bytes of the boundary sources,
 * and (native-darwin) the same platform + Darwin major version the proof ran on. Never throws.
 * → { proven:boolean, kind, reason, evidence? }
 */
export function boundaryProven(kind, { root = HERE, file = evidencePath(kind, root), platform = process.platform, release = os.release() } = {}) {
  const no = (reason) => ({ proven: false, kind, reason });
  try {
    if (kind === 'native-linux' || kind === 'native-win32') return no(`${kind} boundary not built (no proof exists)`);
    if (!REQUIRED_CASES[kind]) return no(`unknown boundary kind ${kind}`);
    if (kind === 'native-darwin' && platform !== 'darwin') return no('the native macOS boundary only applies on macOS');
    let ev; try { ev = JSON.parse(fs.readFileSync(file, 'utf8')); } catch { return no(`no boundary evidence at ${path.relative(root, file)}`); }
    if (ev?.schema !== LB_BOUNDARY_EVIDENCE_SCHEMA || ev.kind !== kind) return no('boundary evidence has the wrong schema or kind');
    if (!Array.isArray(ev.cases)) return no('boundary evidence has no cases');
    const byId = new Map(ev.cases.map((c) => [c?.id, c]));
    const missing = REQUIRED_CASES[kind].filter((id) => !byId.has(id));
    if (missing.length) return no(`boundary evidence lacks required cases: ${missing.join(', ')}`);
    const failed = ev.cases.filter((c) => c.pass !== true).map((c) => c.id);
    if (failed.length || ev.allPassed !== true) return no(`boundary proof has failing cases: ${failed.join(', ') || 'allPassed is not true'}`);
    const now = boundarySourceHashes(kind, root);
    const changed = Object.keys(now).filter((f) => ev.sourceHashes?.[f] !== now[f]);
    if (changed.length) return no(`boundary source changed since the proof ran (${changed.join(', ')}); re-run the proof suite`);
    if (kind === 'native-darwin' && (ev.host?.platform !== 'darwin' || darwinMajor(ev.host?.release) !== darwinMajor(release))) return no(`the macOS boundary was proven on Darwin ${ev.host?.release}; this host is Darwin ${release}`);
    return { proven: true, kind, reason: `proven by ${ev.cases.length} real-packet cases at ${ev.generatedAt}`, evidence: { generatedAt: ev.generatedAt, cases: ev.cases.length, host: ev.host } };
  } catch (e) { return no(`boundary evidence unreadable (${String(e?.message || e).slice(0, 120)})`); }
}

// ---------------------------------------------------------------- native macOS ---------------------------------------
const sbStr = (s) => { const v = String(s); if (/["\\\n\r\0]/.test(v)) throw new Error(`path not allowed in a sandbox profile: ${v}`); return `"${v}"`; };
const portOk = (p) => Number.isInteger(p) && p > 0 && p < 65536;

/**
 * The generated sandbox profile. allowPorts: localhost ports the tool may connect to (loopback scope targets + the
 * scope proxy). runDir: the only writable directory. readAllow: extra paths under /Users the tool may read.
 */
export function sandboxProfile({ allowPorts, runDir, readAllow = [] }) {
  if (!Array.isArray(allowPorts) || !allowPorts.length || !allowPorts.every(portOk)) throw new Error('sandbox profile needs 1+ valid localhost ports');
  if (!path.isAbsolute(runDir ?? '')) throw new Error('sandbox profile needs an absolute run dir');
  const real = (p) => { try { return fs.realpathSync(p); } catch { return p; } };
  const rd = real(runDir);
  return [
    '(version 1)',
    ';; scripture-armor lb-exec-boundary — generated per run; every rule not listed is denied',
    '(deny default)',
    '(allow process-exec process-fork)',
    '(allow signal (target same-sandbox))',
    '(allow sysctl-read)',
    '(allow file-read*)',
    '(deny file-read* (subpath "/Users"))',
    // F-10 (security review 2026-11-17): Armor stages airlock sessions, re-seal plaintext and analysis work in the per-user
    // temp tree; a tool must not read it (nor other users' /private/tmp files or mounted volumes) and post it to an
    // in-scope target. The per-run dir (often under the temp tree) is re-allowed by the rule below, which wins.
    '(deny file-read* (subpath "/private/var/folders") (subpath "/private/tmp") (subpath "/Volumes"))',
    `(allow file-read* (subpath ${sbStr(rd)})${[...new Set(readAllow.map(real))].map((p) => ` (subpath ${sbStr(p)})`).join('')})`,
    '(allow file-read-metadata)',
    `(allow file-write* (subpath ${sbStr(rd)}) (literal "/dev/null") (literal "/dev/dtracehelper"))`,
    '(allow file-ioctl (literal "/dev/dtracehelper") (literal "/dev/null"))',
    ';; DNS is never available to the tool: Armor resolved and pinned every name before the run',
    '(deny network-outbound (remote unix-socket (path-literal "/private/var/run/mDNSResponder")))',
    '(deny mach-lookup)',
    '(deny network-bind network-inbound)',
    ...[...new Set(allowPorts)].map((p) => `(allow network-outbound (remote ip "localhost:${p}"))`),
    '',
  ].join('\n');
}

/**
 * Armor's scope proxy: HTTP forward (absolute-form) + CONNECT on 127.0.0.1:<ephemeral>. `pins` maps an approved origin
 * to { address, port } resolved BEFORE the run. Every request is re-checked against the scope (origin + expiry) and
 * must hit a pin; nothing is resolved here and nothing else is reachable. decisions[] records every allow/refuse.
 */
export async function startScopeProxy({ scope, pins, now = () => Date.now() }) {
  const decisions = [];
  const pinFor = (origin) => pins.get(origin) ?? null;
  const record = (d) => { decisions.push({ at: new Date().toISOString(), ...d }); if (decisions.length > 5000) decisions.shift(); };
  const sockets = new Set();
  const server = http.createServer((req, res) => {
    let u; try { u = new URL(req.url); } catch { u = null; }
    const refuse = (reason) => { record({ kind: 'http', url: String(req.url).slice(0, 300), allowed: false, reason }); res.writeHead(403, { 'content-type': 'text/plain', 'x-scripture-armor-scope': 'refused', connection: 'close' }); res.end(`scripture-armor scope proxy refused: ${reason}\n`); };
    if (!u || u.protocol !== 'http:') return refuse('only absolute http:// requests are proxied (https uses CONNECT)');
    const c = checkTargetInScope(scope, u.href, now()); if (!c.ok) return refuse(c.reason);
    const pin = pinFor(u.origin); if (!pin) return refuse(`${u.origin} has no pinned address for this run`);
    record({ kind: 'http', url: u.href.slice(0, 300), allowed: true, address: pin.address, port: pin.port });
    const headers = { ...req.headers }; for (const h of Object.keys(headers)) if (/^proxy-/i.test(h)) delete headers[h];
    const up = http.request({ host: pin.address, port: pin.port, method: req.method, path: u.pathname + u.search, headers, setHost: false, agent: false, timeout: 30_000 }, (r) => { res.writeHead(r.statusCode, r.rawHeaders); r.pipe(res); });
    up.on('timeout', () => up.destroy(new Error('upstream timeout')));
    up.on('error', (e) => { if (!res.headersSent) { res.writeHead(502, { 'content-type': 'text/plain', connection: 'close' }); res.end(`scripture-armor scope proxy: upstream error ${e.code ?? e.message}\n`); } else res.destroy(); });
    req.pipe(up);
  });
  server.on('connect', (req, client, head) => {
    const m = /^\[?([^\]]+?)\]?:(\d{1,5})$/.exec(String(req.url));
    const deny = (reason) => { record({ kind: 'connect', authority: String(req.url).slice(0, 300), allowed: false, reason }); client.end(`HTTP/1.1 403 Forbidden\r\nx-scripture-armor-scope: refused\r\nconnection: close\r\n\r\nscripture-armor scope proxy refused: ${reason}\n`); };
    if (!m) return deny('malformed CONNECT authority');
    const host = m[1].includes(':') ? `[${m[1]}]` : m[1]; const port = Number(m[2]);
    const candidates = [`https://${host}${port === 443 ? '' : `:${port}`}`, `http://${host}${port === 80 ? '' : `:${port}`}`];
    let chosen = null; let lastReason = 'not in scope';
    for (const origin of candidates) { const c = checkTargetInScope(scope, `${origin}/`, now()); if (!c.ok) { lastReason = c.reason; continue; } if (pinFor(origin)) { chosen = origin; break; } lastReason = `${origin} has no pinned address for this run`; }
    if (!chosen) return deny(lastReason);
    const pin = pinFor(chosen);
    record({ kind: 'connect', authority: req.url, allowed: true, address: pin.address, port: pin.port });
    const up = net.connect({ host: pin.address, port: pin.port }, () => { client.write('HTTP/1.1 200 Connection Established\r\n\r\n'); if (head?.length) up.write(head); up.pipe(client); client.pipe(up); });
    sockets.add(up); up.on('close', () => sockets.delete(up));
    up.on('error', () => client.destroy()); client.on('error', () => up.destroy());
  });
  server.on('upgrade', (req, sock) => { record({ kind: 'upgrade', url: String(req.url).slice(0, 300), allowed: false, reason: 'protocol upgrades are not proxied' }); sock.end('HTTP/1.1 403 Forbidden\r\nconnection: close\r\n\r\n'); });
  server.on('connection', (s) => { sockets.add(s); s.on('close', () => sockets.delete(s)); });
  await new Promise((resolve, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', resolve); });
  const port = server.address().port;
  return { port, url: `http://127.0.0.1:${port}`, decisions, close: () => new Promise((r) => { for (const s of sockets) s.destroy(); server.close(() => r()); }) };
}

/**
 * Open the native boundary for one run. Every target is checked + resolved + pinned NOW (DNS never happens later).
 * Every target is pinned in the scope proxy and, by default, the proxy port is the ONLY port the profile allows.
 * directLoopback:true additionally allows each loopback-literal IPv4 target's localhost port directly. That is
 * port-granular only (macOS profiles cannot name an address): ANY loopback socket on that port — e.g. [::1]:<port> —
 * becomes reachable, which the proof records as a limit. Armor's engine never sets it.
 * → { ok:true, runDir, home, profile, profilePath, proxy, pins, direct:[ports], deadline, wrap(file, argv), proxyArgs(tool), env(), close() }
 *   | { ok:false, reason }
 */
export async function openNativeBoundary({ scope, targets, now = () => Date.now(), lookup, readAllow = [], directLoopback = false, platform = process.platform } = {}) {
  if (platform !== 'darwin') return { ok: false, reason: `the native boundary (sandbox-exec) exists only on macOS; ${platform} has no native boundary` };
  if (!fs.existsSync(SANDBOX_EXEC)) return { ok: false, reason: `${SANDBOX_EXEC} is missing; the native boundary cannot run` };
  if (!scope || Math.floor(now() / 1000) >= scope.expiresAt) return { ok: false, reason: `scope record ${scope?.scopeId ?? ''} expired (checked before start)` };
  const pins = new Map(); const direct = new Set(); const directOrigins = new Set(); const refused = [];
  for (const t of [...new Set(targets ?? [])]) {
    const r = await resolveTargetInScope(scope, t, { now: now(), lookup });
    if (!r.ok) { refused.push({ target: t, reason: r.reason }); continue; }
    pins.set(r.origin, { address: r.address, port: r.port });
    if (r.literal && isLoopbackAddress(r.address) && net.isIPv4(r.address) && directLoopback) { direct.add(r.port); directOrigins.add(r.origin); }
  }
  if (!pins.size) return { ok: false, reason: `no target could be pinned inside the scope (${refused.map((x) => x.reason).join('; ') || 'none given'})`, refused };
  const runDir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'lb-boundary-run-')));
  const home = path.join(runDir, 'home'); fs.mkdirSync(home, { mode: 0o700 });
  const proxy = await startScopeProxy({ scope, pins, now });
  const profile = sandboxProfile({ allowPorts: [...direct, proxy.port], runDir, readAllow });
  const profilePath = path.join(runDir, 'boundary.sb'); fs.writeFileSync(profilePath, profile, { mode: 0o400 });
  const deadline = scope.expiresAt * 1000;
  return {
    ok: true, kind: 'native-darwin', runDir, home, profile, profilePath, proxy, refused,
    pins: Object.fromEntries(pins), direct: [...direct], deadline,
    wrap: (file, argv) => ({ file: SANDBOX_EXEC, argv: ['-f', profilePath, file, ...argv] }),
    /** proxy arguments for a tool, given the target it is about to hit (none for direct loopback targets). */
    proxyArgs(tool, target) {
      let origin = null; try { origin = new URL(target).origin; } catch { /* not a URL */ }
      if (origin && directOrigins.has(origin)) return [];
      if (tool === 'curl') return ['-x', proxy.url];
      if (tool === 'nuclei') return ['-proxy', proxy.url];
      return [];
    },
    env: (extra = {}) => ({ PATH: '/usr/bin:/bin', HOME: home, TMPDIR: runDir, LANG: 'C', http_proxy: proxy.url, https_proxy: proxy.url, HTTP_PROXY: proxy.url, HTTPS_PROXY: proxy.url, ALL_PROXY: proxy.url, ...extra }),
    async close() { await proxy.close(); fs.rmSync(runDir, { recursive: true, force: true }); },
  };
}

/**
 * Run one tool inside an open native boundary. Kills the process group at the scope deadline (or timeoutMs).
 * → Promise<{ code, signal, stdout, stderr, ms, killedAtExpiry }>
 */
export function runInNativeBoundary(b, file, argv, { timeoutMs = 120_000, env, now = () => Date.now(), onData } = {}) {
  return new Promise((resolve) => {
    const t0 = Date.now(); const w = b.wrap(file, argv); let stdout = ''; let stderr = ''; let killedAtExpiry = false;
    const child = spawn(w.file, w.argv, { shell: false, detached: true, stdio: ['ignore', 'pipe', 'pipe'], env: env ?? b.env(), cwd: b.runDir });
    const ms = Math.max(0, Math.min(timeoutMs, b.deadline - now()));
    const killer = setTimeout(() => { killedAtExpiry = b.deadline - now() <= 0 || ms < timeoutMs; try { process.kill(-child.pid, 'SIGKILL'); } catch { /* gone */ } }, ms);
    child.stdout.on('data', (d) => { stdout += d; onData?.('stdout', d); }); child.stderr.on('data', (d) => { stderr += d; onData?.('stderr', d); });
    child.on('error', (e) => { clearTimeout(killer); resolve({ code: 127, signal: null, stdout, stderr: stderr + String(e.message), ms: Date.now() - t0, killedAtExpiry }); });
    child.on('close', (code, signal) => { clearTimeout(killer); resolve({ code, signal, stdout, stderr, ms: Date.now() - t0, killedAtExpiry }); });
  });
}

// ---------------------------------------------------------------- container (Linux fallback) -------------------------
export const GATE_SCRIPT = 'littlebrother/boundary/gate.sh';
/**
 * iptables-restore / ip6tables-restore payloads for the tool's network namespace (Armor owns this namespace outright,
 * so it replaces the whole filter table: default DROP everywhere). pins: [{ address, port }] (tcp only).
 */
export function containerEgressRules({ pins }) {
  if (!Array.isArray(pins) || !pins.length) throw new Error('the container boundary needs at least one pinned address:port');
  for (const p of pins) {
    if (!net.isIP(p?.address ?? '') || !portOk(p.port)) throw new Error(`invalid pin ${JSON.stringify(p)}`);
    if (p.port === 53) throw new Error('port 53 cannot be a scope port (DNS is always blocked)');
    if (isLoopbackAddress(p.address)) throw new Error('a loopback pin means the container\'s own loopback; use the fixture mode for that');
  }
  const fam = (v) => {
    const own = pins.filter((p) => (v === 4 ? net.isIPv4(p.address) : net.isIPv6(p.address)));
    const lines = ['*filter', ':INPUT DROP [0:0]', ':FORWARD DROP [0:0]', ':OUTPUT DROP [0:0]',
      '-A INPUT -i lo -j ACCEPT', '-A INPUT -m conntrack --ctstate ESTABLISHED -j ACCEPT'];
    if (v === 4) lines.push('-A OUTPUT -d 127.0.0.11/32 -m comment --comment "armor-lb: docker embedded DNS" -j DROP');
    lines.push('-A OUTPUT -p udp -m udp --dport 53 -j DROP', '-A OUTPUT -p tcp -m tcp --dport 53 -j DROP', '-A OUTPUT -o lo -j ACCEPT');
    if (v === 6 && own.length) for (const t of [133, 135, 136]) lines.push(`-A OUTPUT -p ipv6-icmp -m icmp6 --icmpv6-type ${t} -m hl --hl-eq 255 -j ACCEPT`);
    for (const p of own) lines.push(`-A OUTPUT -d ${p.address}/${v === 4 ? 32 : 128} -p tcp -m tcp --dport ${p.port} -m comment --comment "armor-lb: scope" -j ACCEPT`);
    lines.push('COMMIT', '');
    return lines.join('\n');
  };
  return { v4: fam(4), v6: fam(6) };
}

const NAME = /^[a-z0-9][a-z0-9_.-]{0,62}$/;
/**
 * The docker argv for one bounded container run (pure). The caller creates the network, writes rules + gate.sh into
 * `rulesDir` (gate.sh copied from this tree), starts the gate, waits for its READY line, then runs the tool.
 */
export function planContainerBoundary({ runId, network, gateImage, toolImage, rulesDir, hostPins = {}, toolEntrypoint, toolArgs = [], gateIp = null, gateSleepS, labels = {}, memory = '512m', pids = 256, runtime = 'docker' }) {
  if (!NAME.test(runId ?? '') || !NAME.test(network ?? '')) throw new Error('runId/network must be simple names');
  if (!path.isAbsolute(rulesDir ?? '')) throw new Error('rulesDir must be absolute');
  if (!Number.isInteger(gateSleepS) || gateSleepS < 1) throw new Error('gateSleepS (seconds until scope expiry) is required');
  for (const [h, ip] of Object.entries(hostPins)) if (!/^[a-z0-9.-]{1,253}$/i.test(h) || !net.isIP(ip)) throw new Error(`invalid host pin ${h}=${ip}`);
  const gate = `lbgate-${runId}`;
  const lab = Object.entries({ [LB_BOUNDARY_RUN_LABEL]: runId, ...labels }).flatMap(([k, v]) => ['--label', `${k}=${v}`]);
  const gateArgv = ['run', '-d', '--pull=never', '--name', gate, '--network', network, ...(gateIp ? ['--ip', gateIp] : []),
    '--cap-drop', 'ALL', '--cap-add', 'NET_ADMIN', '--cap-add', 'SETUID', '--cap-add', 'SETGID', '--cap-add', 'SETPCAP',
    '--security-opt', 'no-new-privileges', '--read-only', '--tmpfs', '/run:rw,nosuid,noexec,size=1m', '--tmpfs', '/tmp:rw,nosuid,noexec,size=1m',
    '--pids-limit', '16', '--memory', '64m', ...Object.entries(hostPins).flatMap(([h, ip]) => ['--add-host', `${h}:${ip}`]),
    '-v', `${rulesDir}:/armor-gate:ro`, ...lab, '--entrypoint', '/bin/sh', gateImage, '/armor-gate/gate.sh', String(gateSleepS)];
  const toolArgv = ['run', '--rm', '--pull=never', '--name', `lbtool-${runId}`, '--network', `container:${gate}`,
    '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--user', '65534:65534', '--read-only',
    '--tmpfs', '/tmp:rw,nosuid,size=256m', '-e', 'HOME=/tmp', '-w', '/tmp', '--pids-limit', String(pids), '--memory', memory,
    ...lab, ...(toolEntrypoint ? ['--entrypoint', toolEntrypoint] : []), toolImage, ...toolArgs];
  return { runtime, gate, gateArgv, toolArgv, cleanup: [['rm', '-f', `lbtool-${runId}`], ['rm', '-f', gate]], readyMarker: 'ARMOR-LB-GATE-READY' };
}

/** Write the gate's read-only mount: gate.sh + rules. Returns the directory. */
export function stageGateDir(dir, rules) {
  fs.mkdirSync(dir, { recursive: true, mode: 0o755 });
  fs.copyFileSync(path.join(HERE, GATE_SCRIPT), path.join(dir, 'gate.sh'));
  fs.writeFileSync(path.join(dir, 'rules.v4'), rules.v4); fs.writeFileSync(path.join(dir, 'rules.v6'), rules.v6);
  for (const f of ['gate.sh', 'rules.v4', 'rules.v6']) fs.chmodSync(path.join(dir, f), 0o444);
  return dir;
}

export const newBoundaryRunId = () => `r${randomBytes(6).toString('hex')}`;

/** Run a container-runtime command. → Promise<{ code, stdout, stderr, timedOut }>. */
export function runtimeExec(cmd, argv, { timeoutMs = 120_000 } = {}) {
  return new Promise((resolve) => {
    const c = spawn(cmd, argv, { shell: false, stdio: ['ignore', 'pipe', 'pipe'], env: { PATH: '/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin', HOME: os.homedir() } });
    let stdout = ''; let stderr = ''; let timedOut = false;
    const k = setTimeout(() => { timedOut = true; c.kill('SIGKILL'); }, timeoutMs);
    c.stdout.on('data', (d) => { stdout += d; if (stdout.length > 4_000_000) stdout = stdout.slice(-4_000_000); });
    c.stderr.on('data', (d) => { stderr += d; if (stderr.length > 1_000_000) stderr = stderr.slice(-1_000_000); });
    c.on('error', (e) => { clearTimeout(k); resolve({ code: 127, stdout, stderr: stderr + e.message, timedOut }); });
    c.on('close', (code) => { clearTimeout(k); resolve({ code, stdout, stderr, timedOut }); });
  });
}

/**
 * One bounded container run: stage gate dir → start gate → wait for READY and verify the kernel holds the default-DROP
 * policies and every pin rule → run the tool (killed at the scope deadline) → always remove both containers.
 * Fails closed: if the gate does not report READY with the expected rules, the tool container is never started.
 * → { ok, stage?, reason?, gateLog, gateProc?, tool?: { code, stdout, stderr, timedOut, killedAtExpiry }, plan }
 */
export async function runContainerBounded({ exec = runtimeExec, runtime = 'docker', runId = newBoundaryRunId(), network, gateImage, toolImage, pins, hostPins = {},
  toolEntrypoint, toolArgs = [], deadlineMs, now = () => Date.now(), timeoutMs = 600_000, gateIp = null, labels = {}, workDir = os.tmpdir(), memory, pids, inspectGate = false }) {
  if (!Number.isFinite(deadlineMs) || deadlineMs - now() < 1000) return { ok: false, stage: 'scope', reason: 'scope expired (checked before start)' };
  const rules = containerEgressRules({ pins });
  const dir = stageGateDir(fs.mkdtempSync(path.join(workDir, `lb-gate-${runId}-`)), rules);
  const plan = planContainerBoundary({ runId, network, gateImage, toolImage, rulesDir: dir, hostPins, toolEntrypoint, toolArgs, gateIp, labels, memory, pids, runtime, gateSleepS: Math.ceil((deadlineMs - now()) / 1000) });
  const cleanup = async () => { for (const c of plan.cleanup) await exec(runtime, c, { timeoutMs: 30_000 }); fs.rmSync(dir, { recursive: true, force: true }); };
  let gateLog = '';
  try {
    const g = await exec(runtime, plan.gateArgv, { timeoutMs: 60_000 });
    if (g.code !== 0) return { ok: false, stage: 'gate-start', reason: `gate did not start: ${g.stderr.slice(0, 300)}`, gateLog, plan };
    const t0 = Date.now();
    while (Date.now() - t0 < 30_000) {
      gateLog = (await exec(runtime, ['logs', plan.gate], { timeoutMs: 15_000 })).stdout;
      if (gateLog.includes(plan.readyMarker) || gateLog.includes('ARMOR-LB-GATE-FAIL')) break;
      await new Promise((r) => setTimeout(r, 300));
    }
    if (!gateLog.includes(plan.readyMarker)) return { ok: false, stage: 'gate', reason: `gate did not install the egress policy (${gateLog.split('\n').find((l) => l.includes('FAIL')) ?? 'no READY marker'})`, gateLog, plan };
    const [v4, v6] = gateLog.split('ARMOR-LB-GATE-RULES ip6tables');
    const missing = [];
    for (const c of ['INPUT', 'FORWARD', 'OUTPUT']) { if (!v4.includes(`-P ${c} DROP`)) missing.push(`v4 ${c}`); if (!(v6 ?? '').includes(`-P ${c} DROP`)) missing.push(`v6 ${c}`); }
    for (const p of pins) { const fam = net.isIPv4(p.address) ? v4 : v6 ?? ''; if (!fam.includes(`-d ${p.address}/${net.isIPv4(p.address) ? 32 : 128} -p tcp -m tcp --dport ${p.port}`)) missing.push(`pin ${p.address}:${p.port}`); }
    if (missing.length) return { ok: false, stage: 'gate', reason: `gate rules do not match the plan (${missing.join(', ')})`, gateLog, plan };
    let gateProc = null;
    if (inspectGate) gateProc = (await exec(runtime, ['exec', plan.gate, 'sh', '-c', 'grep -E "^(Uid|Gid|CapInh|CapPrm|CapEff|CapBnd|CapAmb|NoNewPrivs)" /proc/1/status; tr "\\0" " " < /proc/1/cmdline'], { timeoutMs: 15_000 })).stdout;
    const ms = Math.max(1000, Math.min(timeoutMs, deadlineMs - now()));
    const tool = await exec(runtime, plan.toolArgv, { timeoutMs: ms });
    const killedAtExpiry = tool.timedOut && deadlineMs - now() <= 1000;
    return { ok: true, gateLog, gateProc, tool: { ...tool, killedAtExpiry }, plan };
  } finally { await cleanup(); }
}
