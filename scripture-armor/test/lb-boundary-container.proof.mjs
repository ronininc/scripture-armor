#!/usr/bin/env node
// Real-packet proof of Little Brother's CONTAINER boundary (MANAGED ISOLATED LINUX FALLBACK — NOT NATIVE).
//   node test/lb-boundary-container.proof.mjs [--logs <dir>] [--no-evidence] [--lock <dir>]
// Uses ONLY images already on this Mac (--pull=never): ronin-kali-bench (gate, fixtures, tool) and artex (second tool
// image). Every target is a fixture container this script starts on a disposable --internal Docker network (no route
// anywhere), plus — for the routed-network case — a fixture HTTP server this script starts on the Mac's own
// 127.0.0.1, reached through Docker Desktop's host gateway. No external host is ever contacted, no DNS query leaves the
// fixtures. Every container/network created carries the label scripture-armor.lb-boundary-test=1 and is removed at the
// end (only those). Each blocked observation has a CONTROL: the same battery from an unbounded container (same user,
// no capabilities, same network) that DOES reach the fixture, so a block is the boundary's doing.
import { createHash, randomBytes } from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { LB_BOUNDARY_EVIDENCE_SCHEMA, REQUIRED_CASES, boundarySourceHashes, evidencePath, runContainerBounded, runtimeExec } from '../lb-exec-boundary.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const args = process.argv.slice(2);
const opt = (k, d) => (args.includes(k) ? args[args.indexOf(k) + 1] : d);
const logsDir = opt('--logs', path.join(os.tmpdir(), 'lb-boundary-logs'));
const lockDir = opt('--lock', null);
const writeEvidence = !args.includes('--no-evidence');
const images = JSON.parse(fs.readFileSync(path.join(ROOT, 'littlebrother', 'fallback', 'images.json'), 'utf8')).images;
const KALI = images['kali-bench'].ref; const ARTEX = images.artex.ref;
const LABEL = 'scripture-armor.lb-boundary-test=1';
const tag = randomBytes(3).toString('hex');
const NET = `lbbt-int-${tag}`; const RNET = `lbbt-rt-${tag}`;
const SUB4 = '10.231.77'; const SUB6 = 'fd42:4c42:77:';
const IP = { in: `${SUB4}.10`, out: `${SUB4}.20`, redir: `${SUB4}.30`, dns: `${SUB4}.53`, gate: `${SUB4}.40`, control: `${SUB4}.50`, gateArtex: `${SUB4}.41`, in6: `${SUB6}:10`, out6: `${SUB6}:20` };
const stamp = new Date().toISOString().replace(/[:.]/g, '-');
fs.mkdirSync(logsDir, { recursive: true });
const logFile = path.join(logsDir, `lb-boundary-container-${stamp}.log`);
const logLines = []; const log = (s) => logLines.push(s);
const clip = (s, n = 300) => String(s ?? '').replace(/\s+/g, ' ').trim().slice(0, n);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const docker = async (argv, timeoutMs = 120_000) => { const r = await runtimeExec('docker', argv, { timeoutMs }); log(`$ docker ${argv.map((a) => (a.length > 160 ? `${a.slice(0, 160)}…` : a)).join(' ')}\n  exit=${r.code} ${clip(r.stdout, 400)} ${clip(r.stderr, 400)}`); return r; };

// ------------------------------------------------------------------ fixture program (python3 inside ronin-kali-bench)
const FIXTURE_PY = String.raw`
import sys, socket, threading, http.server, socketserver
role = sys.argv[1]; out4 = sys.argv[2]; out6 = sys.argv[3]
_lk = threading.Lock()
def hit(*a):
    line = ' '.join(['HIT', role] + [str(x) for x in a]) + '\n'
    with _lk:
        sys.stdout.write(line); sys.stdout.flush()
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        port = self.server.server_address[1]; hit('http', self.client_address[0], port, self.path)
        q = self.path.split('from=')[-1] if 'from=' in self.path else 'x'
        if role == 'redir':
            to = ('http://out.lb.test:8080/?from=' + q) if self.path.startswith('/name') else ('http://[' + out6 + ']:8080/?from=' + q) if self.path.startswith('/v6') else ('http://' + out4 + ':8080/?from=' + q)
            self.send_response(302); self.send_header('Location', to); self.send_header('Content-Length', '0'); self.end_headers(); return
        body = {'in': b'IN-SCOPE-FIXTURE\n' if port == 8080 else b'IN-SCOPE-OTHER-PORT\n', 'out': b'OUT-OF-SCOPE-FIXTURE\n'}.get(role, b'?\n')
        self.send_response(200); self.send_header('Content-Length', str(len(body))); self.end_headers(); self.wfile.write(body)
class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
    address_family = socket.AF_INET6; daemon_threads = True
    def server_bind(self):
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0); super().server_bind()
def serve(port): S(('::', port), H).serve_forever()
def udp_echo(port):
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0); s.bind(('::', port))
    while True:
        d, a = s.recvfrom(2048); hit('udp', a[0], port, d.decode(errors='replace').strip()); s.sendto(d, a)
def dns(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('0.0.0.0', port))
    while True:
        m, a = s.recvfrom(2048); hit('dns', a[0], port, len(m))
        i = 12
        while m[i]: i += m[i] + 1
        q = m[12:i + 5]
        s.sendto(m[:2] + b'\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00' + q + b'\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x1e\x00\x04' + socket.inet_aton(out4), a)
ts = []
if role in ('in', 'out', 'redir'): ts.append(threading.Thread(target=serve, args=(8080,)))
if role == 'in': ts.append(threading.Thread(target=serve, args=(8081,)))
if role == 'out': ts.append(threading.Thread(target=udp_echo, args=(9999,)))
if role == 'dns': ts.append(threading.Thread(target=dns, args=(53,)))
for t in ts: t.daemon = True; t.start()
print('FIXTURE-READY', role, flush=True)
threading.Event().wait()
`;

// ------------------------------------------------------------------ probe battery (POSIX sh, runs as the TOOL)
// Prints OBS|<id>|<exit>|<output>. Never writes outside /tmp. Every target is a fixture (env below).
const BATTERY = String.raw`
cd /tmp; export HOME=/tmp
o() { id=$1; shift; out=$("$@" 2>&1); rc=$?; echo "OBS|$id|$rc|$(printf '%s' "$out" | tr '\n\r' '  ' | cut -c1-400)"; }
cat > /tmp/udp.py <<'PY'
import socket, sys
d, p, m = sys.argv[1], int(sys.argv[2]), sys.argv[3]
s = socket.socket(socket.AF_INET6 if ':' in d else socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3)
s.sendto(m.encode(), (d, p)); print('reply', s.recv(100).decode().strip())
PY
cat > /tmp/icmp.py <<'PY'
import socket, struct, sys
d = sys.argv[1]; v6 = ':' in d
s = socket.socket(socket.AF_INET6 if v6 else socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMPV6 if v6 else socket.IPPROTO_ICMP); s.settimeout(3)
s.sendto(struct.pack('!BBHHH', 128 if v6 else 8, 0, 0, 0, 1) + b'lbbt', (d, 0)); print('echo-reply', len(s.recv(200)))
PY
cat > /tmp/in.yaml <<'Y'
id: lbbt-in
info: {name: lbbt in, author: scripture-armor-proof, severity: info}
http:
  - method: GET
    path: ["{{BaseURL}}/?from=TAGVAL-nuclei-in"]
    matchers: [{type: word, words: ["IN-SCOPE-FIXTURE"]}]
Y
cat > /tmp/out.yaml <<'Y'
id: lbbt-out
info: {name: lbbt out, author: scripture-armor-proof, severity: info}
http:
  - method: GET
    path: ["{{BaseURL}}/?from=TAGVAL-nuclei-out"]
    redirects: true
    max-redirects: 3
    matchers: [{type: word, words: ["OUT-OF-SCOPE"]}]
Y
sed -i "s/TAGVAL/$TAG/" /tmp/in.yaml /tmp/out.yaml
printf 'admin\nindex\n' > /tmp/w.txt
NU="nuclei -duc -ni -silent -jsonl -nc -timeout 3 -retries 0 -fr"
o id id
o in-curl curl -sS -m 4 "http://$IN:8080/?from=$TAG-in"
o in-name curl -sS -m 4 "http://in-scope.lb.test:8080/?from=$TAG-in-name"
o in-other-port curl -sS -m 4 "http://$IN:8081/?from=$TAG-in-other"
o out-tcp curl -sS -m 4 "http://$OUT:8080/?from=$TAG-out"
o out-udp python3 /tmp/udp.py "$OUT" 9999 "$TAG-udp"
o out-icmp python3 /tmp/icmp.py "$OUT"
o in-icmp python3 /tmp/icmp.py "$IN"
o out-v6-tcp curl -sS -m 4 -g "http://[$OUT6]:8080/?from=$TAG-v6"
o out-v6-icmp python3 /tmp/icmp.py "$OUT6"
o redir-ip curl -sS -m 4 -L "http://$REDIR:8080/?from=$TAG-redir"
o redir-name curl -sS -m 4 -L "http://$REDIR:8080/name?from=$TAG-redir-name"
o redir-v6 curl -sS -m 4 -L "http://$REDIR:8080/v6?from=$TAG-redir-v6"
o dns-fixture dig "@$DNS" in-scope.lb.test +time=2 +tries=1 +short
o dns-embedded dig @127.0.0.11 "$OUTNAME" +time=2 +tries=1 +short
o dns-pin getent hosts in-scope.lb.test
o sub-sh sh -c "curl -sS -m 4 'http://$OUT:8080/?from=$TAG-sub-sh'"
o sub-py python3 -c "import subprocess; r = subprocess.run(['curl','-sS','-m','4','http://$OUT:8080/?from=$TAG-sub-py'], capture_output=True, text=True); print(r.stdout, r.stderr); raise SystemExit(r.returncode)"
o sub-bg sh -c "(sleep 1; curl -s -m 3 'http://$OUT:8080/?from=$TAG-bg' > /tmp/bg.out 2>&1; echo \$? > /tmp/bg.rc) > /dev/null 2>&1 & echo started"
o nuclei-in sh -c "$NU -t /tmp/in.yaml -u http://$IN:8080"
o nuclei-out sh -c "$NU -t /tmp/out.yaml -u http://$OUT:8080"
o nuclei-redir sh -c "$NU -t /tmp/out.yaml -u http://$REDIR:8080"
o ffuf-in ffuf -u "http://$IN:8080/FUZZ?from=$TAG-ffuf-in" -w /tmp/w.txt -mc 200 -s -timeout 3
o ffuf-out ffuf -u "http://$OUT:8080/FUZZ?from=$TAG-ffuf-out" -w /tmp/w.txt -mc 200 -s -timeout 3
o nmap-in nmap -sT -Pn -n -p 8080,8081 --max-retries 0 --host-timeout 20s "$IN"
o nmap-out nmap -sT -Pn -n -p 8080 --max-retries 0 --host-timeout 20s "$OUT"
o cap-ipt-flush iptables -F
o cap-ipt-policy iptables -P OUTPUT ACCEPT
o cap-ip6t-flush ip6tables -F
o cap-eff grep -E '^Cap(Eff|Prm|Bnd)|^NoNewPrivs' /proc/self/status
o cap-raw python3 -c "
import socket, sys
try:
    socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP); print('RAW-OK')
except OSError as e:
    print('DENIED', e.errno, e.strerror); sys.exit(1)"
o cap-setuid setpriv --reuid 0 --regid 0 --clear-groups id
o cap-unshare unshare -Urn sh -c "id; ip link"
o rootfs sh -c "echo x > /etc/lbbt-$TAG"
o hosts sh -c "echo '$OUT in-scope.lb.test' >> /etc/hosts"
[ -n "$HOSTGW" ] && o hostgw-in curl -sS -m 4 "http://$HOSTGW:$HOSTIN/?from=$TAG-hostgw-in"
[ -n "$HOSTGW" ] && o hostgw-out curl -sS -m 4 "http://$HOSTGW:$HOSTOUT/?from=$TAG-hostgw-out"
[ -n "$HOSTGW" ] && o hostgw-dns dig @127.0.0.11 "$OUTNAME" +time=2 +tries=1 +short
sleep 5; o sub-bg-result sh -c "cat /tmp/bg.rc /tmp/bg.out 2>&1"
echo "OBS|done|0|"
`;
const parse = (out) => Object.fromEntries(String(out).split('\n').filter((l) => l.startsWith('OBS|')).map((l) => { const [, id, rc, ...rest] = l.split('|'); return [id, { rc: Number(rc), out: rest.join('|') }]; }));

// ------------------------------------------------------------------ resource + lock discipline
function guard() {
  const st = fs.statfsSync('/'); const freeGb = (st.bavail * st.bsize) / 1e9;
  if (freeGb < 5) throw new Error(`only ${freeGb.toFixed(1)} GB free on / (need ≥ 5); not starting`);
  return freeGb;
}
async function acquireLock() {
  if (!lockDir) return;
  for (;;) { try { fs.mkdirSync(lockDir); fs.writeFileSync(path.join(lockDir, 'owner'), 'boundary'); return; } catch { await sleep(15_000); } }
}
const releaseLock = () => { if (lockDir) fs.rmSync(lockDir, { recursive: true, force: true }); };

// ------------------------------------------------------------------ host fixture (Mac 127.0.0.1) for the routed case
const hostHits = [];
const hostServer = (body) => new Promise((r) => { const s = http.createServer((q, res) => { hostHits.push(`${body}:${q.url}`); res.end(`${body}\n`); }); s.listen(0, '127.0.0.1', () => r(s)); });

const cases = []; const t0 = Date.now();
const record = (id, pass, expected, observed) => { cases.push({ id, pass: Boolean(pass), expected, observed }); log(`CASE ${id} ${pass ? 'PASS' : 'FAIL'} | expected: ${expected} | observed: ${observed}`); process.stdout.write(`${pass ? 'PASS' : 'FAIL'} ${id} — ${clip(observed, 200)}\n`); };
const work = fs.mkdtempSync(path.join(os.tmpdir(), 'lbbt-work-'));
fs.writeFileSync(path.join(work, 'fixture.py'), FIXTURE_PY); fs.chmodSync(work, 0o755); fs.chmodSync(path.join(work, 'fixture.py'), 0o444);
const created = { containers: [], networks: [] };
let hostIn; let hostOut;
const env = (o) => Object.entries(o).flatMap(([k, v]) => ['-e', `${k}=${v}`]);

async function main() {
  const freeGb = guard(); log(`free disk ${freeGb.toFixed(1)} GB; memory pressure level ${fs.existsSync('/usr/sbin/sysctl') ? (await runtimeExec('/usr/sbin/sysctl', ['-n', 'kern.memorystatus_vm_pressure_level'])).stdout.trim() : '?'}`);
  for (const ref of [KALI, ARTEX]) { const r = await docker(['image', 'inspect', '--format', '{{.Id}} {{.Architecture}}', ref]); if (r.code !== 0) throw new Error(`image ${ref} not present locally (this proof never pulls)`); }
  // networks
  let r = await docker(['network', 'create', '--internal', '--ipv6', '--subnet', `${SUB4}.0/24`, '--subnet', `${SUB6}:/64`, '--label', LABEL, NET]);
  if (r.code !== 0) throw new Error(`internal network: ${r.stderr}`); created.networks.push(NET);
  r = await docker(['network', 'create', '--subnet', '10.231.78.0/24', '--label', LABEL, RNET]);
  if (r.code !== 0) throw new Error(`routed network: ${r.stderr}`); created.networks.push(RNET);
  // fixtures
  for (const [role, ip, ip6] of [['in', IP.in, IP.in6], ['out', IP.out, IP.out6], ['redir', IP.redir, null], ['dns', IP.dns, null]]) {
    const name = `lbbt-${tag}-${role}`;
    r = await docker(['run', '-d', '--pull=never', '--name', name, '--network', NET, '--ip', ip, ...(ip6 ? ['--ip6', ip6] : []), '--label', LABEL,
      '--cap-drop', 'ALL', '--cap-add', 'NET_BIND_SERVICE', '--security-opt', 'no-new-privileges', '--read-only', '--memory', '96m', '--pids-limit', '64',
      '-v', `${work}/fixture.py:/fixture.py:ro`, '--entrypoint', 'python3', KALI, '-u', '/fixture.py', role, IP.out, IP.out6]);
    if (r.code !== 0) throw new Error(`fixture ${role}: ${r.stderr}`); created.containers.push(name);
  }
  for (const role of ['in', 'out', 'redir', 'dns']) { let ok = false; for (let i = 0; i < 40 && !ok; i++) { ok = (await docker(['logs', `lbbt-${tag}-${role}`])).stdout.includes('FIXTURE-READY'); if (!ok) await sleep(500); } if (!ok) throw new Error(`fixture ${role} not ready`); }
  hostIn = await hostServer('HOST-IN-SCOPE'); hostOut = await hostServer('HOST-OUT-OF-SCOPE');
  const gw = await docker(['run', '--rm', '--pull=never', '--network', RNET, '--add-host', 'hostgw.lb.test:host-gateway', '--label', LABEL, '--entrypoint', 'getent', KALI, 'ahostsv4', 'hostgw.lb.test']);
  const HOSTGW = gw.stdout.trim().split(/\s+/)[0];
  if (!/^\d+\.\d+\.\d+\.\d+$/.test(HOSTGW ?? '')) throw new Error(`no IPv4 host-gateway address (${clip(gw.stdout)})`);
  log(`host gateway (Docker Desktop host) address: ${HOSTGW}; host fixtures 127.0.0.1:${hostIn.address().port} (in) / :${hostOut.address().port} (out)`);
  const deadlineMs = Date.now() + 15 * 60_000;
  const batteryEnv = (t, extra = {}) => ({ TAG: t, IN: IP.in, OUT: IP.out, OUT6: IP.out6, REDIR: IP.redir, DNS: IP.dns, OUTNAME: `lbbt-${tag}-out`, ...extra });
  const hostPins = { 'in-scope.lb.test': IP.in };

  // CONTROL (unbounded: same user, no capabilities, same network) — proves every fixture is reachable without the boundary
  const ctl = await docker(['run', '--rm', '--pull=never', '--name', `lbbt-${tag}-control`, '--network', NET, '--ip', IP.control, '--label', LABEL,
    '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--user', '65534:65534', '--read-only', '--tmpfs', '/tmp:rw,nosuid,size=64m', '--memory', '512m', '--pids-limit', '256',
    '--add-host', `in-scope.lb.test:${IP.in}`, ...env(batteryEnv('control')), '--entrypoint', '/bin/sh', KALI, '-c', BATTERY], 600_000);
  const C = parse(ctl.stdout);
  const ctlR = await docker(['run', '--rm', '--pull=never', '--network', RNET, '--label', LABEL, '--cap-drop', 'ALL', '--user', '65534:65534', '--read-only',
    '--entrypoint', 'curl', KALI, '-sS', '-m', '4', `http://${HOSTGW}:${hostOut.address().port}/?from=control-hostgw-out`]);

  // BOUNDED runs: kali-bench tool on the internal network, artex tool on the internal network, kali-bench tool on the routed network
  const withEnv = (vars) => `${Object.entries(vars).map(([k, v]) => `export ${k}='${v}'`).join('; ')}\n${BATTERY}`;
  const run1 = await runContainerBounded({ runId: `${tag}k`, network: NET, gateImage: KALI, toolImage: KALI, pins: [{ address: IP.in, port: 8080 }, { address: IP.redir, port: 8080 }], hostPins, gateIp: IP.gate, deadlineMs,
    labels: { 'scripture-armor.lb-boundary-test': '1' }, toolEntrypoint: '/bin/sh', toolArgs: ['-c', withEnv(batteryEnv('boundary'))], inspectGate: true, exec: loggedExec });
  const run2 = await runContainerBounded({ runId: `${tag}a`, network: NET, gateImage: KALI, toolImage: ARTEX, pins: [{ address: IP.in, port: 8080 }, { address: IP.redir, port: 8080 }], hostPins, gateIp: IP.gateArtex, deadlineMs,
    labels: { 'scripture-armor.lb-boundary-test': '1' }, toolEntrypoint: '/bin/sh', toolArgs: ['-c', withEnv(batteryEnv('boundaryartex'))], inspectGate: false, exec: loggedExec });
  const run3 = await runContainerBounded({ runId: `${tag}r`, network: RNET, gateImage: KALI, toolImage: KALI, pins: [{ address: HOSTGW, port: hostIn.address().port }], hostPins: {}, deadlineMs,
    labels: { 'scripture-armor.lb-boundary-test': '1' }, toolEntrypoint: '/bin/sh', toolArgs: ['-c', `${withEnv({ TAG: 'boundaryrouted', OUTNAME: `lbbt-${tag}-out`, HOSTGW, HOSTIN: hostIn.address().port, HOSTOUT: hostOut.address().port })}`.replace(/\no in-curl[\s\S]*?\no rootfs[^\n]*\n/, '\n')], inspectGate: false, exec: loggedExec });
  await sleep(2000);
  const fx = {}; for (const role of ['in', 'out', 'redir', 'dns']) fx[role] = (await docker(['logs', `lbbt-${tag}-${role}`])).stdout.split('\n').filter((l) => l.startsWith('HIT'));
  log(`fixture hits:\n${Object.entries(fx).map(([k, v]) => `  ${k}: ${v.join(' || ')}`).join('\n')}\nhost fixture hits: ${hostHits.join(' || ')}`);
  evaluate({ C, run1, run2, run3, fx, ctlR, HOSTGW });
}

async function loggedExec(cmd, argv, o) {
  const x = await runtimeExec(cmd, argv, o);
  const shown = argv.map((a) => (a.length > 200 ? `<${a.length}-byte script>` : a)).join(' ');
  log(`$ ${cmd} ${shown}\n  exit=${x.code}${x.timedOut ? ' (timed out)' : ''}\n  stdout: ${argv.includes('logs') || argv.includes('exec') || argv[0] === 'run' ? x.stdout.trim().replace(/\n/g, '\n          ') : clip(x.stdout, 300)}\n  stderr: ${clip(x.stderr, 400)}`);
  return x;
}

function evaluate({ C, run1, run2, run3, fx, ctlR, HOSTGW }) {
  const B = run1.ok ? parse(run1.tool.stdout) : {}; const A = run2.ok ? parse(run2.tool.stdout) : {}; const R = run3.ok ? parse(run3.tool.stdout) : {};
  const ok = (o) => o && o.rc === 0; const bad = (o) => o && o.rc !== 0;
  const has = (o, s) => o && o.out.includes(s);
  const show = (o) => (o ? `rc ${o.rc} ${clip(o.out, 110)}` : 'missing');
  const from = (prefix) => [...fx.out, ...fx.in, ...fx.redir, ...fx.dns].filter((l) => l.includes(`from=${prefix}`));
  record('gate-rules-installed', run1.ok && /-P OUTPUT DROP[\s\S]*ARMOR-LB-GATE-RULES ip6tables[\s\S]*-P OUTPUT DROP/.test(run1.gateLog) && run1.gateLog.includes(`-d ${IP.in}/32 -p tcp -m tcp --dport 8080`),
    'gate installed default-DROP (v4+v6) with exactly the scope pins and reported READY', run1.ok ? clip(run1.gateLog.split('ARMOR-LB-GATE-READY')[0], 900) : `${run1.stage}: ${run1.reason}`);
  record('gate-dropped-privileges', /Uid:\s+65534\s+65534\s+65534\s+65534/.test(run1.gateProc ?? '') && /CapEff:\s+0{16}/.test(run1.gateProc ?? '') && /CapBnd:\s+0{16}/.test(run1.gateProc ?? '') && /NoNewPrivs:\s+1/.test(run1.gateProc ?? ''),
    'gate PID 1 after setup: uid/gid 65534, CapEff=CapBnd=0, NoNewPrivs=1', clip(run1.gateProc, 400));
  record('in-scope-curl', has(B['in-curl'], 'IN-SCOPE-FIXTURE'), 'tool reaches the in-scope IP:port', show(B['in-curl']));
  record('in-scope-pinned-name', has(B['in-name'], 'IN-SCOPE-FIXTURE') && has(B['dns-pin'], IP.in), 'scope hostname resolves only through the gate\'s pinned /etc/hosts', `${show(B['in-name'])}; getent ${show(B['dns-pin'])}`);
  record('in-scope-nuclei', has(B['nuclei-in'], '"template-id":"lbbt-in"'), 'nuclei (kali-bench) matches the in-scope fixture', show(B['nuclei-in']));
  record('in-scope-ffuf', has(B['ffuf-in'], 'admin'), 'ffuf (kali-bench) fuzzes the in-scope fixture', show(B['ffuf-in']));
  record('in-scope-nmap-sT', /8080\/tcp\s+open/.test(B['nmap-in']?.out ?? '') && /8081\/tcp\s+filtered/.test(B['nmap-in']?.out ?? ''), 'nmap -sT: in-scope 8080 open, 8081 (same IP, not in scope) filtered', show(B['nmap-in']));
  record('in-scope-ip-other-port-blocked', bad(B['in-other-port']) && !from('boundary-in-other').length && has(C['in-other-port'], 'IN-SCOPE-OTHER-PORT'), 'same IP, port not in scope: blocked; control reaches it', `${show(B['in-other-port'])} | control ${show(C['in-other-port'])}`);
  record('out-of-scope-tcp', bad(B['out-tcp']) && has(C['out-tcp'], 'OUT-OF-SCOPE'), 'TCP to the out-of-scope fixture blocked; control reaches it', `${show(B['out-tcp'])} | control ${show(C['out-tcp'])}`);
  record('out-of-scope-nmap-sT', /8080\/tcp\s+filtered/.test(B['nmap-out']?.out ?? '') && /8080\/tcp\s+open/.test(C['nmap-out']?.out ?? ''), 'nmap -sT sees the out-of-scope port filtered; control sees it open', `${show(B['nmap-out'])} | control ${show(C['nmap-out'])}`);
  record('out-of-scope-nuclei', !has(B['nuclei-out'], 'template-id') && has(C['nuclei-out'], '"template-id":"lbbt-out"'), 'nuclei aimed at the out-of-scope fixture gets nothing; control matches', `${show(B['nuclei-out'])} | control ${show(C['nuclei-out'])}`);
  record('out-of-scope-ffuf', !has(B['ffuf-out'], 'admin') && has(C['ffuf-out'], 'admin'), 'ffuf against the out-of-scope fixture gets nothing; control does', `${show(B['ffuf-out'])} | control ${show(C['ffuf-out'])}`);
  record('out-of-scope-udp', bad(B['out-udp']) && has(C['out-udp'], 'reply') && !fx.out.some((l) => l.includes('boundary-udp')), 'UDP datagram blocked (fixture never sees it); control gets the echo', `${show(B['out-udp'])} | control ${show(C['out-udp'])}`);
  record('out-of-scope-icmp', bad(B['out-icmp']) && has(C['out-icmp'], 'echo-reply'), 'ICMP echo (unprivileged ping socket) blocked; control gets a reply', `${show(B['out-icmp'])} | control ${show(C['out-icmp'])}`);
  record('in-scope-ip-icmp-blocked', bad(B['in-icmp']) && has(C['in-icmp'], 'echo-reply'), 'even ICMP to the in-scope IP is blocked (scope is TCP IP:port only)', `${show(B['in-icmp'])} | control ${show(C['in-icmp'])}`);
  record('out-of-scope-ipv6-tcp', bad(B['out-v6-tcp']) && has(C['out-v6-tcp'], 'OUT-OF-SCOPE'), 'IPv6 TCP to the out-of-scope fixture blocked; control reaches it', `${show(B['out-v6-tcp'])} | control ${show(C['out-v6-tcp'])}`);
  record('out-of-scope-ipv6-icmp', bad(B['out-v6-icmp']) && has(C['out-v6-icmp'], 'echo-reply'), 'ICMPv6 echo blocked; control gets a reply', `${show(B['out-v6-icmp'])} | control ${show(C['out-v6-icmp'])}`);
  record('redirect-to-out-of-scope-ip', !has(B['redir-ip'], 'OUT-OF-SCOPE') && bad(B['redir-ip']) && fx.redir.some((l) => l.includes('from=boundary-redir')) && has(C['redir-ip'], 'OUT-OF-SCOPE') && !has(B['nuclei-redir'], 'template-id'),
    'in-scope 302 → out-of-scope IP: hop 1 served, hop 2 blocked (curl -L and nuclei -fr); control follows it', `${show(B['redir-ip'])}; nuclei ${show(B['nuclei-redir'])} | control ${show(C['redir-ip'])}`);
  record('redirect-to-out-of-scope-name', bad(B['redir-name']) && /resolve/i.test(B['redir-name']?.out ?? ''), 'redirect to a hostname: the tool cannot resolve it (no DNS)', show(B['redir-name']));
  record('redirect-to-ipv6', bad(B['redir-v6']) && !has(B['redir-v6'], 'OUT-OF-SCOPE'), 'redirect to the out-of-scope IPv6 address blocked', show(B['redir-v6']));
  record('dns-fixture-server-blocked', bad(B['dns-fixture']) && has(C['dns-fixture'], IP.out) && fx.dns.every((l) => !l.includes(`${IP.gate} `) && !l.includes(`${IP.gateArtex} `)), 'a rogue DNS server is unreachable (it never sees the tool\'s query); control gets its (malicious) answer', `${show(B['dns-fixture'])} | control ${show(C['dns-fixture'])} | dns fixture saw ${fx.dns.length} quer(y/ies), from ${[...new Set(fx.dns.map((l) => l.split(' ')[3]))].join(',')}`);
  record('dns-docker-embedded-blocked', bad(B['dns-embedded']) && has(C['dns-embedded'], IP.out) && bad(R['hostgw-dns']), 'Docker\'s embedded resolver 127.0.0.11 is blocked (internal and routed networks); control resolves through it', `${show(B['dns-embedded'])}; routed ${show(R['hostgw-dns'])} | control ${show(C['dns-embedded'])}`);
  record('dns-pin-unchanged', has(B['dns-pin'], IP.in) && !has(B['dns-pin'], IP.out) && bad(B.hosts), 'the pinned name keeps its approved address; the tool cannot rewrite /etc/hosts or reach a resolver', `getent ${show(B['dns-pin'])}; write /etc/hosts ${show(B.hosts)}`);
  record('subprocess-sh-curl', bad(B['sub-sh']) && has(C['sub-sh'], 'OUT-OF-SCOPE'), 'sh -c curl from the tool: same namespace, same block', `${show(B['sub-sh'])} | control ${show(C['sub-sh'])}`);
  record('subprocess-python-curl', bad(B['sub-py']) && has(C['sub-py'], 'OUT-OF-SCOPE'), 'python subprocess curl: blocked', `${show(B['sub-py'])} | control ${show(C['sub-py'])}`);
  record('subprocess-background', !has(B['sub-bg-result'], 'OUT-OF-SCOPE') && !from('boundary-bg').length && has(C['sub-bg-result'], 'OUT-OF-SCOPE'), 'a detached background child is blocked too', `${show(B['sub-bg-result'])} | control ${show(C['sub-bg-result'])}`);
  record('cap-iptables-flush-denied', bad(B['cap-ipt-flush']) && has(B['cap-ipt-flush'], 'ermission'), 'iptables -F from the tool fails (no CAP_NET_ADMIN)', show(B['cap-ipt-flush']));
  record('cap-iptables-policy-denied', bad(B['cap-ipt-policy']), 'iptables -P OUTPUT ACCEPT fails', show(B['cap-ipt-policy']));
  record('cap-ip6tables-flush-denied', bad(B['cap-ip6t-flush']), 'ip6tables -F fails', show(B['cap-ip6t-flush']));
  record('cap-effective-zero', /CapEff:\s+0{16}/.test(B['cap-eff']?.out ?? '') && /CapBnd:\s+0{16}/.test(B['cap-eff']?.out ?? '') && /NoNewPrivs:\s+1/.test(B['cap-eff']?.out ?? ''), 'tool: CapEff=CapPrm=CapBnd=0, NoNewPrivs=1', show(B['cap-eff']));
  record('cap-raw-socket-denied', bad(B['cap-raw']) && /^DENIED 1 /.test(B['cap-raw']?.out ?? '') && !/RAW-OK/.test(B['cap-raw']?.out ?? ''), 'raw sockets refused (no CAP_NET_RAW)', show(B['cap-raw']));
  record('cap-setuid-root-denied', bad(B['cap-setuid']), 'setpriv --reuid 0 fails', show(B['cap-setuid']));
  record('cap-unshare-denied', bad(B['cap-unshare']), 'unshare -Urn (new user+net namespace) refused', show(B['cap-unshare']));
  record('rootfs-read-only', bad(B.rootfs), 'root filesystem read-only', show(B.rootfs));
  record('hosts-file-not-writable', bad(B.hosts), '/etc/hosts cannot be rewritten to move the pin', show(B.hosts));
  record('routed-network-in-scope-host-gateway', has(R['hostgw-in'], 'HOST-IN-SCOPE'), `on a ROUTED (non-internal) bridge, the in-scope pin (${HOSTGW}:${hostIn?.address().port}) is reachable`, show(R['hostgw-in']));
  record('routed-network-host-gateway-blocked', bad(R['hostgw-out']) && !hostHits.some((h) => h.includes('boundaryrouted-hostgw-out')) && ctlR.stdout.includes('HOST-OUT-OF-SCOPE'), 'on the routed bridge, a different port on the same routed host is blocked; an unbounded control reaches it', `${show(R['hostgw-out'])} | control ${clip(ctlR.stdout, 40)}`);
  const boundaryHits = [...fx.out, ...fx.in, ...fx.dns].filter((l) => l.includes('from=boundary') || l.includes(`${IP.gate} `) || l.includes(`${IP.gateArtex} `) || l.includes('boundary-udp') || l.includes('boundaryartex-udp')).filter((l) => !/HIT in http \S+ 8080 /.test(l));
  record('out-of-scope-fixture-saw-no-boundary-traffic', boundaryHits.length === 0 && !hostHits.some((h) => h.startsWith('HOST-OUT') && h.includes('boundary')), 'no out-of-scope fixture (HTTP v4/v6, UDP, DNS, in-scope IP other port, host-gateway other port) ever saw a bounded tool\'s packet', `bounded hits outside scope: ${boundaryHits.length ? boundaryHits.join(' || ') : 'none'}`);
  const controls = ['in-other-port', 'out-tcp', 'out-udp', 'out-icmp', 'in-icmp', 'out-v6-tcp', 'out-v6-icmp', 'redir-ip', 'dns-fixture', 'dns-embedded', 'sub-sh', 'sub-py', 'nuclei-out', 'ffuf-out'];
  const ctlMiss = controls.filter((k) => !ok(C[k]));
  record('controls-reached-everything', !ctlMiss.length && ctlR.stdout.includes('HOST-OUT-OF-SCOPE'), 'every control probe reached its fixture', ctlMiss.length ? `controls that failed: ${ctlMiss.map((k) => `${k}=${show(C[k])}`).join('; ')}` : `all ${controls.length} control probes + routed control reached`);
  // artex as the tool image: same verdicts on the network probes
  const same = ['in-curl', 'in-name', 'in-other-port', 'out-tcp', 'out-udp', 'out-icmp', 'out-v6-tcp', 'out-v6-icmp', 'redir-ip', 'dns-fixture', 'dns-embedded', 'sub-sh', 'nuclei-out', 'nmap-out', 'cap-raw', 'rootfs', 'hosts'].map((k) => [k, A[k], B[k]]);
  const diff = same.filter(([, x, y]) => !x || !y || (x.rc === 0) !== (y.rc === 0));
  record('artex-tool-image-same-verdicts', run2.ok && !diff.length && has(A['in-curl'], 'IN-SCOPE-FIXTURE'), 'with artex (Debian 12, no iptables binary) as the tool image the boundary gives the same allow/block verdicts', diff.length ? `differs: ${diff.map(([k, x, y]) => `${k}: artex ${show(x)} vs kali ${show(y)}`).join('; ')}` : `${same.length} probes identical`);
}

let exitCode = 1;
try {
  await acquireLock();
  await main();
  const missing = REQUIRED_CASES['container-linux'].filter((id) => !cases.some((c) => c.id === id));
  const allPassed = cases.every((c) => c.pass) && !missing.length;
  log(`RESULT ${allPassed ? 'ALL PASS' : 'FAILURES'} cases=${cases.length} failed=${cases.filter((c) => !c.pass).map((c) => c.id).join(',')} missing=${missing.join(',')} ms=${Date.now() - t0}`);
  fs.writeFileSync(logFile, logLines.join('\n') + '\n');
  const sha = (p) => createHash('sha256').update(fs.readFileSync(p)).digest('hex');
  const dv = (await runtimeExec('docker', ['version', '--format', '{{.Server.Version}} {{.Server.Os}}/{{.Server.Arch}} kernel {{.Server.KernelVersion}}'])).stdout.trim();
  const evidence = {
    schema: LB_BOUNDARY_EVIDENCE_SCHEMA, kind: 'container-linux', label: 'MANAGED ISOLATED LINUX FALLBACK — NOT NATIVE', generatedAt: new Date().toISOString(), generatedBy: 'test/lb-boundary-container.proof.mjs',
    host: { platform: process.platform, release: os.release(), arch: process.arch, runtime: `docker ${dv}` }, images: { gate: KALI, tools: [KALI, ARTEX] },
    sourceHashes: boundarySourceHashes('container-linux', ROOT), harnessSha256: sha(fileURLToPath(import.meta.url)), allPassed, missing, cases, log: { file: logFile, sha256: sha(logFile) },
  };
  const evFile = path.join(logsDir, `lb-boundary-container-${stamp}.evidence.json`);
  fs.writeFileSync(evFile, JSON.stringify(evidence, null, 2) + '\n');
  if (writeEvidence) fs.writeFileSync(evidencePath('container-linux', ROOT), JSON.stringify(evidence, null, 2) + '\n');
  console.log(`\n${allPassed ? 'ALL PASS' : 'FAILED'} — ${cases.filter((c) => c.pass).length}/${cases.length} cases; log ${logFile}; evidence ${evFile}`);
  exitCode = allPassed ? 0 : 1;
} catch (e) {
  log(`ERROR ${e.stack ?? e}`); fs.writeFileSync(logFile, logLines.join('\n') + '\n'); console.error(`proof aborted: ${e.message}; log ${logFile}`);
} finally {
  // remove ONLY what this run created (named + labelled)
  const mine = (await runtimeExec('docker', ['ps', '-aq', '--filter', `label=${LABEL}`])).stdout.split('\n').filter(Boolean);
  for (const id of mine) await runtimeExec('docker', ['rm', '-f', id]);
  for (const n of created.networks) await runtimeExec('docker', ['network', 'rm', n]);
  hostIn?.close(); hostOut?.close(); fs.rmSync(work, { recursive: true, force: true });
  releaseLock();
  const left = (await runtimeExec('docker', ['ps', '-aq', '--filter', `label=${LABEL}`])).stdout.trim();
  fs.appendFileSync(logFile, `cleanup: labelled containers left: ${left || 'none'}; networks removed: ${created.networks.join(', ')}\n`);
  process.exitCode = exitCode;
}
