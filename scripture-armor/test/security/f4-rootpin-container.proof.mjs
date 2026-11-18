#!/usr/bin/env node
// F-4 / C2, decision D1(b): PROOF that a ROOT-OWNED vault pin closes the same-user restart-and-forge and downgrade
// attacks — in a disposable Linux container, because proving it needs a real root-owned directory and a root-owned
// install, and this Mac must never run sudo.
//
//   node test/security/f4-rootpin-container.proof.mjs <evidence-dir>
//
// Setup (root, in the container): the code is copied to /opt/sa/scripture-armor, chown -R root:root, chmod -R go-w
// (root-owned, 755/644, read-only for everyone else); a non-root user `sa` (uid 4242) is created. The OWNER and the
// ATTACKER are both uid 4242. Admin steps (vault-pin-install) run as root, exactly the command the product prints.
// Phases (test/security/f4-rootpin-container-steps.mjs): owner-setup -> admin pin -> attacks -> recover-prepare ->
// admin re-pin (--replace) -> recover-verify -> c1-copy (honest limit) -> vault-e2e in the pinned configuration.
// The image is used only if already present locally (--pull=never); the container has no network.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const OUT = path.resolve(process.argv[2] || path.join(ROOT, 'test', 'security', 'report', 'f4-rootpin'));
const IMAGE = process.env.F4_PROOF_IMAGE || 'ronin-kali-bench:latest';
const NAME = `sa-f4rootpin-${crypto.randomBytes(4).toString('hex')}`;
const CODE = '/opt/sa/scripture-armor';
const HOMEDIR = '/home/sa';
const UID = '4242';
fs.mkdirSync(OUT, { recursive: true });
const logFile = path.join(OUT, 'container-proof.log');
fs.writeFileSync(logFile, `F-4 root-pin container proof ${new Date().toISOString()} image=${IMAGE} container=${NAME}\n`);
const log = (s) => { fs.appendFileSync(logFile, `${s}\n`); console.log(s); };
const results = [];
const check = (name, ok, detail = '', where = 'host') => { results.push({ check: name, ok: !!ok, detail, where }); log(`${ok ? 'PASS' : 'FAIL'}  [${where}] ${name}${detail ? ` — ${String(detail).slice(0, 300)}` : ''}`); };
const docker = (args, { input, timeout = 600000 } = {}) => {
  const r = spawnSync('docker', args, { encoding: 'utf8', input, timeout, maxBuffer: 64 << 20 });
  fs.appendFileSync(logFile, `$ docker ${args.join(' ').slice(0, 300)}\n  exit=${r.status}\n${(r.stdout || '').trim().split('\n').map((l) => `  | ${l}`).join('\n')}\n${(r.stderr || '').trim() ? `  stderr: ${r.stderr.trim().slice(0, 2000)}\n` : ''}`);
  return r;
};
const asRoot = (cmd) => docker(['exec', '-u', '0', NAME, 'sh', '-c', cmd]);
const asUser = (argv, env = {}) => docker(['exec', '-u', UID, '-e', `HOME=${HOMEDIR}`, '-w', HOMEDIR, ...Object.entries(env).flatMap(([k, v]) => ['-e', `${k}=${v}`]), NAME, ...argv]);
const lines = (s) => String(s).trim().split('\n').map((l) => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean);
const step = (phase) => {
  const r = asUser(['node', `${CODE}/test/security/f4-rootpin-container-steps.mjs`, phase, `${HOMEDIR}/state.json`]);
  const out = lines(r.stdout);
  for (const o of out) {
    if ('check' in o) check(o.check, o.ok, o.detail, `uid ${UID}`);
    else if ('limit' in o) { results.push({ limit: o.limit, measured: o.measured, detail: o.detail }); log(`LIMIT [uid ${UID}] ${o.limit}: ${o.measured ? 'MEASURED (attack succeeds, as documented)' : 'not reproduced'} — ${o.detail}`); }
  }
  if (r.status !== 0 && !out.some((o) => o.ok === false)) check(`phase ${phase} exited ${r.status}`, false, r.stderr.slice(-400), `uid ${UID}`);
  return Object.assign({}, ...out.filter((o) => o.data).map((o) => o.data));
};
const adminPin = (code, replace) => asRoot(`node ${CODE}/vaultd.mjs vault-pin-install --identity-dir ${HOMEDIR}/armor-id --expect ${code}${replace ? ` --replace ${replace}` : ''}`);

let exitCode = 1;
try {
  const img = docker(['image', 'inspect', '--format', '{{.Id}} {{.Architecture}}', IMAGE]);
  if (img.status !== 0) throw Error(`image ${IMAGE} is not present locally (this proof never pulls)`);
  log(`image ${IMAGE}: ${img.stdout.trim()}`);
  const run = docker(['run', '-d', '--pull=never', '--network', 'none', '--memory', '1g', '--name', NAME, '--label', 'sa-f4-rootpin-proof', '--entrypoint', 'sleep', IMAGE, 'infinity']);
  if (run.status !== 0) throw Error(`docker run failed: ${run.stderr}`);
  asRoot('mkdir -p /opt/sa');
  if (docker(['cp', ROOT, `${NAME}:${CODE}`]).status !== 0) throw Error('docker cp failed');
  // ROOT installs the code read-only
  const setup = asRoot(`set -e; chown -R root:root /opt/sa; chmod -R go-w /opt/sa; chmod 755 /opt/sa ${CODE}; rm -rf ${CODE}/test/security/report/f4-rootpin;
    useradd -m -u ${UID} -U -s /bin/sh sa; node --version; id sa;
    stat -c '%U:%G %a %n' /opt/sa ${CODE} ${CODE}/vaultd.mjs ${CODE}/vault ${CODE}/vault/root-pin.mjs ${CODE}/vault/vault.mjs "$(readlink -f "$(command -v node)")";
    echo "user-writable files under ${CODE}: $(find ${CODE} -perm /022 | wc -l); not root-owned: $(find ${CODE} ! -user root | wc -l)"`);
  check('setup (root): code installed root-owned and not group/other-writable; owner/attacker uid created', setup.status === 0 && /user-writable files under .*: 0; not root-owned: 0/.test(setup.stdout), setup.stdout.split('\n').slice(-3).join(' | '), 'root');
  log(setup.stdout);
  // owner creates identity + vault and signs the pin request; the admin installs the pin
  const s1 = step('owner-setup');
  const bad = adminPin('0000-0000-0000-0000');
  check('admin step refuses a code that is not the owner\'s request', bad.status !== 0 && /does not match the request code/.test(bad.stderr), bad.stderr.trim().slice(-160), 'root');
  const p1 = adminPin(s1.code);
  check('ADMIN PIN: sudo-equivalent vault-pin-install writes the root-owned pin', p1.status === 0 && /"ok":true/.test(p1.stdout), (p1.stdout + p1.stderr).trim().slice(-300), 'root');
  const ps = asRoot('stat -c "%U:%G %a %n" /etc/scripture-armor /etc/scripture-armor/pins /etc/scripture-armor/pins/* /etc/scripture-armor/pins/*/vault-pin.json');
  check('pin directory and file are root:root, 755 / 644', ps.status === 0 && !/ sa:|:sa /.test(ps.stdout) && /root:root 644 .*vault-pin\.json/.test(ps.stdout), ps.stdout.trim().replace(/\n/g, ' | '), 'root');
  step('attacks');
  const s4 = step('recover-prepare');
  const noRep = adminPin(s4.code);
  check('admin re-pin without --replace <old vault id> is refused', noRep.status !== 0 && /--replace/.test(noRep.stderr), noRep.stderr.trim().slice(-200), 'root');
  const p2 = adminPin(s4.code, s4.replace);
  check('ADMIN RE-PIN (recovery): vault-pin-install --replace <old> pins the owner\'s new vault (epoch 2)', p2.status === 0 && /"epoch":2/.test(p2.stdout), (p2.stdout + p2.stderr).trim().slice(-300), 'root');
  step('recover-verify');
  step('c1-copy');
  // vault-e2e: the library-level swap case against the ROOT-PINNED vault
  const e2e = asUser(['node', `${CODE}/test/security/vault-e2e.mjs`, `${HOMEDIR}/vault-e2e.json`], { VAULT_E2E_PINNED_VAULT: `${HOMEDIR}/armor-id/vault`, VAULT_E2E_PINNED_CHECKPOINT: `${HOMEDIR}/armor-id/vault-checkpoint/vault-checkpoint.json` });
  fs.writeFileSync(path.join(OUT, 'vault-e2e-pinned.txt'), `${e2e.stdout}\n${e2e.stderr}`);
  const cp = docker(['cp', `${NAME}:${HOMEDIR}/vault-e2e.json`, path.join(OUT, 'vault-e2e-pinned.json')]);
  const sum = /VAULT-E2E pass=(\d+) fail=(\d+)/.exec(e2e.stdout);
  const swap = e2e.stdout.split('\n').filter((l) => /VAULT SWAP|pinned configuration/.test(l));
  for (const l of swap) log(`  vault-e2e: ${l}`);
  check('vault-e2e (pinned configuration): the F-4 VAULT SWAP case PASSES, refused by the root pin', swap.some((l) => /^PASS\s+VAULT SWAP/.test(l)) && swap.some((l) => /^PASS\s+pinned configuration: the swap is refused BY THE ROOT PIN/.test(l)), swap.join(' || ').slice(0, 400), `uid ${UID}`);
  check('vault-e2e (pinned configuration): every check passes', e2e.status === 0 && sum && sum[2] === '0', sum ? `pass=${sum[1]} fail=${sum[2]}` : e2e.stderr.slice(-300), `uid ${UID}`);
  void cp;
  // C2 owner acts on Linux, as the non-root uid from the root-owned install (activation pends only if a cell substrate exists)
  const c2 = asUser(['node', '--test', '--test-reporter=spec', `${CODE}/test/security/c2-owner-acts.test.mjs`]);
  fs.writeFileSync(path.join(OUT, 'c2-owner-acts-container.txt'), `${c2.stdout}\n${c2.stderr}`);
  const c2n = (k) => Number((new RegExp(`ℹ ${k} (\\d+)`).exec(c2.stdout) || [])[1] ?? NaN);
  check('C2 owner acts (container, uid 4242): token-only / attacker-vault / replay refused, owner works', c2.status === 0 && c2n('fail') === 0, `pass=${c2n('pass')} fail=${c2n('fail')} skipped=${c2n('skipped')}`, `uid ${UID}`);
  exitCode = results.some((r) => r.ok === false) ? 1 : 0;
} catch (e) {
  check('proof harness', false, e.message);
} finally {
  docker(['rm', '-f', NAME]);
}
const pass = results.filter((r) => r.ok === true).length, fail = results.filter((r) => r.ok === false).length;
const limits = results.filter((r) => 'limit' in r);
const summary = { proof: 'F-4 D1(b) root-owned pin, Linux container', image: IMAGE, container: NAME, at: new Date().toISOString(), pass, fail, limits, results };
fs.writeFileSync(path.join(OUT, 'container-proof.json'), JSON.stringify(summary, null, 2));
log(`F4-ROOTPIN-CONTAINER pass=${pass} fail=${fail} limits_measured=${limits.filter((l) => l.measured).length} evidence=${OUT}`);
process.exit(exitCode);
