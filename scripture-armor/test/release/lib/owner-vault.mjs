// TEST-ONLY. Every OWNER act of the release gate — vault create, vaultd start/stop, vault-bind, approve, dock
// profile authorization — lives in this ONE module, and each act is performed the way an owner performs it:
//   * vault create : `<bundled node> <app>/vaultd.mjs vault-create --passphrase-stdin` — the product's owner CLI:
//                    passphrase on stdin, the recovery words are shown ONCE on stdout, typed back on stdin, and only a
//                    matching re-entry commits (two-phase). The library path (vault-op.mjs 'create') remains only for
//                    the SIGKILL-at-operation-N crash matrix, which needs the crash hook inside the vault module.
//   * vaultd       : `<bundled node> <app>/vaultd.mjs serve` on the default socket of the identity store
//   * owner acts   : `<bundled node> <app>/vaultd.mjs vault-bind|approve … --passphrase-stdin` (passphrase on stdin)
// ADAPT HERE after the F-4 merge (Keychain pin helper; docks require a bound vault; owner acts need
// passphrase-backed owner signatures): change bind()/approve()/startDaemon() only — callers use these names.
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { runSync, runInteractive, startProcess, stopProcess, socketRpc, lastJson, jsonLines, sleep } from './harness.mjs';

const HERE = path.dirname(new URL(import.meta.url).pathname);
const VAULT_OP = path.join(HERE, 'vault-op.mjs');
const CRASH_HOOK = path.resolve(HERE, '..', '..', 'security', 'crash-hook.mjs');

export function ownerVault({ node, A, identityDir, env, stateFile }) {
  const ID = identityDir;
  const vdir = path.join(ID, 'vault');
  const cpFile = path.join(ID, 'vault-checkpoint', 'vault-checkpoint.json');
  const sock = path.join(ID, 'vaultd.sock');
  const ownerSock = path.join(ID, 'owner', 'vaultd.sock.owner');
  const tokenFile = `${ownerSock}.token`;
  const state = () => JSON.parse(fs.readFileSync(stateFile, 'utf8'));
  let daemon = null;

  /** One vault-op process against the bundle. opts.crashAt / opts.countFile inject a SIGKILL (test/security/crash-hook.mjs). */
  function op(name, extra = {}, { crashAt = 0, countFile = null, dir = vdir, cp = cpFile } = {}) {
    const pre = crashAt || countFile ? ['--import', CRASH_HOOK] : [];
    const e = { ...env, ...(crashAt ? { CRASH_AT: String(crashAt), CRASH_LOG: path.join(env.HOME, 'crash.log') } : {}), ...(countFile ? { CRASH_COUNT_FILE: countFile } : {}) };
    const r = runSync(node, [...pre, VAULT_OP, A, name, JSON.stringify({ dir, cp, state: stateFile, ...extra })], { env: e, timeout: 300000 });
    return { ...(lastJson(r.stdout) || { ok: false, error: `no-json: ${r.stderr.slice(0, 300)}` }), exit: r.code, signal: r.signal, ms: r.ms };
  }

  /** `vaultd.mjs <args> --identity-dir ID --passphrase-stdin`, passphrase on stdin (what an owner script does). */
  function vaultdCli(args, { passphrase = state().passphrase, withPassphrase = true, timeout = 120000 } = {}) {
    const r = runSync(node, [path.join(A, 'vaultd.mjs'), ...args, '--identity-dir', ID, ...(withPassphrase ? ['--passphrase-stdin'] : [])], { env, input: withPassphrase ? `${passphrase}\n` : '', timeout });
    return { ...r, json: lastJson(r.stdout) };
  }

  return {
    ID, vdir, cpFile, sock, ownerSock, tokenFile, op, vaultdCli,
    get daemon() { return daemon; },
    /**
     * Owner vault create through the PRODUCT CLI (vaultd.mjs vault-create). typedBack: 'exact' | 'one-word-wrong' |
     * 'decline' (stdin closed instead of typing the words back). The words are "written down" into the state file
     * (pendingWords) before they are typed back, and kept as `words` once the vault committed. The CLI creates
     * production-strength (interactive Argon2id) vaults only.
     */
    async create({ typedBack = 'exact', discardInterrupted = false, passphrase = state().passphrase } = {}) {
      const s = state();
      const save = () => fs.writeFileSync(stateFile, JSON.stringify(s), { mode: 0o600 });
      const r = await runInteractive(node, [path.join(A, 'vaultd.mjs'), 'vault-create', '--identity-dir', ID, '--passphrase-stdin', ...(discardInterrupted ? ['--discard-interrupted'] : [])], {
        env, timeout: 300000,
        answer: ({ index, words }) => {
          if (index === 0) return passphrase;
          if (index === 1 && words) {
            s.pendingWords = [...words]; save();
            if (typedBack === 'decline') return null;
            const typed = [...words]; if (typedBack === 'one-word-wrong') typed[5] = typed[5] === 'baba' ? 'babe' : 'baba';
            return typed.join(' ');
          }
          return null;
        },
      });
      const j = jsonLines(r.stdout).filter((m) => 'ok' in m).at(-1) ?? null; // the result line (not the words display)
      const ok = r.code === 0 && j?.ok === true && j?.created === true;
      if (ok) { s.words = r.words; delete s.pendingWords; save(); }
      const err = r.stderr.split('\n').reverse().find((l) => l.startsWith('error: ')) || null;
      return {
        ok, vaultId: j?.vault_id ?? null, kdfProfile: j?.kdf_profile ?? null, wordsConfirmed: j?.words_confirmed ?? false,
        wordCount: r.words ? r.words.length : 0, wordsShown: r.words ? r.words.length : 0, wordsShownTimes: r.wordsShownTimes,
        resultRepeatsWords: Boolean(r.words && JSON.stringify(j ?? {}).includes(r.words.slice(0, 2).join('","'))),
        passphraseEchoed: r.stdout.includes(passphrase) || r.stderr.includes(passphrase),
        code: ok ? null : (/^error: ([a-z0-9-]+)/.exec(err || '')?.[1] ?? null), error: ok ? null : (err || r.stderr.slice(-300)), exit: r.code, signal: r.signal, ms: r.ms, prompts: r.prompts,
      };
    },
    status: (extra = {}) => op('status', extra),
    signDockProfile: (name, profile) => op('sign-dock-profile', { name, profile }),
    token: () => fs.readFileSync(tokenFile, 'utf8').trim(),

    async startDaemon({ timeoutMs = 60000 } = {}) {
      const prev = fs.existsSync(tokenFile) ? fs.readFileSync(tokenFile, 'utf8').trim() : null;
      daemon = await startProcess(node, [path.join(A, 'vaultd.mjs'), 'serve', '--identity-dir', ID], {
        env, timeoutMs,
        ready: (o) => /listening/.test(o) && fs.existsSync(ownerSock) && fs.existsSync(tokenFile) && fs.readFileSync(tokenFile, 'utf8').trim() !== prev,
      });
      return daemon;
    },
    async stopDaemon(signal = 'SIGTERM') { const r = await stopProcess(daemon, signal); return r; },
    killDaemon() { daemon?.proc.kill('SIGKILL'); },

    bind: ({ approval = null, passphrase } = {}) => vaultdCli(['vault-bind', ...(approval ? ['--approval', approval] : [])], { passphrase }),
    bindOffline: ({ replace = null, passphrase } = {}) => vaultdCli(['vault-bind', '--offline', ...(replace ? ['--replace', replace] : [])], { passphrase }),
    approve: (id, { passphrase } = {}) => vaultdCli(['approve', '--id', id], { passphrase }),
    statusCli: () => vaultdCli(['status'], { withPassphrase: false }),
    pendingCli: () => vaultdCli(['pending'], { withPassphrase: false }),

    /** Dock open on the REQUESTER socket; resolves .pend at pending-approval/refusal and .final at session-open/refusal. */
    dockOpen(profile) {
      const c = net.connect(sock); let buf = ''; let pr, fr;
      const pend = new Promise((r) => { pr = r; }); const final = new Promise((r) => { fr = r; });
      c.on('connect', () => c.write(`${JSON.stringify({ cmd: 'dock-open', profile })}\n`));
      c.on('data', (d) => { buf += d; let i; while ((i = buf.indexOf('\n')) >= 0) { const l = buf.slice(0, i); buf = buf.slice(i + 1); if (!l.trim()) continue; const m = JSON.parse(l); if (m.state === 'pending-approval' || m.ok === false) pr(m); if (m.state === 'session-open' || m.ok === false) fr(m); } });
      c.on('close', () => { pr({ ok: false, error: 'closed' }); fr({ ok: false, error: 'closed' }); });
      c.on('error', () => {});
      return { conn: c, pend, final };
    },
    ownerRpc: (obj) => socketRpc(ownerSock, obj),
    requesterRpc: (obj, until, t) => socketRpc(sock, obj, until, t),
    sleep,
  };
}

