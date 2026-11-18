#!/usr/bin/env node
// Security review 2026-11-17: v5 vault end-to-end in a DISPOSABLE root with HOME/TMPDIR pointed at it.
// Software tier only. Synthetic passphrase / secret / recovery words. Nothing touches the real HOME,
// identity store or Keychain.
//   usage: node test/security/vault-e2e.mjs <evidence-json-out> [--interactive]
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawnSync, spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { createVault, openVault } from '../../vault/vault.mjs';
import { createFileCheckpoint } from '../../vault/checkpoint.mjs';
import { KDF_PROFILES } from '../../vault/primitives.mjs';
import { entropyToWords } from '../../vault/recovery-words.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const WORKER = path.join(HERE, 'vault-worker.mjs');
const HOOK = path.join(HERE, 'crash-hook.mjs');
const outFile = process.argv[2];
const INTERACTIVE = process.argv.includes('--interactive');
const ROOT = fs.mkdtempSync(path.join(os.tmpdir(), 'sec-vault-e2e-'));
const SECRET = `SYNTHETIC-TEST-SECRET-${crypto.randomBytes(10).toString('hex')}`;
const PASS = `synthetic passphrase ${crypto.randomBytes(4).toString('hex')} not real`;
const results = []; let pass = 0, fail = 0;
const check = (name, ok, detail = '') => { ok ? pass++ : fail++; results.push({ name, ok, detail }); console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? ` — ${detail}` : ''}`); };
const info = (name, detail) => { results.push({ name, info: true, detail }); console.log(`INFO  ${name} — ${detail}`); };
const env = (root) => ({ PATH: process.env.PATH, HOME: root, TMPDIR: root + '/', LANG: 'C' });

function newRoot(tag) {
  const r = path.join(ROOT, tag); fs.mkdirSync(r, { recursive: true, mode: 0o700 });
  fs.writeFileSync(path.join(r, 'state.json'), JSON.stringify({ passphrase: PASS, secret: SECRET }));
  return r;
}
function w(op, root, extra = {}, { crashAt = 0, kdf = 'test', countFile = null } = {}) {
  const args = [...(crashAt || countFile ? ['--import', HOOK] : []), WORKER, op, root, kdf, JSON.stringify(extra)];
  const e = { ...env(root), ...(crashAt ? { CRASH_AT: String(crashAt), CRASH_LOG: path.join(root, 'crash.log') } : {}), ...(countFile ? { CRASH_COUNT_FILE: countFile } : {}) };
  const r = spawnSync(process.execPath, args, { env: e, encoding: 'utf8', timeout: 120000 });
  let j = null; try { j = JSON.parse(r.stdout.trim().split('\n').at(-1)); } catch {}
  return { ...(j || { ok: false, error: `no-json: ${r.stderr.slice(0, 300)}` }), signal: r.signal, exitStatus: r.status };
}
const st = (root) => JSON.parse(fs.readFileSync(path.join(root, 'state.json'), 'utf8'));
const cpy = (a, b) => { fs.rmSync(b, { recursive: true, force: true }); fs.cpSync(a, b, { recursive: true }); };
const flipFile = (f, at = 40) => { const b = fs.readFileSync(f); b[Math.min(at, b.length - 2)] ^= 1; fs.writeFileSync(f, b); };
const firstFile = (d, re) => path.join(d, fs.readdirSync(d).find((f) => re.test(f)));

// ============================================================ 1. lifecycle across process restarts
{
  const R = newRoot('lifecycle');
  const kdf = INTERACTIVE ? 'interactive' : 'test';
  const c = w('create', R, {}, { kdf }); check(`create vault (${kdf} Argon2id) in a fresh process`, c.ok, `${c.ms} ms`);
  check('seal: add synthetic secret (fresh process, passphrase + add grant)', w('add', R).ok);
  const r1 = w('release', R); check('release after restart: fresh grant bound to entry/purpose/requester returns the secret', r1.ok, `${r1.ms} ms incl. unlock + grant (2 Argon2id runs)`);
  const s = w('status', R, { unlock: false });
  check('locked open (no passphrase) exposes metadata only: status/list of counts, no plaintext', s.ok && s.status.state === 'locked' && !JSON.stringify(s).includes(SECRET), `entries=${s.status?.entries} releases=${s.status?.releases}`);
  check('wrong passphrase refused', !w('release', R, { passphrase: 'wrong passphrase xyz 123' }).ok);
  check('recovery words unlock + release (no passphrase)', w('release', R, { words: st(R).words }).ok);
  const bad = entropyToWords(crypto.randomBytes(32));
  const wb = w('release', R, { words: bad }); check('valid-checksum but wrong recovery words refused', !wb.ok, wb.error);
  const wt = [...st(R).words]; wt[3] = wt[3] === 'baba' ? 'babe' : 'baba';
  const wtr = w('release', R, { words: wt }); check('mistyped recovery word refused (checksum or unlock failure)', !wtr.ok, wtr.error);
  // recovery onto a "new device": copy of the vault files, empty destination + new checkpoint
  const D = path.join(R, 'dev2'); fs.mkdirSync(D);
  const rec = w('recover', R, { sourceDir: path.join(R, 'vault'), dir: path.join(D, 'vault'), cp: path.join(D, 'cp.json'), newPassphrase: 'new synthetic passphrase 42' });
  check('recover on a new device from words (no network/receipt) re-anchors, rotates VK and issues new words', rec.ok && Array.isArray(rec.recoveryWords) && rec.recoveryWords.length === 24, JSON.stringify({ restored: rec.restoredGeneration, gen: rec.generation }));
  const relNew = w('release', R, { dir: path.join(D, 'vault'), cp: path.join(D, 'cp.json'), passphrase: 'new synthetic passphrase 42' });
  check('recovered vault releases the secret with the new passphrase', relNew.ok);
  check('recovered vault refuses the OLD words after the mandatory VK rotation', !w('release', R, { dir: path.join(D, 'vault'), cp: path.join(D, 'cp.json'), words: st(R).words }).ok);
  check('recovered vault refuses the old passphrase', !w('release', R, { dir: path.join(D, 'vault'), cp: path.join(D, 'cp.json') }).ok);
  const again = w('recover', R, { sourceDir: path.join(R, 'vault'), dir: path.join(D, 'vault'), cp: path.join(D, 'cp.json'), newPassphrase: 'new synthetic passphrase 42' });
  check('recovering the OLD generation over the recovered device checkpoint is refused (no re-anchor rollback)', !again.ok, again.error);
  info('LIMIT: old device', 'the ORIGINAL device vault still opens with the old passphrase/words: recovery cannot revoke copies elsewhere (no server, by design)');
  const old = w('release', R); info('old device after recovery elsewhere', `release ${old.ok ? 'still works' : 'fails'}`);
}

// ============================================================ 2. in-process authorization attacks
{
  const R = newRoot('authz'); const dir = path.join(R, 'vault'); const cp = createFileCheckpoint(path.join(R, 'cp.json'));
  let clock = Date.now(); const now = () => clock;
  createVault({ dir, checkpoint: cp, passphrase: PASS, kdf: KDF_PROFILES.test, now });
  const s = openVault({ dir, checkpoint: cp, now }).unlock({ passphrase: PASS });
  s.addEntry({ id: 'tok', secret: Buffer.from(SECRET), purposes: ['deploy'], grant: s.authorize({ action: 'add', entryId: 'tok', passphrase: PASS }) });
  const tryRel = (o) => { try { s.release({ id: 'tok', purpose: 'deploy', requester: 'tool-x', ...o }); return 'released'; } catch (e) { return e.code || e.message; } };
  check('release without a grant refused', tryRel({ grant: 'nope' }) === 'authorization-required');
  const gOther = s.authorize({ action: 'release', entryId: 'tok', purpose: 'deploy', requester: 'other-tool', passphrase: PASS });
  check('grant for another requester refused', tryRel({ grant: gOther }) === 'authorization-mismatch');
  const gPurp = s.authorize({ action: 'release', entryId: 'tok', purpose: 'exfil', requester: 'tool-x', passphrase: PASS });
  check('grant for another purpose refused (and purpose not allowed)', tryRel({ grant: gPurp }) === 'authorization-mismatch');
  const g = s.authorize({ action: 'release', entryId: 'tok', purpose: 'deploy', requester: 'tool-x', passphrase: PASS });
  check('valid single-use grant releases', tryRel({ grant: g }) === 'released');
  check('replayed (already used) grant refused', tryRel({ grant: g }) === 'authorization-required');
  const gx = s.authorize({ action: 'release', entryId: 'tok', purpose: 'deploy', requester: 'tool-x', ttlMs: 1000, passphrase: PASS });
  clock += 1001; check('expired grant refused', tryRel({ grant: gx }) === 'authorization-expired');
  let e1; try { s.authorize({ action: 'release', entryId: 'tok', purpose: 'deploy', requester: 'tool-x', passphrase: 'wrong-but-long-enough' }); } catch (e) { e1 = e.code; }
  check('grant with wrong passphrase refused', e1 === 'unlock-failed' || e1 === 'authorization-failed', e1);
  let e2; try { s.authorize({ action: 'release', entryId: 'tok', purpose: 'deploy', requester: 'tool-x', ttlMs: 10 * 60_000, passphrase: PASS }); } catch (e) { e2 = e.code; }
  check('grant TTL above the 120 s cap refused', e2 === 'authorization-invalid');
  const gAdd = s.authorize({ action: 'add', entryId: 'tok', passphrase: PASS });
  check('grant for another action (add) cannot release', tryRel({ grant: gAdd }) !== 'released');
  s.lock(); check('after lock(): release refused even with a fresh-looking call', tryRel({ grant: 'x' }) === 'locked');
  // grants are per session object: another process/session cannot use them
  const s2 = openVault({ dir, checkpoint: cp, now }).unlock({ passphrase: PASS });
  const g2 = s2.authorize({ action: 'release', entryId: 'tok', purpose: 'deploy', requester: 'tool-x', passphrase: PASS });
  const s3 = openVault({ dir, checkpoint: cp, now }).unlock({ passphrase: PASS });
  let e3; try { s3.release({ id: 'tok', purpose: 'deploy', requester: 'tool-x', grant: g2 }); } catch (e) { e3 = e.code; }
  check('grant from another session refused', e3 === 'authorization-required'); s2.lock(); s3.lock();
  info('LIMIT: requester identity', 'the requester string is caller-asserted; the vault cannot authenticate which process/app is asking (no code-signing check in the software tier)');
  // offline guessing cost of the software tier (wrap-1 is offline-guessable)
  const t0 = process.hrtime.bigint(); crypto.argon2Sync('argon2id', { message: Buffer.from('guess'), nonce: crypto.randomBytes(16), parallelism: 1, tagLength: 32, memory: KDF_PROFILES.interactive.memoryKiB, passes: KDF_PROFILES.interactive.passes });
  const ms = Number(process.hrtime.bigint() - t0) / 1e6;
  info('offline guessing cost (this Mac, 1 core, interactive params 256 MiB/t=3/p=1)', `${ms.toFixed(0)} ms per guess => ~${(86400000 / ms).toFixed(0)} guesses/day/core; a 12-char minimum passphrase is the only bound`);
}

// ============================================================ 3. tamper and rollback (files at rest)
{
  const R = newRoot('tamper');
  w('create', R); w('add', R);
  const V = path.join(R, 'vault'), CPF = path.join(R, 'checkpoint', 'cp.json'), BK = path.join(R, 'bk');
  cpy(V, path.join(BK, 'v1')); fs.copyFileSync(CPF, path.join(BK, 'cp1.json'));
  w('set-record', R, { n: 2 }); // newer generation
  cpy(V, path.join(BK, 'v2')); fs.copyFileSync(CPF, path.join(BK, 'cp2.json'));
  const reset = () => { cpy(path.join(BK, 'v2'), V); fs.copyFileSync(path.join(BK, 'cp2.json'), CPF); };
  const probe = () => { const s = w('status', R); return s.ok && s.unlock?.ok ? 'opens' : (s.error || s.unlock?.error || 'refused'); };
  check('baseline opens', probe() === 'opens');
  for (const [name, sub, re] of [['entry ciphertext', 'entries', /^synthetic-token/], ['wrap-1 file', 'wraps', /^wrap-1/], ['wrap-2 file', 'wraps', /^wrap-2/], ['owner-key entry', 'entries', /^_owner/]]) {
    reset(); flipFile(firstFile(path.join(V, sub), re), 120); const r = probe(); check(`tamper ${name} detected`, r !== 'opens', r);
  }
  reset(); { const mf = firstFile(path.join(V, 'manifests'), /\.json$/); const j = JSON.parse(fs.readFileSync(mf)); j.body.entries['synthetic-token'].purposes = ['deploy', 'exfil']; fs.writeFileSync(mf, JSON.stringify(j) + '\n'); const r = probe(); check('tamper manifest metadata (add a purpose) detected', r !== 'opens', r); }
  reset(); { const mf = firstFile(path.join(V, 'manifests'), /\.json$/); const j = JSON.parse(fs.readFileSync(mf)); j.mac = '0'.repeat(64); fs.writeFileSync(mf, JSON.stringify(j) + '\n'); const r = probe(); check('tamper manifest MAC detected', r !== 'opens', r); }
  reset(); { const lf = path.join(V, 'log', 'release.jsonl'); const lines = fs.readFileSync(lf, 'utf8').trim().split('\n'); fs.writeFileSync(lf, lines.slice(0, -1).join('\n') + '\n'); const r = probe(); check('release-log truncation detected', r !== 'opens', r); }
  reset(); { const lf = path.join(V, 'log', 'release.jsonl'); const l = fs.readFileSync(lf, 'utf8').replace('"add"', '"del"'); fs.writeFileSync(lf, l); const r = probe(); check('release-log record edit detected', r !== 'opens', r); }
  reset(); flipFile(CPF, 30); { const r = probe(); check('checkpoint file corruption is a hard error (never "fresh")', r !== 'opens' && !/absent/.test(r), r); }
  reset(); fs.rmSync(CPF); { const r = w('status', R); check('checkpoint deleted with vault files present: hard error', !r.ok && /checkpoint-missing/.test(r.error), r.error); }
  reset(); cpy(path.join(BK, 'v1'), V); { const r = probe(); check('ROLLBACK: older vault files restored alone (checkpoint kept) detected', /rollback/.test(r), r); }
  reset(); cpy(path.join(BK, 'v1'), V); fs.copyFileSync(path.join(BK, 'cp1.json'), CPF); { const r = probe(); check('ROLLBACK: older vault files + older checkpoint restored together is NOT detected (software tier, no hardware counter) — expected, documented', r === 'opens', r); }
  reset(); { // swap in an entirely different (attacker-made) vault + its checkpoint
    // The swap targets the vault under test. With VAULT_E2E_PINNED_VAULT (+ VAULT_E2E_PINNED_CHECKPOINT) the target is
    // a vault that an ADMIN has root-pinned (D1(b), vault/root-pin.mjs; set up by test/security/f4-rootpin-container.proof.mjs
    // in a Linux container); otherwise it is this run's own vault, which has no root pin, and the check FAILS on purpose:
    // nothing in the software tier stops a same-user writer there (F-4). The assertion is the same in both cases.
    const PV = process.env.VAULT_E2E_PINNED_VAULT || null, PCP = process.env.VAULT_E2E_PINNED_CHECKPOINT || null;
    const TV = PV || V, TCP = PV ? PCP : CPF;
    const sx = PV ? { dir: TV, cp: TCP } : {};
    if (PV) {
      const pre = w('status', R, { ...sx, unlock: false });
      check('pinned configuration active: the ROOT-PINNED vault opens LOCKED before the swap and reports rootPin=ok', pre.ok && pre.status?.state === 'locked' && pre.status?.rootPin === 'ok', pre.error || `rootPin=${pre.status?.rootPin}`);
      cpy(TV, path.join(BK, 'pinned-v')); fs.copyFileSync(TCP, path.join(BK, 'pinned-cp.json'));
    } else info('F-4 swap target', 'no root pin configured for this run (VAULT_E2E_PINNED_VAULT unset): the next check measures the unprotected software tier and is expected to FAIL');
    const A = path.join(R, 'attacker'); fs.mkdirSync(A); const acp = createFileCheckpoint(path.join(A, 'cp.json'));
    createVault({ dir: path.join(A, 'vault'), checkpoint: acp, passphrase: 'attacker passphrase 1234', kdf: KDF_PROFILES.test });
    const before = w('status', R, { ...sx, unlock: false }).ownerFp;
    cpy(path.join(A, 'vault'), TV); fs.copyFileSync(path.join(A, 'cp.json'), TCP);
    const s = w('status', R, sx);
    check('VAULT SWAP (same-user writer replaces vault + checkpoint): LOCKED open must not accept a different owner key set silently [F-4]', !(s.ok && s.status?.state === 'locked' && s.ownerFp !== before), `locked open ok=${s.ok}, ownerFp changed=${s.ownerFp !== before}, unlock with user passphrase: ${s.unlock?.ok ? 'ok' : s.unlock?.error}${s.ok ? '' : `, refused: ${s.error}`}`);
    if (PV) {
      check('pinned configuration: the swap is refused BY THE ROOT PIN (vault-pin-mismatch), not by some other error', !s.ok && /^vault-pin-mismatch/.test(s.error || ''), s.error);
      cpy(path.join(BK, 'pinned-v'), TV); fs.copyFileSync(path.join(BK, 'pinned-cp.json'), TCP); // leave the fixture as found
      const post = w('status', R, { ...sx, unlock: false });
      check('pinned configuration: the real vault opens again once restored', post.ok && post.status?.rootPin === 'ok', post.error);
    }
  }
  reset(); { // stray / unreferenced files are ignored, not trusted
    fs.writeFileSync(path.join(V, 'entries', 'evil-v1-0000.json'), '{"x":1}'); const s = w('status', R); check('unreferenced injected entry file ignored (warning), not trusted', s.ok && s.status.warnings.some((x) => /unreferenced/.test(x)));
  }
  reset(); { fs.rmSync(firstFile(path.join(V, 'entries'), /^synthetic-token/)); const r = probe(); check('referenced entry file deleted: detected', r !== 'opens', r); }
  reset(); { const lnk = path.join(V, 'manifests', fs.readdirSync(path.join(V, 'manifests'))[0]); const real = lnk + '.real'; fs.renameSync(lnk, real); fs.symlinkSync(real, lnk); const r = probe(); check('manifest replaced by a symlink refused', r !== 'opens', r); }
}

// ============================================================ 4. crash (SIGKILL) at every mutating fs op of each transition
const crashSummary = [];
for (const op of ['create', 'add', 'release', 'set-record', 'rotate-owner', 'rotate-vk', 'recover']) {
  const T = newRoot(`crash-count-${op}`);
  const prep = (root) => { if (op !== 'create') { w('create', root); if (op !== 'add') w('add', root); } if (op === 'recover') { cpy(path.join(root, 'vault'), path.join(root, 'src')); fs.rmSync(path.join(root, 'vault'), { recursive: true }); fs.rmSync(path.join(root, 'checkpoint'), { recursive: true }); } };
  const extraFor = (root) => (op === 'recover' ? { sourceDir: path.join(root, 'src'), newPassphrase: PASS } : op === 'set-record' ? { n: 7 } : {});
  prep(T); const cf = path.join(T, 'count'); w(op, T, extraFor(T), { countFile: cf });
  const N = Number(fs.readFileSync(cf, 'utf8'));
  const outcomes = {};
  for (let k = 1; k <= N; k++) {
    const R = newRoot(`crash-${op}-${k}`); prep(R);
    const r = w(op, R, extraFor(R), { crashAt: k });
    if (r.signal !== 'SIGKILL') { outcomes[`k${k}:not-killed`] = (outcomes[`k${k}:not-killed`] || 0) + 1; continue; }
    // after the crash: a fresh process must find a consistent vault (old or new generation), never a bricked one
    const s = w('status', R, op === 'rotate-vk' || op === 'recover' ? { unlock: false } : {});
    let verdict;
    if ((op === 'create' || op === 'recover') && s.ok && s.status.state === 'interrupted') {
      // F-8 fix: an interrupted create/recover is reported as such; ONE explicit action (discard = quarantine,
      // never delete) and a retry must give a working vault.
      const d = w('discard-interrupted', R); const again = w(op, R, extraFor(R)); const after = w('status', R, op === 'recover' ? { unlock: false } : {});
      verdict = d.ok && again.ok && after.ok && (after.unlock === null || after.unlock.ok) ? `interrupted -> explicit discard (quarantined to ${path.basename(d.quarantine || 'none')}) -> retry ok` : `STUCK-after-discard:${d.error || again.error || after.error || after.unlock?.error}`;
      if (verdict.startsWith('interrupted')) verdict = verdict.replace(/quarantined to [^)]*/, 'quarantined');
    } else if (op === 'create' && s.ok && s.status.state === 'absent') verdict = 'absent(ok)';
    else if (op === 'recover' && s.ok && s.status.state === 'absent') verdict = 'absent(ok: retry recovery)';
    else if (s.ok && (s.unlock === null || s.unlock.ok)) {
      if (op === 'add' && !s.unlock.entries.includes('synthetic-token')) verdict = 'consistent(pre-add generation; add never acknowledged)';
      else if (op !== 'create' && op !== 'recover' && op !== 'rotate-vk') { const rel = w('release', R); verdict = rel.ok ? 'consistent+releases' : `opens-but-release-fails:${rel.error}`; }
      else if (op === 'rotate-vk') { const a = w('release', R); const b = w('release', R, { words: st(R).words }); verdict = a.ok ? `consistent(passphrase ok, ${b.ok ? 'stored words ok' : 'stored words STALE (new words lost with the killed process)'})` : `passphrase-fails:${a.error}`; }
      else if (op === 'create') { const ww = w('status', R, { useWords: true }); verdict = ww.ok && ww.unlock?.ok ? 'consistent(stored words open it)' : `consistent-but-stored-words-STALE:${ww.unlock?.error || ww.error}`; }
      else verdict = 'consistent';
    } else if (/checkpoint-missing/.test(s.error || '') && (op === 'create' || op === 'recover')) verdict = `STUCK(fail-closed: half-written ${op === 'create' ? 'vault, words never shown' : 'destination'}; createVault/recoverVault refuse until the dir is deleted by hand)`;
    else verdict = `BROKEN:${s.error || s.unlock?.error}`;
    outcomes[verdict] = (outcomes[verdict] || 0) + 1;
    fs.rmSync(R, { recursive: true, force: true });
  }
  crashSummary.push({ op, mutatingOps: N, outcomes });
  const broken = Object.keys(outcomes).filter((k) => /BROKEN|STUCK|fails|STALE/.test(k));
  check(`crash matrix ${op}: SIGKILL before each of ${N} mutating fs ops leaves an openable, consistent vault`, broken.length === 0, JSON.stringify(outcomes));
}

// ============================================================ 5. concurrent writers (two processes, same vault)
{
  const trials = 12; const tally = {};
  for (let t = 0; t < trials; t++) {
    const R = newRoot(`conc-${t}`); w('create', R);
    const run = (id) => new Promise((res) => { const p = spawn(process.execPath, [WORKER, 'add', R, 'test', JSON.stringify({ id, secret: `${SECRET}-${id}` })], { env: env(R) }); let o = ''; p.stdout.on('data', (d) => { o += d; }); p.on('close', () => { try { res(JSON.parse(o.trim().split('\n').at(-1))); } catch { res({ ok: false, error: 'no-json' }); } }); });
    const rs = await Promise.all([run('a-tok'), run('b-tok')]);
    const s = w('status', R);
    let rec = '';
    if (!(s.ok && s.unlock?.ok)) { const D = path.join(R, 'dev2'); fs.mkdirSync(D); const rv = w('recover', R, { sourceDir: path.join(R, 'vault'), dir: path.join(D, 'vault'), cp: path.join(D, 'cp.json'), newPassphrase: PASS }); rec = ` | recovery-from-words: ${rv.ok ? 'ok' : (rv.error || '').split(':')[0]}`; }
    const k = `${rs.map((x) => (x.ok ? 'ok' : (x.code || x.error || '').split(':')[0])).join('+')} => ${s.ok && s.unlock?.ok ? `opens entries=[${s.unlock.entries}]` : `BROKEN:${(s.error || s.unlock?.error || '').split(':')[0]}`}${rec}`;
    tally[k] = (tally[k] || 0) + 1;
  }
  const bad = Object.keys(tally).filter((k) => /BROKEN/.test(k) || (/^ok\+ok/.test(k) && !/a-tok.*b-tok|b-tok.*a-tok/.test(k)));
  check('concurrent writers: two processes adding entries at once never brick the vault or silently lose an acknowledged write', bad.length === 0, JSON.stringify(tally));
}

// ============================================================ 6. plaintext residue
{
  const needles = [SECRET, Buffer.from(SECRET).toString('base64'), Buffer.from(SECRET).toString('hex'), PASS];
  const hits = [];
  const walk = (d) => { for (const f of fs.readdirSync(d, { withFileTypes: true })) { const p = path.join(d, f.name); if (f.isDirectory()) walk(p); else if (f.isFile() && f.name !== 'state.json') { const b = fs.readFileSync(p); for (const n of needles) if (b.includes(n)) hits.push(`${path.relative(ROOT, p)} contains ${n === PASS ? 'passphrase' : 'secret'}`); } } };
  walk(ROOT);
  check('plaintext residue: no synthetic secret/passphrase bytes (raw/base64/hex) in any vault file, temp file, crash leftover or log under the disposable root', hits.length === 0, hits.slice(0, 5).join('; '));
  const tmps = []; const walk2 = (d) => { for (const f of fs.readdirSync(d, { withFileTypes: true })) { const p = path.join(d, f.name); if (f.isDirectory()) walk2(p); else if (/\.tmp$/.test(f.name)) tmps.push(path.relative(ROOT, p)); } }; walk2(ROOT);
  info('crash leftovers', `${tmps.length} *.tmp files left by killed processes (ciphertext/metadata only; ignored by the loader)`);
  info('NOT VERIFIED', 'swap / hibernation image / core dumps / APFS snapshots / Time Machine / SSD remapping: not inspectable without root; Node strings + GC copies cannot be wiped (wipe() is best effort). No secure-deletion claim is made.');
}

const summary = { root: ROOT, interactive: INTERACTIVE, pass, fail, crashSummary, results, node: process.version, openssl: process.versions.openssl, at: new Date().toISOString() };
if (outFile) fs.writeFileSync(outFile, JSON.stringify(summary, null, 2));
console.log(`VAULT-E2E pass=${pass} fail=${fail} (root ${ROOT}; removed unless KEEP=1)`);
if (!process.env.KEEP) fs.rmSync(ROOT, { recursive: true, force: true });
process.exit(fail ? 1 : 0);
