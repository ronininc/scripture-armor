// Sudden card removal during an Armor librarian ingest, on a DISPOSABLE FAT32 image with the card-v2 layout and
// synthetic sources only (never a real card). Run from the Solomon worktree's tsx, like its own librarian tests:
//
//   SOLOMON_DIR=<solomon> KINGMAKER_LIB=<kingmaker>/lib CARD_E2E_OUT=<scratch dir> \
//   node --experimental-sqlite --no-warnings --import <tsx>/dist/esm/index.mjs <this file>
//
// For each kill point: start the librarian, start an ingest, wait for N records appended, `hdiutil detach -force`
// the card, then record: what the daemon reports, whether anything appeared at the (now plain) mount path on the
// internal disk, fsck_msdos -n on the re-attached raw device, the SQLite file state on the card (-wal / -journal),
// PRAGMA integrity_check on a COPY of the store, and whether a restarted librarian recovers and completes the ingest.
import { execFileSync, spawnSync } from 'node:child_process';
import { copyFileSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync, appendFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { DatabaseSync } from 'node:sqlite';

const SOL = process.env.SOLOMON_DIR!, KM = process.env.KINGMAKER_LIB!, OUT = process.env.CARD_E2E_OUT!;
if (!SOL || !KM || !OUT) throw new Error('set SOLOMON_DIR, KINGMAKER_LIB, CARD_E2E_OUT');
const REAL_CARD_UUID = '9B9B3CAB-C91C-319F-8C69-F91E9D6965BC';
const { request } = await import(pathToFileURL(join(SOL, 'server/src/librarian/client.ts')).href);
const { startDaemon } = await import(pathToFileURL(join(SOL, 'server/src/librarian/cli.ts')).href);
const km = await import(pathToFileURL(join(KM, 'external-storage.mjs')).href);
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const alive = (pid: number) => { try { process.kill(pid, 0); return true; } catch { return false; } };
const results = join(OUT, 'palace-removal.jsonl');
const rec = (o: Record<string, unknown>) => { appendFileSync(results, `${JSON.stringify({ at: new Date().toISOString(), ...o })}\n`); console.log(JSON.stringify(o)); };

const base = join(OUT, 'palace'); rmSync(base, { recursive: true, force: true });
const img = join(base, 'palace-card.dmg'), mnt = join(base, 'mnt'), mp = join(mnt, 'ARMORPAL'), state = join(base, 'state'), rt = join(base, 'rt'), home = join(base, 'home'), src = join(base, 'src');
for (const d of [mnt, state, home, src]) mkdirSync(d, { recursive: true });
const hd = (args: string[]) => execFileSync('hdiutil', args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
const isMp = () => { try { return statSync(mp).dev !== statSync(mnt).dev; } catch { return false; } };
let dev = '';
const attach = () => {
  mkdirSync(mp, { recursive: true });
  const o = hd(['attach', '-nobrowse', '-mountpoint', mp, img]); dev = (o.match(/^(\/dev\/disk\d+)\s/m) ?? [])[1] ?? '';
  const v = km.discoverMac({ extraMounts: [mp] }).find((x: any) => x.mountPoint === mp);
  if (!v || v.bus !== 'Disk Image' || v.stableId?.value === REAL_CARD_UUID) throw new Error('refusing: not our disposable image');
  return v;
};
const fsck = () => { // raw device, read-only check; the card must not be mounted
  const o = hd(['attach', '-nomount', img]); const d = (o.match(/^(\/dev\/disk\d+)s1\s/m) ?? [])[1];
  const r = spawnSync('/sbin/fsck_msdos', ['-n', `/dev/r${d!.slice(5)}s1`], { encoding: 'utf8' });
  hd(['detach', d!]);
  return { exit: r.status, out: `${r.stdout}${r.stderr}`.trim().split('\n').filter((l) => !/^\*\* (Phase|\/dev)/.test(l)).join(' | ') };
};
const tree = (dir: string) => { const out: string[] = []; const walk = (d: string, r: string) => { let es: any[] = []; try { es = readdirSync(d, { withFileTypes: true }); } catch { return; } for (const e of es) { out.push(`${r}/${e.name}`); if (e.isDirectory()) walk(join(d, e.name), `${r}/${e.name}`); } }; walk(dir, ''); return out; };

// synthetic sources: 60 bulk files
for (let i = 0; i < 60; i++) { mkdirSync(join(src, 'bulk'), { recursive: true }); writeFileSync(join(src, 'bulk', `B${String(i).padStart(2, '0')}.md`), `# Bulk ${i}\n\nsyntheticword${i} ${Array.from({ length: 4 }, (_, k) => `Paragraph ${k}: synthetic Armor note about vault sealing and firewall egress. ${'Filler sentence. '.repeat(10)}`).join('\n\n')}\n`); }
const manifest = join(base, 'sources.json');
writeFileSync(manifest, JSON.stringify({ schema: 'scripture-armor.librarian-sources/1', roots: [{ id: 'bulk', root: join(src, 'bulk'), include: ['*.md'] }] }, null, 2));

hd(['create', '-quiet', '-size', '96m', '-fs', 'MS-DOS FAT32', '-volname', 'ARMORPAL', img]);
const v = attach();
const approved = km.approveDrive({ state, volume: v, roles: ['armor-palace'], confirm: true });
mkdirSync(join(mp, 'ScriptureArmor', 'portable'), { recursive: true }); // the card-v2 layout beside the Kingmaker palace
const palace = join(approved.root, 'armor-palace'), db = join(palace, 'sqlite', 'solomon.db');
rec({ step: 'layout', palace: palace.slice(mp.length), cardV2: '/ScriptureArmor/portable' });

const env = { ...process.env, HOME: home, ARMOR_LIBRARIAN_TEST_HOOKS: '1' };
let pid = 0;
const start = async (extra: string[] = []) => {
  const s = await startDaemon({ runtimeDir: rt, env, maxOldSpaceMb: 192, daemonArgs: ['--state', state, '--kingmaker-lib', KM, '--manifest', manifest, '--extra-mount', mp, '--nice', '5', ...extra] });
  pid = Number(readFileSync(join(rt, 'librarian.pid'), 'utf8')); return s.status;
};
const req = (cmd: string, args: Record<string, unknown> = {}) => request(rt, cmd, args);
const stop = async () => { if (pid && alive(pid)) { process.kill(pid, 'SIGTERM'); for (let i = 0; i < 200 && alive(pid); i++) await sleep(100); if (alive(pid)) process.kill(pid, 'SIGKILL'); } pid = 0; };
const appended = () => { try { return (readFileSync(join(rt, 'daemon.log'), 'utf8').match(/"Record appended"/g) ?? []).length; } catch { return 0; } };
const integrity = () => {
  const copy = join(base, 'dbcopy'); rmSync(copy, { recursive: true, force: true }); mkdirSync(copy);
  const side = ['', '-wal', '-journal', '-shm'].filter((s) => existsSync(db + s));
  for (const s of side) copyFileSync(db + s, join(copy, `solomon.db${s}`));
  if (!side.includes('')) return { onCard: side, integrity: 'no database file' };
  const d = new DatabaseSync(join(copy, 'solomon.db'));
  try { return { onCard: side.map((s) => s || 'db'), integrity: (d.prepare('PRAGMA integrity_check').all() as any[]).map((r) => r.integrity_check).join(','), tables: (d.prepare("SELECT count(*) AS n FROM sqlite_master WHERE type='table'").get() as any).n }; } finally { d.close(); }
};

try {
  // a first full ingest so the store exists, then three removal points during the next ingests
  await start(); const first: any = await req('ingest'); await stop();
  rec({ step: 'baseline-ingest', ok: first.ok, files: first.result?.files ?? first.result?.new?.length });
  const points = [{ name: 'early', after: 2 }, { name: 'mid', after: 12 }, { name: 'late', after: 28 }];
  for (const [k, p] of points.entries()) {
    // fresh content each round so every ingest has work: rewrite the bulk files
    for (let i = 0; i < 60; i++) appendFileSync(join(src, 'bulk', `B${String(i).padStart(2, '0')}.md`), `\nround ${k} addition syntheticround${k}x${i}\n`);
    if (!isMp()) attach();
    await start(['--batch-size', '2', '--yield-ms', '30']);
    const b0 = appended();
    const pending = req('ingest').catch((e: any) => ({ ok: false, error: { message: String(e) } }));
    for (let i = 0; i < 400 && appended() < b0 + p.after; i++) await sleep(25);
    const atKill = appended() - b0;
    const t0 = Date.now(); hd(['detach', '-force', mp]); const detachMs = Date.now() - t0;
    await sleep(1500);
    const st: any = await req('status').catch((e: any) => ({ ok: false, error: String(e) }));
    const res: any = await pending;
    await sleep(1000);
    const internal = tree(mp); // after a forced detach, mp is a plain folder on the internal disk: it must stay empty
    await stop();
    const fs1 = fsck();
    attach();
    const integ = integrity();
    await start(); const after: any = await req('ingest'); const st2: any = await req('status'); await stop();
    const integ2 = integrity();
    rec({ step: `kill-${p.name}`, recordsAppendedAtKill: atKill, detachMs, statusAfterRemoval: st.ok ? { card: st.result.card?.state, restartRequired: st.result.restartRequired, writable: st.result.writable } : st,
      ingestReply: res.ok ? { stoppedEarly: res.result?.stoppedEarly } : { error: String(res.error?.message ?? res.error).slice(0, 160) },
      createdAtMountPathInternally: internal, fsckReadOnly: fs1, storeAfterReattach: integ, recoveryIngest: after.ok ? { new: after.result?.new?.length, changed: after.result?.changed?.length } : after.error,
      statusAfterRecovery: st2.ok ? { mode: st2.result.mode, card: st2.result.card?.state, activeRecords: st2.result.store?.activeRecords } : st2.error, storeAfterRecovery: integ2 });
  }
} finally {
  await stop();
  try { if (isMp()) hd(['detach', '-force', mp]); } catch {}
  rec({ step: 'final-fsck', ...fsck() });
  rmSync(join(base, 'dbcopy'), { recursive: true, force: true });
}
