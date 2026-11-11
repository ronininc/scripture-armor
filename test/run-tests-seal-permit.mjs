// Scripture Armor — the seal permit (license gate on sealing).
// Proves: a copy that never signed in cannot seal; the daemon writes a
// 30-day permit once the copy is licensed and signed in; with that permit
// the CLI seals with the daemon DOWN; the permit runs out; a permit that is
// edited, stretched, or copied from another store is refused; and opening
// what is already sealed is not gated by any of this.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import {
  createIdentity, loadIdentity, publicBlock, writeSealPermit, checkSealPermit, removeSealPermit,
  SEAL_PERMIT_FILE, SEAL_PERMIT_DAYS, ownerSocketFor,
} from '../armor.mjs';
import { licenseTestStore, licenseTestDaemon } from './license-helper.mjs';

let pass = 0, fail = 0;
function check(name, cond, extra = '') {
  if (cond) { pass++; console.log(`PASS  ${name}${extra ? ' — ' + extra : ''}`); }
  else { fail++; console.log(`FAIL  ${name}${extra ? ' — ' + extra : ''}`); }
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ROOT = path.dirname(path.dirname(new URL(import.meta.url).pathname));
const ARMOR = path.join(ROOT, 'armor.mjs');
const VAULTD = path.join(ROOT, 'vaultd.mjs');
const DAY = 86400000;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sa-permit-'));
const mk = (n) => { const d = path.join(tmp, n); fs.mkdirSync(d, { recursive: true, mode: 0o700 }); return d; };
const armor = (...a) => spawnSync(process.execPath, [ARMOR, ...a], { encoding: 'utf8', env: process.env });

const idA = mk('a'); const idB = mk('b');
const A = createIdentity(idA, 'copy-a'); const B = createIdentity(idB, 'copy-b');
armor('trust', 'copy-b', publicBlock(B), '--identity-dir', idA);
const file = path.join(tmp, 'note.txt'); fs.writeFileSync(file, 'plain words\n');
const wrap = (out) => armor('wrap', file, '--to', 'copy-b', '--identity-dir', idA, '--out', out);

check('[S0] the permit lasts 30 days', SEAL_PERMIT_DAYS === 30);
let w = wrap(path.join(tmp, 'p0.scripture'));
check('[S1] a copy that never signed in cannot seal', w.status !== 0 && /license: wrap refused/.test(w.stderr) && !fs.existsSync(path.join(tmp, 'p0.scripture')), w.stderr.trim().slice(0, 110));
check('[S1] the message says how to fix it', /Start vaultd, verify your 2FA code/.test(w.stderr));
const wr = armor('wrap-repo', mk('repo'), '--to', 'copy-b', '--identity-dir', idA);
check('[S1] wrap-repo is refused the same way', wr.status !== 0 && /license: wrap-repo refused/.test(wr.stderr));

// The daemon comes up; before 2FA it grants nothing.
licenseTestStore(idA);
const sock = path.join(idA, 'vaultd.sock');
const d = spawn(process.execPath, [VAULTD, 'serve', '--identity-dir', idA, '--socket', sock], { stdio: ['ignore', 'ignore', 'ignore'], env: process.env });
for (let i = 0; i < 80 && !fs.existsSync(ownerSocketFor(sock)); i++) await sleep(100);
w = wrap(path.join(tmp, 'p1.scripture'));
check('[S2] daemon up but not signed in: still refused, no permit written', w.status !== 0 && !fs.existsSync(path.join(idA, SEAL_PERMIT_FILE)), w.stderr.trim().slice(0, 110));
await licenseTestDaemon(sock, idA);
const p = checkSealPermit(idA, A);
check('[S3] signing in writes a permit good for 30 days', p.ok && p.days_left === 30, JSON.stringify(p));
d.kill('SIGTERM'); await sleep(400);
w = wrap(path.join(tmp, 'p2.scripture'));
check('[S4] with the permit on file, the CLI is past the license gate with the daemon DOWN', !/license:/.test(w.stderr), w.stderr.trim().slice(0, 110));

check('[S5] the permit runs out after day 30', checkSealPermit(idA, A, { now: Date.now() + 31 * DAY }).expired === true);
check('[S5] and is still good on day 29', checkSealPermit(idA, A, { now: Date.now() + 29 * DAY }).ok);
const pf = path.join(idA, SEAL_PERMIT_FILE);
const good = fs.readFileSync(pf, 'utf8');
const doc = JSON.parse(good); doc.body.expires_at = new Date(Date.now() + 3650 * DAY).toISOString();
fs.writeFileSync(pf, JSON.stringify(doc));
check('[S6] a permit with its date edited is refused', !checkSealPermit(idA, A).ok);
writeSealPermit(idA, A, { days: 3650 });
check('[S6] a permit signed for longer than 30 days is refused', /longer life/.test(checkSealPermit(idA, A).reason || ''));
writeSealPermit(idB, B);
fs.copyFileSync(path.join(idB, SEAL_PERMIT_FILE), pf);
check('[S6] a permit copied from another store is refused', /different copy/.test(checkSealPermit(idA, A).reason || ''));
w = wrap(path.join(tmp, 'p3.scripture'));
check('[S6] and the CLI refuses to seal on it', w.status !== 0 && /license: wrap refused/.test(w.stderr));
removeSealPermit(idA);
check('[S7] removing the permit closes the gate', !checkSealPermit(idA, A).ok);
const v = armor('verify', mk('nothing'), '--identity-dir', idA);
check('[S8] verify is not behind the license gate', !/license:/.test(v.stderr));

try { d.kill('SIGKILL'); } catch {}
fs.rmSync(tmp, { recursive: true, force: true });
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
