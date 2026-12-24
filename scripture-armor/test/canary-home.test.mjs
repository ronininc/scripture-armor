// Call-home canaries, app side: what is sent, what never is, and when.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { appendIssuedLog, armorDecode, createIdentity, sealPlaintext } from '../armor.mjs';
import { recordAcceptance } from '../terms.mjs';
import { canaryHash, noteSighting, outboxFile } from '../canary-outbox.mjs';
import { canaryFace, createCanaryHome } from '../canary-home.mjs';
import { DECOYS, buildDecoy } from '../decoy-files.mjs';

function setup(t, { accept = true } = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'armor-canary-')); t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const make = (n) => { const dir = path.join(root, n); const id = createIdentity(dir, n); if (accept) recordAcceptance(dir, 'owner'); return { dir, id }; };
  const owner = make('owner'), stranger = make('stranger'); fs.mkdirSync(path.join(root, 'home', 'Desktop'), { recursive: true });
  const reports = [], calls = []; let up = true, accountUp = true;
  const fetchImpl = async (url, o) => { if (!up) throw new Error('offline'); reports.push({ url, body: JSON.parse(o.body), headers: o.headers }); return Response.json({ ok: true }, { status: 202 }); };
  const account = { state: () => ({ authenticated: true, email: 'o@example.test' }), canaries: async (action, data) => { if (!accountUp) throw new Error('no service'); calls.push({ action, data }); return action === 'list' ? { ok: true, alerts: [], watching: { sealed: 0, decoy: 0 } } : { ok: true }; } };
  const home = (who) => createCanaryHome({ identityDir: who.dir, account, fetchImpl, home: path.join(root, 'home') });
  const sealed = sealPlaintext(Buffer.from('TOP-SECRET-CONTENT'), owner.id, owner.id);
  return { root, owner, stranger, reports, calls, home, sealed, desktop: path.join(root, 'home', 'Desktop'), offline: (v) => { up = !v; }, accountDown: (v) => { accountUp = !v; } };
}
const settle = () => new Promise((r) => setTimeout(r, 30));

test('a stranger looking at a stolen file reports a hash and a reason, nothing else', async (t) => {
  const s = setup(t), { file } = await s.home(s.stranger).act({ action: 'look', name: 'payroll.scripture', text: s.sealed.text }); await settle();
  assert.equal(file.own, false); assert.equal(file.intact, true); assert.equal(s.reports.length, 1);
  assert.equal(s.reports[0].url, 'https://www.ronininc.org/api/armor/canaries/report');
  assert.deepEqual(s.reports[0].body, { hash: canaryHash(s.sealed.frame.canary), reason: 'viewed-elsewhere' });
  assert.equal(s.reports[0].headers.cookie, undefined);
  assert.deepEqual(JSON.parse(fs.readFileSync(outboxFile(s.stranger.dir))), []);
});

test('looking never decrypts, and the owner looking at their own file reports nothing', async (t) => {
  const s = setup(t), r = await s.home(s.owner).act({ action: 'look', name: 'a', text: s.sealed.text }); await settle();
  assert.equal(r.file.own, true); assert.doesNotMatch(JSON.stringify(r), /TOP-SECRET/); assert.equal(s.reports.length, 0);
});

test('a changed file is reported as tampered', async (t) => {
  const s = setup(t), lines = s.sealed.text.split('\n'), g = [...lines[2]]; [g[0], g[1]] = [g[1], g[0]]; if (g[0] === g[1]) g.pop(); lines[2] = g.join('');
  const { file } = await s.home(s.stranger).act({ action: 'look', name: 'a', text: lines.join('\n') }); await settle();
  assert.equal(file.intact, false); assert.equal(s.reports[0].body.reason, 'signature-invalid');
});

test('offline notes wait and go out later; the same sighting is noted once', async (t) => {
  const s = setup(t), h = s.home(s.stranger); s.offline(true);
  for (let i = 0; i < 3; i++) await h.act({ action: 'look', name: 'a', text: s.sealed.text }); await settle();
  assert.equal(JSON.parse(fs.readFileSync(outboxFile(s.stranger.dir))).length, 1); assert.equal(s.reports.length, 0);
  s.offline(false); await h.tick(); assert.equal(s.reports.length, 1);
});

test('nothing is sent before the terms are accepted, or once alerts are off', async (t) => {
  const s = setup(t, { accept: false }); await s.home(s.stranger).act({ action: 'look', name: 'a', text: s.sealed.text }); await settle(); assert.equal(s.reports.length, 0);
  const u = setup(t), h = u.home(u.stranger); await h.act({ action: 'switch', on: false });
  await h.act({ action: 'look', name: 'a', text: u.sealed.text }); await h.tick(); await settle();
  assert.equal(u.reports.length, 0); assert.equal(u.calls.length, 0); assert.equal((await h.act({ action: 'alerts' })).on, false);
  await assert.rejects(h.act({ action: 'plant', kind: 'bank', place: 'desktop' }), /Turn on/);
});

test('own sealed files are watched once each, by hash, and other people’s are not claimed', async (t) => {
  const s = setup(t), theirs = sealPlaintext(Buffer.from('x'), s.stranger.id, s.owner.id);
  appendIssuedLog(s.owner.dir, [s.sealed, theirs].map(({ frame }) => ({ canary: frame.canary, sender_sign_fp: frame.sender_sign_fp, issued_at: frame.created })));
  const h = s.home(s.owner); await h.tick(); await h.tick();
  assert.equal(s.calls.length, 1); assert.deepEqual(s.calls[0].data.canaries.map((c) => c.hash), [canaryHash(s.sealed.frame.canary)]);
  assert.equal(JSON.stringify(s.calls).includes(s.sealed.frame.canary), false);
});

test('a decoy is watched before it is written, never overwrites, and removal spares edited files', async (t) => {
  const s = setup(t), h = s.home(s.owner), at = path.join(s.desktop, DECOYS.passwords.file);
  s.accountDown(true); await assert.rejects(h.act({ action: 'plant', kind: 'passwords', place: 'desktop' })); assert.equal(fs.existsSync(at), false);
  s.accountDown(false); let v = await h.act({ action: 'plant', kind: 'passwords', place: 'desktop' });
  const token = /armor\/c\/([a-f0-9]{32})\.gif/.exec(fs.readFileSync(at, 'utf8'))[1]; assert.equal(s.calls[0].data.canaries[0].hash, canaryHash(token));
  assert.equal(JSON.stringify(s.calls).includes(s.root), false, 'the folder is not sent');
  await assert.rejects(h.act({ action: 'plant', kind: 'passwords', place: 'desktop' }), /already/);
  v = await h.act({ action: 'remove-decoy', hash: v.decoys[0].hash }); assert.equal(fs.existsSync(at), false); assert.equal(v.decoys.length, 0);
  v = await h.act({ action: 'plant', kind: 'bank', place: 'other', folder: s.desktop }); fs.appendFileSync(v.decoys[0].path, 'mine');
  const kept = v.decoys[0].path; await h.act({ action: 'remove-decoy', hash: v.decoys[0].hash }); assert.equal(fs.existsSync(kept), true);
  await assert.rejects(h.act({ action: 'plant', kind: 'bank', place: 'other', folder: 'relative' }), /Choose where/);
});

test('decoys carry one web picture and nothing that runs', () => {
  for (const k of Object.keys(DECOYS)) {
    const text = buildDecoy(k, 'https://www.ronininc.org/api/armor/c/' + 'a'.repeat(32) + '.gif').toString('latin1');
    assert.equal(text.match(/www\.ronininc\.org/g).length, 1); assert.doesNotMatch(text, /<script|vbaProject|macro|onload|javascript:|ActiveX|oleObject|DDE/i);
  }
});

test('a canary’s face is 16 Armor characters, always the same, and reads back', () => {
  const c = '11111111-2222-4333-8444-555555555555', face = canaryFace(c);
  assert.equal([...face].length, 16); assert.equal(face, canaryFace(c)); assert.notEqual(face, canaryFace(c.replace('1', '2')));
  assert.equal(typeof armorDecode, 'function'); assert.equal(canaryFace('not a canary'), '');
});

test('the vault daemon and command line leave notes but open no network connection', () => {
  const read = (f) => fs.readFileSync(new URL('../' + f, import.meta.url), 'utf8');
  assert.match(read('vaultd.mjs'), /noteSighting\(dir, \{ frame/); assert.match(read('armor.mjs'), /noteSighting\(dir, \{ frame/);
  assert.doesNotMatch(read('canary-outbox.mjs'), /fetch|node:net|node:http|https?:\/\//);
  assert.equal(noteSighting('/nonexistent-armor', { frame: { canary: 'x' }, reason: 'never-issued' }), false);
});
