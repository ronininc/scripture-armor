// Call-home canaries and the SEALED page's local side.
//   sealed files  this computer registers a hash of each canary it issued. Any
//                 Armor that meets one of those files elsewhere reports it.
//   decoys        planted files whose web picture is the alert.
// The account service emails the owner. File names of sealed files, paths and
// contents never leave this computer.
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { armorEncode, loadIdentity, parseScriptureFile, verifyFrameSignature } from './armor.mjs';
import { hasCurrentAcceptance } from './terms.mjs';
import { alertsOn, canaryHash, noteSighting, outboxFile, readJsonFile, settingsFile, writeJsonFile } from './canary-outbox.mjs';
import { DECOYS, buildDecoy } from './decoy-files.mjs';

const HOME = 'https://www.ronininc.org/api/armor/';
const SHOWN = 1200, BATCH = 200, BATCHES_PER_TICK = 10;
const short = (canary) => String(canary).slice(0, 8);

// One canary always has the same face, wherever it is shown.
export function canaryFace(canary) {
  const id = Buffer.from(String(canary).replaceAll('-', ''), 'hex');
  if (id.length !== 16) return '';
  return armorEncode(id, crypto.createHash('sha256').update(id).digest().subarray(0, 16));
}

export function createCanaryHome({ identityDir, account, fetchImpl, feed = () => {}, home = os.homedir() }) {
  const file = (n) => path.join(identityDir, n);
  const vault = file('credential-vault');
  const decoys = () => readJsonFile(file('canary-decoys.json'), []);

  function kept() {
    let names = []; try { if (fs.lstatSync(vault).isDirectory()) names = fs.readdirSync(vault).filter((n) => n.endsWith('.scripture')).sort(); } catch {}
    return names.slice(0, 500);
  }
  const firstFrame = (name) => {
    const fd = fs.openSync(path.join(vault, name), fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
    try { const b = Buffer.alloc(64 * 1024), n = fs.readSync(fd, b); return JSON.parse(b.toString('utf8', 0, n).split('\n')[1]); } finally { fs.closeSync(fd); }
  };
  // Every canary this computer issued: Armor's own issuance record plus the vault.
  function mine() {
    const out = new Map();
    for (const name of kept()) { try { const f = firstFrame(name); out.set(f.canary, { canary: f.canary, created: f.created, name }); } catch {} }
    const me = loadIdentity(identityDir);
    try {
      for (const line of fs.readFileSync(file('issued-log.jsonl'), 'utf8').split('\n')) {
        if (!line) continue;
        try { const e = JSON.parse(line); if (e.canary && e.sender_sign_fp === me?.signFp && !out.has(e.canary)) out.set(e.canary, { canary: e.canary, created: e.issued_at ?? null, name: null }); } catch {}
      }
    } catch {}
    return [...out.values()];
  }

  function look(name, text) {
    const { frame, body } = parseScriptureFile(text);
    const me = loadIdentity(identityDir), intact = verifyFrameSignature(frame, body);
    const own = Boolean(me && frame.sender_sign_fp === me.signFp), forMe = Boolean(me && frame.recipient_seal_fp === me.sealFp);
    if (!own && (!intact || !forMe)) { noteSighting(identityDir, { frame, reason: intact ? 'viewed-elsewhere' : 'signature-invalid', ownSignFp: me?.signFp }); void sendWaiting(); }
    const glyphs = [...body.replace(/\s/g, '')];
    return { name, canary: String(frame.canary ?? ''), face: canaryFace(frame.canary), created: frame.created ?? null, expiry: frame.expiry ?? null, own, forMe, intact, size: glyphs.length, text: glyphs.slice(0, SHOWN).join('') };
  }

  async function report(note) {
    const r = await fetchImpl(HOME + 'canaries/report', { method: 'POST', redirect: 'manual', signal: AbortSignal.timeout(10_000), headers: { origin: 'https://www.ronininc.org', 'content-type': 'application/json', accept: 'application/json' }, body: JSON.stringify({ hash: note.hash, reason: note.reason }) });
    await r.body?.cancel().catch(() => {}); return r.status === 202;
  }
  let sending = null;
  // Reports go out only after this computer's owner accepted the terms that say so.
  function sendWaiting() {
    return sending ??= (async () => {
      if (!alertsOn(identityDir) || !hasCurrentAcceptance(identityDir, 'owner')) return 0;
      const sent = new Set();
      for (const n of readJsonFile(outboxFile(identityDir), [])) { try { if (!await report(n)) break; sent.add(n.hash + n.reason); } catch { break; } }
      if (sent.size) writeJsonFile(outboxFile(identityDir), readJsonFile(outboxFile(identityDir), []).filter((n) => !sent.has(n.hash + n.reason)));
      return sent.size;
    })().finally(() => { sending = null; });
  }
  async function watchMine() {
    if (!alertsOn(identityDir) || !account.state().authenticated) return 0;
    const email = account.state().email, saved = readJsonFile(file('canary-registered.json'), {});
    const done = new Set(saved.account === email ? saved.hashes : []); let added = 0;
    const todo = mine().map((m) => ({ hash: canaryHash(m.canary), kind: 'sealed', label: 'Sealed file ' + short(m.canary) })).filter((c) => !done.has(c.hash));
    for (let i = 0; i < todo.length && i < BATCH * BATCHES_PER_TICK; i += BATCH) {
      const canaries = todo.slice(i, i + BATCH); await account.canaries('register', { canaries });
      for (const c of canaries) done.add(c.hash); added += canaries.length;
      writeJsonFile(file('canary-registered.json'), { account: email, hashes: [...done] });
    }
    return added;
  }

  const places = { desktop: 'Desktop', documents: 'Documents', downloads: 'Downloads' };
  async function plant(input) {
    if (!alertsOn(identityDir)) throw new Error('Turn on call-home alerts first.');
    const dir = Object.hasOwn(places, input.place) ? path.join(home, places[input.place]) : String(input.folder || '').trim();
    if (!path.isAbsolute(dir)) throw new Error('Choose where to put the decoy.');
    let real; try { real = fs.realpathSync(dir); if (!fs.statSync(real).isDirectory()) throw 0; } catch { throw new Error('That folder could not be found.'); }
    const d = Object.hasOwn(DECOYS, input.kind) ? DECOYS[input.kind] : null; if (!d) throw new Error('Choose a kind of decoy.');
    const target = path.join(real, d.file); if (fs.existsSync(target)) throw new Error(`There is already a file called ${d.file} there.`);
    const token = crypto.randomBytes(16).toString('hex'), hash = canaryHash(token);
    await account.canaries('register', { canaries: [{ hash, kind: 'decoy', label: d.file }] }); // a decoy nobody watches is worse than none
    const bytes = buildDecoy(input.kind, `${HOME}c/${token}.gif`);
    try { fs.writeFileSync(target, bytes, { flag: 'wx', mode: 0o600 }); } catch (e) { await account.canaries('remove', { hash }).catch(() => {}); throw new Error('The decoy could not be written there.', { cause: e }); }
    writeJsonFile(file('canary-decoys.json'), [...decoys(), { hash, path: target, name: d.file, at: new Date().toISOString(), sha256: crypto.createHash('sha256').update(bytes).digest('hex') }]);
    feed('canary', `Decoy planted: ${d.file}`);
  }
  async function removeDecoy(hash) {
    const d = decoys().find((x) => x.hash === hash); if (!d) throw new Error('That decoy is no longer listed.');
    await account.canaries('remove', { hash });
    // Delete only our own untouched file; anything edited or replaced stays.
    try { if (fs.lstatSync(d.path).isFile() && crypto.createHash('sha256').update(fs.readFileSync(d.path)).digest('hex') === d.sha256) fs.unlinkSync(d.path); } catch {}
    writeJsonFile(file('canary-decoys.json'), decoys().filter((x) => x.hash !== hash));
  }
  async function alerts() {
    if (!alertsOn(identityDir)) return { on: false, alerts: [], watching: null };
    const r = await account.canaries('list', {}), known = new Map(mine().map((m) => [canaryHash(m.canary), m])), planted = new Map(decoys().map((d) => [d.hash, d]));
    return { on: true, watching: r.watching, alerts: (Array.isArray(r.alerts) ? r.alerts : []).map((a) => {
      const m = known.get(a.hash), d = planted.get(a.hash);
      return { reason: a.reason, seenAt: a.seenAt, ip: a.ip, place: a.place, program: a.program, name: d?.path ?? m?.name ?? a.label, face: m ? canaryFace(m.canary) : '' };
    }) };
  }
  const view = () => ({ on: alertsOn(identityDir), files: mine().slice(-200).reverse().map((m) => ({ name: m.name, label: m.name || 'Sealed file ' + short(m.canary), created: m.created, face: canaryFace(m.canary) })), decoys: decoys().map((d) => ({ hash: d.hash, name: d.name, path: d.path, at: d.at, there: fs.existsSync(d.path) })) });

  async function act(input) {
    switch (input?.action) {
      case 'list': return view();
      case 'look': return { file: look(path.basename(String(input.name || 'Sealed file')).slice(0, 200), String(input.text || '')) };
      case 'look-kept': { if (!kept().includes(input.name)) throw new Error('That file is no longer in the vault.'); return { file: look(input.name, fs.readFileSync(path.join(vault, input.name), 'utf8')) }; }
      case 'plant': await plant(input); return view();
      case 'remove-decoy': await removeDecoy(input.hash); return view();
      case 'alerts': await sendWaiting().catch(() => {}); await watchMine(); return alerts();
      case 'switch': writeJsonFile(settingsFile(identityDir), { alerts: input.on === true }); return view();
      default: throw new Error('Unknown action.');
    }
  }
  let timer = null;
  const tick = async () => { await sendWaiting().catch(() => 0); await watchMine().catch(() => 0); };
  return Object.freeze({ act, tick, start() { timer ??= setInterval(tick, 5 * 60_000); timer.unref?.(); }, stop() { clearInterval(timer); timer = null; } });
}
