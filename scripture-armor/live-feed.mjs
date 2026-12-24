// The LIVE page's data: what the firewall and the vault really did, in plain
// words. Every line comes from a record Armor already keeps. Nothing is
// simulated, and nothing here connects to a network.
import fs from 'node:fs';
import path from 'node:path';
import { loadIdentity, parseScriptureFile, sealPlaintext } from './armor.mjs';
import { canaryFace } from './canary-home.mjs';

const MAX = 60, TAIL = 256 * 1024;

function tail(file) {
  let fd;
  try {
    fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
    const { size } = fs.fstatSync(fd), n = Math.min(TAIL, size), b = Buffer.alloc(n);
    fs.readSync(fd, b, 0, n, size - n);
    const lines = b.toString('utf8').split('\n'); if (size > n) lines.shift();
    return lines.flatMap((l) => { try { return l ? [JSON.parse(l)] : []; } catch { return []; } });
  } catch { return []; } finally { if (fd !== undefined) fs.closeSync(fd); }
}

const WHY = { 'never-issued': 'this vault does not know it', 'hash-mismatch': 'it was changed', 'expiry-mismatch': 'its expiry date was changed', 'sender-mismatch': 'the sender does not match', 'replay-consumed': 'it was already used', 'replay-claimed': 'it is already waiting', 'superseded': 'a newer copy replaced it', 'revoked-sender': 'the sender was revoked', 'bad-frame-signature': 'it was tampered with', 'image-mismatch': 'it was changed' };

// One vault log record -> one line, or null when it is not worth showing.
// Paths and file names in the log are never passed on.
export function vaultLine(r) {
  const res = String(r.result ?? '');
  const line = (text, tone = 'ok') => ({ at: r.ts, lane: 'encryption', text, tone, face: canaryFace(r.canary) });
  switch (r.event) {
    case 'beacon': return line(`Stopped a sealed file: ${WHY[r.reason_class] || 'it did not match'}`, 'stopped');
    case 'unwrap':
      if (res === 'unwrapped') return line('Opened a sealed file with your approval');
      if (res === 'pending-approval') return line('A sealed file is waiting for your approval', 'wait');
      return /^(refused|failed)/.test(res) ? line('Refused to open a sealed file', 'stopped') : null;
    case 'verify-open': return res === 'verified-open' ? line('Checked a sealed file') : null;
    case 'approve': return res === 'approved' ? line('You approved a request') : null;
    case 'egress-drop': case 'egress-frame-refused': return line('Stopped a program sending data out', 'stopped');
    case 'store-integrity': return res.startsWith('ok') ? line('Vault records are intact again') : line('Vault records were changed from outside', 'stopped');
    case 'daemon': return res === 'started' ? line('The vault started') : null;
    default: return null;
  }
}
const FEED = { 'permission-blocked': 'stopped', 'permission-warning': 'wait', 'firewall-blocklist': 'note', 'firewall-install': 'note', 'gate-scan': 'ok', 'gate-refused': 'stopped', 'gate-dropped': 'note', 'gate-scan-failed': 'wait' };

export function createLiveFeed({ identityDir, protectionFeed, firewallState }) {
  let last = null; const counted = [];
  // The root helper publishes running totals. A rise is a real event; a drop
  // only means the counters restarted.
  function counters(fw) {
    const c = fw?.packets; if (!c) return null;
    if (last && c.observedAt !== last.observedAt && c.blocked > last.blocked) counted.push({ at: c.observedAt, lane: 'firewall', tone: 'stopped', text: `Blocked ${(c.blocked - last.blocked).toLocaleString('en-US')} unwanted packet${c.blocked - last.blocked === 1 ? '' : 's'}` });
    if (counted.length > MAX) counted.splice(0, counted.length - MAX);
    last = c; return { blocked: c.blocked, allowed: c.allowed, observedAt: c.observedAt };
  }
  function state() {
    const me = loadIdentity(identityDir), fw = firewallState(), packets = counters(fw);
    const issued = tail(path.join(identityDir, 'issued-log.jsonl')).filter((e) => me && e.sender_sign_fp === me.signFp);
    const kept = []; let sample = null;
    try {
      const dir = path.join(identityDir, 'credential-vault'); if (!fs.lstatSync(dir).isDirectory()) throw 0;
      for (const name of fs.readdirSync(dir)) if (name.endsWith('.scripture')) { const file = path.join(dir, name), s = fs.lstatSync(file); if (s.isFile()) kept.push({ file, at: s.mtime.toISOString(), size: s.size }); }
      kept.sort((a, b) => b.at.localeCompare(a.at));
      const f = kept.find((k) => k.size < 4 * 1024 * 1024); if (f) { const { frame, body } = parseScriptureFile(fs.readFileSync(f.file, 'utf8')); sample = { text: [...body.replace(/\s/g, '')].slice(0, 240).join(''), face: canaryFace(frame.canary) }; }
    } catch {}
    const events = [
      ...tail(path.join(identityDir, 'vaultd.log')).map(vaultLine).filter(Boolean),
      ...issued.map((e) => ({ at: e.issued_at, lane: 'encryption', tone: 'ok', text: 'Sealed a file', face: canaryFace(e.canary) })),
      ...kept.map((k) => ({ at: k.at, lane: 'encryption', tone: 'ok', text: 'Sealed a credential into the vault', face: '' })),
      ...protectionFeed().filter((e) => Object.hasOwn(FEED, e.type)).map((e) => ({ at: e.at, lane: 'firewall', tone: FEED[e.type], text: e.message, face: '' })),
      ...counted,
    ].filter((e) => Number.isFinite(Date.parse(e.at)));
    const lane = (n) => events.filter((e) => e.lane === n).sort((a, b) => Date.parse(b.at) - Date.parse(a.at)).slice(0, MAX);
    return { now: new Date().toISOString(), firewall: { packets, listed: fw?.blocklist?.count ?? null, rules: fw?.rulesCount ?? null, events: lane('firewall') }, encryption: { sample, events: lane('encryption') } };
  }
  // A real seal with this computer's own keys. The note and the result are not saved.
  function tryIt(text) {
    const note = String(text ?? ''); if (!note.trim() || note.length > 500) throw new Error('Type a note of up to 500 characters.');
    const me = loadIdentity(identityDir); if (!me) throw new Error('Activate Scripture Armor first.');
    const { frame, text: sealed } = sealPlaintext(Buffer.from(note), me, me), { body } = parseScriptureFile(sealed);
    return { sealed: body.replace(/\s/g, ''), face: canaryFace(frame.canary) };
  }
  return Object.freeze({ state, tryIt });
}
