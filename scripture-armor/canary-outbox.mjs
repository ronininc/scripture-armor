// The note a copy of Armor leaves when it meets a sealed file that is not its
// own. Writing the note is all that happens here: no network. The panel sends
// it (canary-home.mjs), now or when the computer is next online.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
export const SIGHTING_REASONS = Object.freeze(['viewed-elsewhere', 'never-issued', 'hash-mismatch', 'expiry-mismatch', 'sender-mismatch', 'signature-invalid']);
const MAX_WAITING = 500;

export const canaryHash = (canary) => crypto.createHash('sha256').update(String(canary)).digest('hex');
export const outboxFile = (dir) => path.join(dir, 'canary-outbox.json');
export const settingsFile = (dir) => path.join(dir, 'canary-settings.json');

export function readJsonFile(file, fallback) {
  try { const s = fs.lstatSync(file); if (!s.isFile()) return fallback; return JSON.parse(fs.readFileSync(file, 'utf8')) ?? fallback; } catch { return fallback; }
}
export function writeJsonFile(file, value) {
  const tmp = `${file}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(value), { mode: 0o600, flag: 'wx' }); fs.renameSync(tmp, file);
}
export const alertsOn = (dir) => readJsonFile(settingsFile(dir), {}).alerts !== false;

// Only a hash of the canary and the reason. No file name, path or contents.
export function noteSighting(dir, { frame, reason, ownSignFp = null }) {
  try {
    if (!SIGHTING_REASONS.includes(reason) || !UUID.test(frame?.canary ?? '') || !fs.existsSync(dir) || !alertsOn(dir)) return false;
    if (ownSignFp && frame.sender_sign_fp === ownSignFp) return false; // the owner looking at their own file
    const list = readJsonFile(outboxFile(dir), []), hash = canaryHash(frame.canary);
    if (!Array.isArray(list) || list.length >= MAX_WAITING || list.some((n) => n.hash === hash && n.reason === reason)) return false;
    writeJsonFile(outboxFile(dir), [...list, { hash, reason, at: new Date().toISOString() }]);
    return true;
  } catch { return false; } // an alert must never break the daemon or a command
}
