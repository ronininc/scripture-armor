import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { ARMOR_PRODUCT, canonicalPath } from './product-paths.mjs';

/** Billing-installation identity only: not a device certificate or security receipt. */
export function installationMetadata(identityDir) {
  const dir = canonicalPath(identityDir) + '.installation', file = path.join(dir, 'installation.json');
  if (fs.existsSync(dir) && (fs.lstatSync(dir).isSymbolicLink() || !fs.lstatSync(dir).isDirectory())) throw new Error('Invalid installation metadata directory');
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 }); fs.chmodSync(dir, 0o700);
  if (!fs.existsSync(file)) {
    const record = { schema: 'scripture-armor.installation/1', product: ARMOR_PRODUCT, installationId: crypto.randomBytes(32).toString('hex') };
    try { fs.writeFileSync(file, JSON.stringify(record) + '\n', { flag: 'wx', mode: 0o600 }); } catch (error) { if (error.code !== 'EEXIST') throw error; }
  }
  const stat = fs.lstatSync(file);
  if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1 || (process.platform !== 'win32' && (stat.mode & 0o077))) throw new Error('Installation metadata must be a private single-link file');
  const fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
  let record;
  try {
    const opened = fs.fstatSync(fd);
    if (!opened.isFile() || opened.dev !== stat.dev || opened.ino !== stat.ino || opened.nlink !== 1) throw new Error('Installation metadata changed before read');
    record = JSON.parse(fs.readFileSync(fd, 'utf8'));
  } finally { fs.closeSync(fd); }
  if (record.schema !== 'scripture-armor.installation/1' || record.product !== ARMOR_PRODUCT || !/^[a-f0-9]{64}$/.test(record.installationId)) throw new Error('Invalid installation metadata; refusing to replace it');
  const digest = crypto.createHash('sha256').update(JSON.stringify(record)).digest('hex');
  return { installationId: record.installationId, installationEvidenceRef: 'local-metadata-sha256:' + digest };
}

/* ---------------- trial machine anchor ----------------
 * The LAUNCH30 free term belongs to the MACHINE, not the account:
 * delete + recreate on the same machine must not mint a second
 * trial. The anchor is a SHA-256 of the platform hardware UUID,
 * domain-separated so the digest is Armor-specific. The raw UUID
 * never leaves the device — only this hash is sent, at installation
 * reserve, where the server binds it to the member's coupon
 * redemption record (migration 0409). A missing hash is absence of
 * evidence, never a fresh machine: every failure path returns null
 * and this function never throws. */

const MACHINE_HASH_PREFIX = 'scripture-armor-machine/v1:';

/** Pure half of the anchor: UUID in, hash out. Null for anything
 * that is not a non-empty string. Exported for the fixture test. */
export function machineHashFromUuid(uuid) {
  if (typeof uuid !== 'string') return null;
  const normalized = uuid.trim().toLowerCase();
  if (!normalized) return null;
  return crypto.createHash('sha256').update(MACHINE_HASH_PREFIX + normalized).digest('hex');
}

/** The platform hardware UUID, or null when this platform cannot
 * produce one. macOS is the ship platform (IOPlatformUUID via
 * ioreg, execFile — no shell). Linux reads the dbus machine-id.
 * Windows returns null for now: no anchor evidence from Windows
 * clients until a MachineGuid reader is built and proven. */
function readPlatformUuid() {
  if (process.platform === 'darwin') {
    const out = execFileSync('/usr/sbin/ioreg', ['-rd1', '-c', 'IOPlatformExpertDevice'], { encoding: 'utf8', timeout: 5000 });
    const match = /"IOPlatformUUID"\s*=\s*"([^"]+)"/.exec(out);
    return match ? match[1] : null;
  }
  if (process.platform === 'linux') {
    for (const file of ['/etc/machine-id', '/var/lib/dbus/machine-id']) {
      try {
        const value = fs.readFileSync(file, 'utf8').trim();
        if (value) return value;
      } catch { /* try the next source */ }
    }
    return null;
  }
  return null;
}

/** The machine anchor for this device, or null. `readUuid` is
 * injectable so the fixture test can stub the hardware source;
 * production callers pass nothing. Never throws. */
export function machineHash(readUuid = readPlatformUuid) {
  try {
    return machineHashFromUuid(readUuid());
  } catch {
    return null;
  }
}
