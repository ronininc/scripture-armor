// Per-profile private files: dir 0700, files 0600, atomic replace (temp + fsync + rename).
// Refuses symlinks so a profile cannot be redirected elsewhere.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

export function ensurePrivateDir(dir) {
  if (!path.isAbsolute(dir || '')) throw Error('absolute profile directory required');
  if (fs.existsSync(dir)) {
    const st = fs.lstatSync(dir);
    if (st.isSymbolicLink() || !st.isDirectory()) throw Error('profile path must be a real directory');
  } else fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  return dir;
}

export function writePrivateJson(file, value) {
  ensurePrivateDir(path.dirname(file));
  const tmp = `${file}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`;
  const fd = fs.openSync(tmp, 'wx', 0o600);
  try { fs.writeSync(fd, JSON.stringify(value, null, 2) + '\n'); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  fs.renameSync(tmp, file);
}

export function writePrivateText(file, text) {
  ensurePrivateDir(path.dirname(file));
  const tmp = `${file}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`;
  const fd = fs.openSync(tmp, 'wx', 0o600);
  try { fs.writeSync(fd, text); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  fs.renameSync(tmp, file);
}

/** Returns parsed JSON, null if absent; throws on symlink/non-file. Unparseable -> {corrupt:true}. */
export function readPrivateJson(file) {
  if (!fs.existsSync(file)) return null;
  const st = fs.lstatSync(file);
  if (st.isSymbolicLink() || !st.isFile()) throw Error(`${path.basename(file)} must be a regular file`);
  try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch { return { corrupt: true }; }
}
