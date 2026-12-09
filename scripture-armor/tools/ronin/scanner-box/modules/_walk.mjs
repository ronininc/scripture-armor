// Shared read-only helpers for boxed modules. Every path is under ctx.root (the box).
import fs from 'node:fs';
import path from 'node:path';
export function* walk(root, rel = '') {
  let entries = [];
  try { entries = fs.readdirSync(path.join(root, rel), { withFileTypes: true }); } catch { return; }
  for (const e of entries) {
    const r = rel ? rel + '/' + e.name : e.name;
    const abs = path.join(root, r);
    let st; try { st = fs.lstatSync(abs); } catch { continue; }
    yield { rel: r, abs, st, name: e.name };
    if (st.isDirectory() && !st.isSymbolicLink()) yield* walk(root, r);
  }
}
export const readText = (abs, max = 2 * 1024 * 1024) => { try { const b = fs.readFileSync(abs); return b.length > max ? null : b.toString('utf8'); } catch { return null; } };
export const endsWithPath = (rel, tail) => rel === tail || rel.endsWith('/' + tail);
export const underDir = (rel, dir) => rel.startsWith(dir + '/') || rel.includes('/' + dir + '/');
// Minimal XML plist reader: top-level dict keys -> string | bool | string[].
export function plistDict(text) {
  const out = {};
  if (!text || !text.includes('<plist')) return out;
  const re = /<key>([^<]+)<\/key>\s*(<string>([^<]*)<\/string>|<(true|false)\/>|<array>([\s\S]*?)<\/array>|<integer>(\d+)<\/integer>)/g;
  let m;
  while ((m = re.exec(text))) {
    if (m[3] !== undefined) out[m[1]] = m[3];
    else if (m[4]) out[m[1]] = m[4] === 'true';
    else if (m[5] !== undefined) out[m[1]] = [...m[5].matchAll(/<string>([^<]*)<\/string>/g)].map((x) => x[1]);
    else if (m[6]) out[m[1]] = Number(m[6]);
  }
  return out;
}
export const finding = (id, severity, file, detail, technique) => ({ id, severity, file, detail, technique });
