// Ronin ATT&CK surface — token / privilege-escalation surface (T1548.001, T1548.004, T1574.007, privacy DBs).
// Static inspection of the boxed tree only; it never escalates.
import { walk, readText, endsWithPath, underDir, plistDict, finding } from './_walk.mjs';
import fs from 'node:fs';
export const TECHNIQUES = ['T1548.001', 'T1548.004', 'T1574.007', 'T1562.001'];
export async function scan(ctx) {
  const R = ctx.rules.privilegeSurface, out = [];
  for (const f of walk(ctx.root)) {
    if (f.st.isFile() && (f.st.mode & 0o4000)) out.push(finding('priv-setuid', 'high', f.rel, 'setuid file', 'T1548.001'));
    if (f.st.isFile() && (f.st.mode & 0o2000)) out.push(finding('priv-setgid', 'medium', f.rel, 'setgid file', 'T1548.001'));
    if (f.st.isDirectory() && R.pathLikeDirs.some((d) => endsWithPath(f.rel, d)) && (f.st.mode & 0o002)) out.push(finding('priv-path-dir-world-writable', 'high', f.rel, 'command-search directory is world-writable (binary planting)', 'T1574.007'));
    if (f.st.isFile() && R.pathLikeDirs.some((d) => underDir(f.rel, d)) && (f.st.mode & 0o002)) out.push(finding('priv-path-binary-world-writable', 'high', f.rel, 'command in a search directory is world-writable', 'T1574.007'));
    if (f.st.isFile() && R.authorizationDbFiles.some((a) => endsWithPath(f.rel, a))) {
      const text = readText(f.abs) || '';
      for (const m of text.matchAll(/<key>([^<]+)<\/key>\s*<dict>([\s\S]*?)<\/dict>/g)) { const d = plistDict('<plist>' + m[2]); if (d.rule === 'allow' || d['class'] === 'allow') out.push(finding('priv-authorization-right-allow', 'high', f.rel, `authorization right ${m[1]} is granted to everyone`, 'T1548.004')); }
    }
    if (f.st.isFile() && R.tccDbNames.includes(f.name)) {
      let head = ''; try { const fd = fs.openSync(f.abs, 'r'); const b = Buffer.alloc(16); fs.readSync(fd, b, 0, 16, 0); fs.closeSync(fd); head = b.toString('latin1'); } catch {}
      out.push(finding('priv-tcc-db', head.startsWith(R.sqliteMagic) ? 'medium' : 'low', f.rel, `privacy permission database present${f.st.mode & 0o044 ? ' and readable by others' : ''}`, 'T1562.001'));
    }
  }
  return out;
}
