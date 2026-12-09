// Ronin ATT&CK surface — trusted-binary bypass and download helpers (T1105, T1218, T1059.*, T1140, T1553.001).
import { walk, readText, finding } from './_walk.mjs';
export const TECHNIQUES = ['T1105', 'T1218', 'T1059.002', 'T1059.004', 'T1059.006', 'T1140', 'T1553.001', 'T1562.001'];
export async function scan(ctx) {
  const R = ctx.rules.lolbinDownload, out = [];
  const pats = R.patterns.map((p) => ({ ...p, rx: new RegExp(p.re, 'i') }));
  for (const f of walk(ctx.root)) {
    if (!f.st.isFile() || f.st.size > 2 * 1024 * 1024) continue;
    const ext = f.name.includes('.') ? f.name.slice(f.name.lastIndexOf('.')) : '';
    if (ext && !R.scriptExtensions.includes(ext) && !(f.st.mode & 0o111)) continue;
    const text = readText(f.abs);
    if (!text || text.includes('\0')) continue;
    text.split('\n').forEach((l, i) => { for (const p of pats) if (p.rx.test(l)) out.push(finding('lolbin-' + p.id, 'high', `${f.rel}:${i + 1}`, p.what, p.technique)); });
  }
  return out;
}
