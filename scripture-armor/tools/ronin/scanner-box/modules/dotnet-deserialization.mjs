// Ronin unsafe .NET deserialization detector (replaces ysoserial.net).
// ysoserial.net generates gadget-chain payloads; this does the defensive
// mirror: finds code/config that would deserialize attacker data and
// payload blobs already sitting in the box. Static, read-only.
import { walk, readText, finding } from './_walk.mjs';
export const TECHNIQUES = ['T1190', 'T1059'];
export async function scan(ctx) {
  const R = ctx.rules.dotnetDeserialization, out = [];
  const pats = R.patterns.map((p) => ({ ...p, rx: new RegExp(p.re) }));
  for (const f of walk(ctx.root)) {
    if (!f.st.isFile() || f.st.size > 4 * 1024 * 1024) continue;
    const ext = f.name.includes('.') ? f.name.slice(f.name.lastIndexOf('.')).toLowerCase() : '';
    if (!R.extensions.includes(ext)) continue;
    const text = readText(f.abs);
    if (!text) continue;
    text.split('\n').forEach((l, i) => { for (const p of pats) if (p.rx.test(l)) out.push(finding('dotnet-' + p.id, p.severity, `${f.rel}:${i + 1}`, p.what, 'T1190')); });
  }
  return out;
}
