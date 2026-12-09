// Ronin ATT&CK surface — credential stores (T1552.001, T1552.004, T1555.001, T1555.003).
// Reports where credentials sit and how exposed they are. Never prints,
// copies or decodes a secret value: only file, line number and key name.
import { walk, readText, endsWithPath, finding } from './_walk.mjs';
export const TECHNIQUES = ['T1552.001', 'T1552.004', 'T1555.001', 'T1555.003'];
export async function scan(ctx) {
  const R = ctx.rules.credentialStores, out = [];
  const keyRx = new RegExp(`^\\s*"?(${R.secretLineKeys.map((k) => k.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|')})"?\\s*[:=]`, 'i');
  for (const f of walk(ctx.root)) {
    if (!f.st.isFile()) continue;
    const hit = R.files.find((x) => endsWithPath(f.rel, x.match) || f.name === x.match);
    if (!hit) continue;
    const exposed = (f.st.mode & 0o044) !== 0;
    out.push(finding('credential-store', exposed ? 'high' : 'low', f.rel, `${hit.what}${exposed ? ' — readable by other users (mode ' + (f.st.mode & 0o777).toString(8) + ')' : ''}`, 'T1552.001'));
    const text = f.st.size < 1024 * 1024 ? readText(f.abs) : null;
    if (!text) continue;
    if (/PRIVATE KEY-----/.test(text) && !R.encryptedKeyMarkers.some((m) => text.includes(m))) out.push(finding('credential-private-key-unencrypted', 'high', f.rel, 'private key has no passphrase', 'T1552.004'));
    text.split('\n').forEach((l, i) => { const m = l.match(keyRx); if (m) out.push(finding('credential-plaintext-secret', 'high', `${f.rel}:${i + 1}`, `plaintext "${m[1]}" entry (value not read out)`, 'T1552.001')); });
  }
  return out;
}
