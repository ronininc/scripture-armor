// Ronin ATT&CK surface — evidence tampering (T1070.002, T1070.003, T1562.001, T1562.012).
import fs from 'node:fs';
import { walk, readText, endsWithPath, finding } from './_walk.mjs';
export const TECHNIQUES = ['T1070.002', 'T1070.003', 'T1562.001', 'T1562.012'];
export async function scan(ctx) {
  const R = ctx.rules.evidenceTampering, out = [];
  for (const f of walk(ctx.root)) {
    if (R.historyFiles.includes(f.name)) {
      if (f.st.isSymbolicLink()) { let to = ''; try { to = fs.readlinkSync(f.abs); } catch {} if (to === '/dev/null') out.push(finding('tamper-history-to-null', 'high', f.rel, 'shell history is linked to /dev/null', 'T1070.003')); }
      else if (f.st.isFile() && f.st.size === 0) out.push(finding('tamper-history-empty', 'low', f.rel, 'shell history file is empty', 'T1070.003'));
    }
    if (!f.st.isFile() || f.st.size > 2 * 1024 * 1024) continue;
    const text = readText(f.abs) || '';
    for (const c of R.auditConfigs) if (endsWithPath(f.rel, c.path) && c.disableIf.some((re) => new RegExp(re, 'mi').test(text))) out.push(finding('tamper-audit-disabled', 'high', f.rel, 'audit/log collection configured off', 'T1562.012'));
    text.split('\n').forEach((l, i) => {
      for (const d of R.historyDisableLines) if (l.includes(d)) out.push(finding('tamper-history-disabled', 'medium', `${f.rel}:${i + 1}`, `history disabled: ${d}`, 'T1070.003'));
      for (const d of R.logDeletionCommands) if (l.includes(d)) out.push(finding('tamper-log-clear', 'high', `${f.rel}:${i + 1}`, `log clearing command: ${d.trim()}`, 'T1070.002'));
    });
  }
  return out;
}
