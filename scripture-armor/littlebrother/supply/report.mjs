// report.mjs — render littlebrother/supply/inventory.json as a per-tool markdown table (2026-11-17).
//   node littlebrother/supply/report.mjs [--inventory <file>] [--platform darwin-arm64]
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { INVENTORY_FILE } from '../../lb-supply-gate.mjs';

const cell = (s) => String(s ?? '—').replace(/\|/g, '\\|').replace(/\n/g, ' ');
export function summariseScans(rec) {
  const bad = (rec.scans ?? []).filter((s) => !['pass', 'not-applicable'].includes(s.scan?.verdict));
  if (!rec.scans?.length) return 'not scanned';
  const counts = rec.scanSummary ? Object.entries(rec.scanSummary).map(([k, v]) => `${k}:${v}`).join(' ') : '';
  const top = bad.slice(0, 3).map((s) => {
    const f = (s.scan.findings ?? []).filter((x) => ['critical', 'high'].includes(x.severity)).slice(0, 2).map((x) => `${x.severity} ${x.rule} @ ${x.location}`).join('; ');
    return `${s.path}: ${s.scan.verdict}${s.scan.confidence === 'low' ? ' (low confidence)' : ''}${f ? ` [${f}]` : ''}${s.scan.error ? ` [${s.scan.error.slice(0, 80)}]` : ''}`;
  }).join(' / ');
  return `${counts}${top ? ` — ${top}${bad.length > 3 ? ` (+${bad.length - 3} more flagged files)` : ''}` : ' — no findings by Armor scan at or above the gate threshold'}`;
}
export function render(inv, platform = 'darwin-arm64') {
  const rows = ['| Tool | Version | Licence | Provenance / checksum | Signature / attestation | Armor scan | Gate | Behaviour |', '|---|---|---|---|---|---|---|---|'];
  for (const [tool, plats] of Object.entries(inv.tools).sort()) {
    const r = plats[platform]; if (!r) continue;
    const sig = (r.signatures ?? []).map((s) => `${s.kind}: ${s.status}${s.signer?.signerFingerprint ? ` (${s.signer.signerFingerprint})` : ''}`).join('; ');
    rows.push(`| ${cell(tool)} | ${cell(r.version)} | ${cell(r.licence?.spdx ?? r.licence?.text)} | ${cell(r.checksum?.status)}${r.checksum?.checksumSource ? ` via ${cell(r.checksum.checksumSource)}` : ''} | ${cell(sig)} | ${cell(summariseScans(r))} | ${cell(r.gate?.status)} | ${cell(r.behaviour?.result)}: ${cell(String(r.behaviour?.evidence ?? '').slice(0, 120))} |`);
  }
  return rows.join('\n');
}
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const a = process.argv.slice(2); const o = (k) => { const i = a.indexOf(k); return i >= 0 ? a[i + 1] : undefined; };
  console.log(render(JSON.parse(fs.readFileSync(o('--inventory') ?? INVENTORY_FILE, 'utf8')), o('--platform') ?? 'darwin-arm64'));
}
