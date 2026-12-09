// Ronin minidump detector (replaces the Nanodump payload set).
// Finds process-memory dumps in the box — valid MDMP files and files whose
// header was intentionally corrupted to dodge signature checks (the
// "invalid signature" trick: MDMP magic wiped but the version word and
// stream directory left intact) — and flags LSASS credential dumps by their
// module list. Parses headers only; never extracts credentials.
import fs from 'node:fs';
import { walk, finding } from './_walk.mjs';
export const TECHNIQUES = ['T1003.001'];
export function inspectMinidump(buf, R) {
  if (buf.length < 32) return null;
  const sig = buf.toString('latin1', 0, 4);
  const verLow = buf.readUInt16LE(4), nStreams = buf.readUInt32LE(8), dirRva = buf.readUInt32LE(12);
  const dirOk = nStreams > 0 && nStreams < 512 && dirRva >= 32 && dirRva + nStreams * 12 <= buf.length;
  const valid = sig === R.signature;
  const corrupted = !valid && verLow === R.versionLow && dirOk;
  if (!valid && !corrupted) return null;
  const streams = [];
  if (dirOk) for (let i = 0; i < nStreams; i++) { const t = buf.readUInt32LE(dirRva + i * 12); streams.push(R.streamTypes[String(t)] || 'type' + t); }
  const wide = buf.toString('utf16le').toLowerCase(), narrow = buf.toString('latin1').toLowerCase();
  const lsass = R.lsassModules.filter((m) => wide.includes(m) || narrow.includes(m));
  return { valid, corrupted, signature: JSON.stringify(sig), streams, lsass };
}
export async function scan(ctx) {
  const R = ctx.rules.minidump, out = [];
  for (const f of walk(ctx.root)) {
    if (!f.st.isFile() || f.st.size < 32 || f.st.size > R.maxScanBytes) continue;
    let buf; try { buf = fs.readFileSync(f.abs); } catch { continue; }
    const r = inspectMinidump(buf, R);
    if (!r) continue;
    if (r.corrupted) out.push(finding('minidump-header-corrupted', 'critical', f.rel, `memory dump with an intentionally corrupted signature ${r.signature} (version word and stream directory intact) — evasion of dump detection`, 'T1003.001'));
    else out.push(finding('minidump', 'medium', f.rel, `minidump with streams ${r.streams.join(', ')}`, 'T1003.001'));
    if (r.lsass.length >= 2) out.push(finding('minidump-lsass', 'critical', f.rel, `LSASS credential dump — modules ${r.lsass.join(', ')}`, 'T1003.001'));
  }
  return out;
}
