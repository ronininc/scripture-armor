// scan-armor-bundle.mjs — READ-ONLY Armor scan of the natives Scripture Armor ships in its own tools/ghidra tree that
// have NO official counterpart (Ghidra 12.2's release zip carries no macOS natives; Armor's are local builds signed
// with Armor's Developer ID). scan.mjs copies each target into its own workdir; the app bundle is never written.
//   node littlebrother/supply/scan-armor-bundle.mjs --bundle "<App>/Contents/Resources/armor/tools/ghidra" --store <scratch>
//        --ghidra-home <dir> --jdk-home <dir> [--lock <heavy.lock>] [--compare <compare-ghidra.json>]
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { armorScan, inspectCodeSignature, linkedLibraries, recordInventory, sha256File, INVENTORY_FILE } from '../../lb-supply-gate.mjs';

const a = process.argv.slice(2); const o = (k) => { const i = a.indexOf(k); return i >= 0 ? a[i + 1] : undefined; };
const bundle = o('--bundle'); const store = o('--store'); const lock = o('--lock');
const policy = { scan: { ghidra_home: o('--ghidra-home'), jdk_home: o('--jdk-home'), timeout_s: 600 } };
const NATIVES = ['Ghidra/Features/Decompiler/os/mac_arm_64/decompile', 'Ghidra/Features/Decompiler/os/mac_arm_64/sleigh', 'Ghidra/Features/FileFormats/os/mac_arm_64/lzfse', 'GPL/DemanglerGnu/os/mac_arm_64/demangler_gnu_v2_24', 'GPL/DemanglerGnu/os/mac_arm_64/demangler_gnu_v2_41'];
const SCRIPTS = ['support/analyzeHeadless', 'support/launch.sh', 'ghidraRun'].filter((p) => fs.existsSync(path.join(bundle, p)));
fs.mkdirSync(store, { recursive: true, mode: 0o700 });
const scans = [];
for (const rel of [...NATIVES, ...SCRIPTS]) {
  const abs = path.join(bundle, rel); if (!fs.existsSync(abs)) continue;
  if (lock) for (;;) { try { fs.mkdirSync(lock); fs.writeFileSync(path.join(lock, 'owner'), `supply armor-bundle-scan ${rel}\n`); break; } catch { await new Promise((r) => setTimeout(r, 15000)); } }
  try {
    const scan = await armorScan(abs, { policy, storeDir: store, executable: true });
    const rec = { path: rel, sha256: sha256File(abs), scan };
    if (NATIVES.includes(rel)) { rec.codesign = inspectCodeSignature(abs); rec.linked = linkedLibraries(abs); }
    scans.push(rec); console.error(`${rel}: ${scan.verdict}`);
  } finally { if (lock) fs.rmSync(lock, { recursive: true, force: true }); }
}
let compare = null; try { compare = JSON.parse(fs.readFileSync(o('--compare'), 'utf8')); } catch {}
const counts = {}; for (const s of scans) counts[s.scan.verdict] = (counts[s.scan.verdict] ?? 0) + 1;
recordInventory('ghidra', 'darwin-arm64 (Armor bundle, read-only)', {
  tool: 'ghidra', platform: 'darwin-arm64', kind: 'armor-shipped-tree', bundle, recordedAt: new Date().toISOString(),
  provenance: compare ? { verdict: compare.verdict, summary: compare.summary, extraInBundle: compare.extra_in_bundle, differs: compare.differs, missingUnexpected: compare.missing_unexpected } : null,
  scans, scanSummary: counts,
  gate: { status: scans.every((s) => ['pass', 'not-applicable'].includes(s.scan.verdict)) ? 'no-findings' : 'flagged', reasons: scans.filter((s) => !['pass', 'not-applicable'].includes(s.scan.verdict)).map((s) => `${s.path}: ${s.scan.verdict}`) },
  note: 'Armor already ships this tree; this record is evidence for the owner, not a packaging decision. Nothing in the app bundle was modified or executed in place.',
}, o('--inventory') ?? INVENTORY_FILE);
console.log(JSON.stringify(counts));
