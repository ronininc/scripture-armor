// lb-supply-rescan.mjs — re-scan already-QUARANTINED supply artifacts with the current Armor rules (2026-11-17).
//
//   node lb-supply-rescan.mjs --tool <name> --tree <extracted dir> [--archive <file>] --out <report.json>
//        [--binaries --ghidra-home <dir> --jdk-home <dir> --lock <heavy.lock dir> --timeout <s> --partial]
//
// Read-only with respect to every gate decision: it never moves, releases or acknowledges anything, never writes
// QUARANTINE.json and never writes inventory.json. It re-scans the same files the gate scanned (the inventory's per-file
// list) plus any file the current selection would add (e.g. shebang-less Perl), records each file's role, compares
// before (inventory) / after (now) per file, and recomputes what the gate WOULD decide over the new scans — provenance
// failures recorded in the inventory are carried unchanged, so a tool can never look admitted because of a re-scan.
// Results are merged into --out under tools.<name>. Binaries are only re-scanned with --binaries (Ghidra, one heavy-lock
// acquisition per binary); otherwise the previous binary verdict is carried and marked 'not-rescanned'.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { armorScan, decide, findingsToAcknowledge, fileKind, fileRole, listTree, loadInventory, sniffsAsScript, sha256File } from './lb-supply-gate.mjs';
import { resources } from './lb-supply-run.mjs';
import { RECIPES } from './littlebrother/supply/recipes.mjs';
import { SCAN_RULES_VERSION, sniffScriptLanguage } from './scan.mjs';

const log = (...a) => console.error(`[rescan ${new Date().toISOString().slice(11, 19)}]`, ...a);
const BIN = ['macho', 'elf', 'pe'];
const scored = (s) => (s?.findings ?? []).filter((f) => ['high', 'critical'].includes(f.severity)).map((f) => `${f.severity} ${f.rule}`);
const countBy = (xs, k) => xs.reduce((m, x) => { const v = k(x); m[v] = (m[v] ?? 0) + 1; return m; }, {});

async function withLock(lock, what, fn) {
  if (!lock) return fn();
  for (;;) {
    const r = resources();
    if (r.freeGiB < 5) throw new Error(`refusing heavy step: only ${r.freeGiB} GiB free`);
    if (r.pressure >= 2) { log(`memory pressure ${r.pressure}; waiting`); await new Promise((s) => setTimeout(s, 30000)); continue; }
    try { fs.mkdirSync(lock); break; } catch { await new Promise((s) => setTimeout(s, 20000)); }
  }
  fs.writeFileSync(path.join(lock, 'owner'), `scanfp ${what}\n`);
  try { return await fn(); } finally { fs.rmSync(lock, { recursive: true, force: true }); }
}

export async function rescanTool({ tool, tree, archive = null, binaries = false, policy, storeDir, lock = null, partial = false, inventory = loadInventory() }) {
  const plats = inventory.tools[tool] ?? {};
  const before = plats['darwin-arm64'] ?? plats[Object.keys(plats).find((p) => plats[p]?.scans?.length)] ?? null;
  if (!before) throw new Error(`${tool}: no inventory record`);
  const recipe = RECIPES.find((r) => r.tool === tool);
  const t = listTree(tree);
  const oldByPath = new Map(before.scans.map((s) => [s.path, s]));
  // Same selection as lb-supply-run.mjs (current version, including the Perl/PHP content sniff).
  const want = [];
  for (const f of t.files) {
    const abs = path.join(t.root, f.path); const k = fileKind(abs);
    const sel = recipe?.scanAll || oldByPath.has(f.path) || k !== 'other' || f.executable || /\.(sh|bash|pl|pm|py|rb|js|mjs|php|lua|dylib|so|jnilib|command|plugin|cgi)$/i.test(f.path)
      || (recipe?.scanExtra ?? []).some((re) => re.test(f.path)) || !!sniffsAsScript(abs, sniffScriptLanguage);
    if (sel) want.push({ abs, rel: f.path, sha256: f.sha256, executable: f.executable || k === 'macho' || k === 'elf', kind: k });
  }
  const archiveRel = before.scans.find((s) => s.path.startsWith('(archive) '))?.path;
  if (archive && archiveRel) want.unshift({ abs: archive, rel: archiveRel, sha256: sha256File(archive), executable: false, kind: fileKind(archive) });
  const files = []; const scans = [];
  for (const w of want) {
    const old = oldByPath.get(w.rel) ?? null;
    if (old && old.sha256 !== w.sha256) throw new Error(`${tool}: ${w.rel} bytes differ from the inventory record — refusing to compare`);
    const role = fileRole(w.rel);
    const heavy = BIN.includes(w.kind);
    let scan;
    if (heavy && !binaries) {
      scan = old ? { ...old.scan, rescan: 'not-rescanned (binary; run with --binaries)' } : { verdict: 'not-rescanned', rescan: 'binary not in the inventory and --binaries not given' };
    } else {
      const opts = { policy, storeDir, executable: w.executable, role: role.role, partialOnEngineError: partial };
      scan = heavy ? await withLock(lock, `rescan ${tool} ${w.rel}`, () => armorScan(w.abs, opts)) : await armorScan(w.abs, opts);
      if (heavy) log(`  ${w.rel}: ${old?.scan?.verdict ?? '(new)'} -> ${scan.verdict}${scan.partial ? ` [partial ${scan.partial.verdict}]` : ''}`);
    }
    scans.push({ path: w.rel, sha256: w.sha256, role: role.role, scan });
    const b = old?.scan?.verdict ?? '(not scanned before)'; const a = scan.verdict;
    const bs = scored(old?.scan); const as = scored(scan);
    if (b !== a || JSON.stringify(bs) !== JSON.stringify(as) || scan.roleAdjusted || scan.partial) {
      files.push({ path: w.rel, role: role.role, before: { verdict: b, scored: countBy(bs, (x) => x) }, after: { verdict: a, scored: countBy(as, (x) => x), ...(scan.roleAdjusted ? { roleAdjusted: scan.roleAdjusted } : {}), ...(scan.partial ? { partial: { verdict: scan.partial.verdict, counts: scan.partial.counts, error: scan.partial.error ?? null, scored: (scan.partial.findings ?? []).filter((f) => ['high', 'critical'].includes(f.severity)).map((f) => `${f.severity} ${f.rule}${f.location !== '(whole file)' ? ` @ ${f.location}` : ''}`) } } : {}), ...(scan.error ? { error: scan.error } : {}) } });
    }
  }
  const newDecision = decide({ ...before, scans });
  return {
    tool, version: before.version, rules: { before: 'scan-rules/1', after: SCAN_RULES_VERSION },
    tree, archiveRescanned: !!archive, binariesRescanned: binaries,
    before: { scanSummary: before.scanSummary, gate: before.gate?.status, findingsToAcknowledge: findingsToAcknowledge(before.scans).length, scored: countBy(before.scans.flatMap((s) => scored(s.scan)), (x) => x), files: before.scans.length },
    after: { scanSummary: countBy(scans, (s) => s.scan.verdict), scanSummaryByRole: Object.fromEntries(Object.entries(countBy(scans, (s) => s.role)).map(([r]) => [r, countBy(scans.filter((s) => s.role === r), (s) => s.scan.verdict)])),
      hypotheticalGateOverRescan: newDecision.status,
      hypotheticalNote: 'informational only: what decide() returns over these re-scanned files with the inventory\'s provenance record. NOT applied: the tool remains quarantined; any release would need a fresh full gate run (download, checksum, signature, sandboxed extraction, scan) and an owner decision — out of scope here',
      findingsToAcknowledge: findingsToAcknowledge(scans).length, scored: countBy(scans.flatMap((s) => scored(s.scan)), (x) => x), files: scans.length,
      newlyAnalysed: scans.filter((s) => !oldByPath.has(s.path)).map((s) => `${s.path}: ${s.scan.verdict}`), reasons: newDecision.reasons.slice(0, 60) },
    quarantine: 'UNCHANGED — this report never alters a quarantine decision; the tool stays quarantined',
    changedFiles: files,
  };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2); const opt = (k) => { const i = args.indexOf(k); return i >= 0 ? args[i + 1] : undefined; };
  const out = path.resolve(opt('--out'));
  const storeDir = path.resolve(opt('--store') ?? path.join(path.dirname(out), 'rescan-store'));
  fs.mkdirSync(storeDir, { recursive: true, mode: 0o700 });
  const policy = { scan: { ghidra_home: opt('--ghidra-home') ?? null, jdk_home: opt('--jdk-home') ?? null, timeout_s: Number(opt('--timeout') ?? 900) } };
  const res = await rescanTool({ tool: opt('--tool'), tree: path.resolve(opt('--tree')), archive: opt('--archive') ? path.resolve(opt('--archive')) : null, binaries: args.includes('--binaries'), policy, storeDir, lock: opt('--lock') ?? null, partial: args.includes('--partial') });
  let report = { schema: 'scripture-armor.lb-supply-rescan/1', note: 'Re-scan of QUARANTINED artifacts with the current rules. Every tool stays quarantined; QUARANTINE.json and inventory.json are not modified.', tools: {} };
  try { report = JSON.parse(fs.readFileSync(out, 'utf8')); } catch {}
  report.updated = new Date().toISOString(); report.tools[res.tool] = res;
  fs.writeFileSync(`${out}.tmp`, `${JSON.stringify(report, null, 2)}\n`); fs.renameSync(`${out}.tmp`, out);
  console.log(JSON.stringify({ tool: res.tool, before: res.before.scanSummary, after: res.after.scanSummary, hypotheticalGateOverRescan: res.after.hypotheticalGateOverRescan, ack: [res.before.findingsToAcknowledge, res.after.findingsToAcknowledge] }));
}
