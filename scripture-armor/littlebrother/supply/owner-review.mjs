#!/usr/bin/env node
// owner-review.mjs — prepare the owner's ONE-SITTING review and signing set for every quarantined Little Brother
// supply-gate record (2026-11-18, owner order "prepare everything, I sign once").
//
//   node littlebrother/supply/owner-review.mjs --out <new folder> [--payload-root <dir>] [--gomods <file>] [--date YYYY-MM-DD]
//
// READ-ONLY on the gate state: it reads littlebrother/supply/inventory.json, licence-matrix-2026-11-17.json and
// findings-classification-2026-11-17.json and never writes them. It never signs, never holds a key and never decides:
// every licence-proposal.json carries `decision: null`; the owner decides by signing (owner-ack.mjs sign-batch).
// Per entry it writes:
//   <entry>/licence-proposal.json   evidence files (path + sha256, re-hashed against local bytes when present),
//                                   obligations, what is missing, a proposed verdict and a recommendation
//   <entry>/ack.UNSIGNED.json       exactly owner-ack.mjs draftAck() for the record
//   <entry>/admission.UNSIGNED.json exactly draftAdmission() run on a throw-away COPY of the inventory in which the
//                                   record's licence is 'yes' with the proposal's evidence (omitted when there is no
//                                   evidence: an admission cannot rest on nothing)
//   <entry>/findings.md             every finding the ack covers, with location and its 2026-11-17 classification
// plus REVIEW.md (summary table + one section per tool) and SIGN-ONCE.md (the owner's exact commands).
// --payload-root: the scratch quarantine root (<root>/<tool>/…) used ONLY to re-hash licence files and the artifact,
// and to read Go build info offline (`go version -m`, GOTOOLCHAIN=local GOPROXY=off, never executes the tool).
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { decide, findingsToAcknowledge, canonicalJson, INVENTORY_SCHEMA } from '../../lb-supply-gate.mjs';
import { draftAck, draftAdmission, admissionDraftFor, proposalDigest, PROPOSAL_SCHEMA, BATCH_DRAFTS } from './owner-ack.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const sha256 = (p) => createHash('sha256').update(fs.readFileSync(p)).digest('hex');
const SEV = ['critical', 'high', 'medium', 'low', 'info', 'gate'];
const RUNTIMES = ['node', 'python-runtime'];

// ---------------------------------------------------------------------------------------------------------------
// Reviewer knowledge (2026-11-18): plain-language facts the records do not carry, and the recommendation. Every
// statement here is a recommendation for the owner, never a decision; the gate decides nothing from this table.
// stage: how today's build could carry the tool (toolkit layout = ONE executable per tool in littlebrother/bin/<platform>/).
// ---------------------------------------------------------------------------------------------------------------
const GO_NOTE = 'statically linked Go binary: every linked module\'s licence/notice must ship; modules under MPL-2.0 need their source (or a written offer) made available';
const K = {
  gobuster: { proposed: 'needs-owner-decision', stage: 'single binary — stageable (bytes present locally)', missing: ['third-party notices for the linked Go modules (generate from the v3.8.2 go.sum, e.g. go-licenses)'],
    rec: 'Recommend signing, after the Go module notices are generated and added. Apache-2.0 tool; provenance is a same-release checksum (unsigned upstream). The one critical row is the Go runtime\'s own start-up shim (runtime.osinit_hack_trampoline -> execve), classified false-positive-not-fixed; the five high rows are ordinary socket imports.' },
  ffuf: { proposed: 'needs-owner-decision', stage: 'single binary — but refused by provenance', notAdmissible: true, missing: ['a verifiable publisher signature: ffuf signs its checksum file with key F860001E7E0108E9, which is not published at any allow-listed key source'],
    rec: 'Recommend NOT signing. Provenance cannot be verified, and the gate refuses provenance failures whatever is signed (apply-batch will refuse it). Only the publisher publishing that key, then a fresh gate run, can change this.' },
  dalfox: { proposed: 'needs-owner-decision', stage: 'single binary — stageable once a licence text exists', missing: ['a licence text: the v3.3.0 macOS release archive contains NO licence file (MIT is asserted only by the upstream repository)', 'Rust crate notices (the release\'s dalfox.cdx.xml SBOM lists them; not in the artifact)'],
    rec: 'Recommend NOT shipping this artifact yet. There is no licence file in it, so there is no evidence an admission could rest on: no admission draft was produced. The scan acknowledgement may be signed (5 high import facts + info rows), but it admits nothing on its own.' },
  'testssl-sh': { proposed: 'needs-owner-decision', stage: 'shell-script tree (needs bash + openssl) — NOT stageable in today\'s single-binary toolkit layout', missing: ['a packaging layout for script trees in the toolkit (today only one executable per tool)'], copyleft: 'GPL-2.0-only: the program is the shell script itself, so shipping it unmodified also ships its source; keep LICENSE and headers. The tag archive\'s bundled x86_64 OpenSSL binaries (bin/) are not to be shipped.',
    rec: 'Recommend signing only if you accept shipping a GPL-2.0 program alongside Armor (mere aggregation; Armor calls it as a separate program). 0 critical; the high rows are its own test harness and maintainer utilities.' },
  sqlmap: { proposed: 'no', stage: 'Python source tree — NOT stageable today (needs python-runtime and a script-tree layout)', copyleft: 'GPL-2.0-or-later "with clarifications": the licensor states that a product which integrates/aggregates sqlmap into a proprietary executable installer, or executes sqlmap and parses its results, is a derived work that must be GPL unless a commercial licence is bought.',
    missing: ['a legal opinion, or a commercial licence from the sqlmap authors (buying is outside this work)'],
    rec: 'Recommend NOT shipping. The licensor\'s own text describes exactly Armor\'s use (packaged in a paid installer, executed with its results parsed) as a derived work. Also 5 critical rows, 4 of them classified suspicious-owner-review (a self-update path through pip/git via a shell).' },
  'ssh-audit': { proposed: 'yes', stage: 'Python source tree — NOT stageable today (needs python-runtime and a script-tree layout)', missing: ['a Python runtime (python-runtime, itself in this batch)'],
    rec: 'Recommend signing. MIT, OpenPGP-signed release (verified), one high row in a test/container script. Admission makes it admissible; it still cannot be packaged until a Python runtime and a script-tree layout exist.' },
  nikto: { proposed: 'no', stage: 'Perl source tree — NOT stageable today', missing: ['written permission from CIRT.net for the databases'], copyleft: 'Code: GPL-3.0 per COPYING (the inventory\'s SPDX "GPL-2.0-only" disagrees with the file — the file says GPL-3.0). Databases: NOT GPL — "may only be distributed as part of the official Nikto package or installer"; db_tests "may not be used with any software product without written permission".',
    rec: 'Recommend NOT shipping. The database terms forbid exactly this use without written permission from CIRT.net, and Nikto does not work without its databases. Do not sign the admission.' },
  yara: { proposed: 'yes', stage: 'SOURCE tree — nothing packageable until a sandboxed build\'s output passes the gate on its own', missing: ['a build (needs autoconf/automake/GNU libtool, absent) and a gate run on the built binary', 'licences of whatever the build links (OpenSSL/jansson/libmagic if enabled)'],
    rec: 'Recommend signing if you want the source tree admitted (BSD-3-Clause, signed tag commit). Note it admits SOURCE only; the 37 "unscanned" rows are test-corpus binaries. No yara binary can ship from this signature.' },
  john: { proposed: 'needs-owner-decision', stage: 'SOURCE tree — and refused by provenance', notAdmissible: true, missing: ['a SHA-256 publisher signature or checksum from Openwall'], copyleft: 'GPL-2.0-or-later with OpenSSL/unRAR linking exception; jumbo components under mixed relaxed terms.',
    rec: 'Recommend NOT signing. Openwall publishes only a SHA-1 OpenPGP signature and no checksum: provenance is unverifiable and the gate refuses it whatever is signed.' },
  hydra: { proposed: 'no', stage: 'SOURCE tree — nothing built', missing: ['a build', 'a decision to accept AGPL-3.0 obligations'], copyleft: 'AGPL-3.0-only (with OpenSSL exception): every recipient must be offered the complete corresponding source; the network clause also applies to anyone interacting with a modified version over a network.',
    rec: 'Recommend NOT shipping in the paid bundle. AGPL-3.0 carries the strongest source-offer duty here, and the artifact is source only (nothing to package).' },
  binwalk: { proposed: 'needs-owner-decision', stage: 'SOURCE tree (Rust) — nothing built', missing: ['a build', 'notices for the 156 Rust crates in Cargo.lock (cargo-about or equivalent)'],
    rec: 'Recommend holding. MIT tool, but source only, crate licences not yet in evidence, and one critical row (its Dockerfile) plus one suspicious-owner-review row (a plain-HTTP download in dependencies/src.sh).' },
  exiftool: { proposed: 'needs-owner-decision', stage: 'Perl source tree (uses macOS /usr/bin/perl) — NOT stageable today', missing: ['your choice of the Artistic-1.0 path (or GPL)', 'Artistic/GPL licence texts to ship beside the README statement'], copyleft: '"Same terms as Perl itself": Artistic-1.0 OR GPL-1.0-or-later. Shipping it unmodified ships its source; on the GPL path the source is the program itself.',
    rec: 'Owner/legal choice. Recommend signing only if you choose the Artistic path and accept reliance on macOS\'s /usr/bin/perl (Apple marks it deprecated). The 7 critical rows are Perl eval in tag-table modules — read them in findings.md.' },
  clamav: { proposed: 'needs-owner-decision', stage: 'multi-binary pkg payload — and refused by provenance', notAdmissible: true, missing: ['a SHA-256 OpenPGP signature from Talos (or an owner POLICY change, which is a gate change, not a signature)', 'the UnRAR licence text (not in the pkg)', 'a source offer (GPL-2.0)'], copyleft: 'GPL-2.0-only: complete corresponding source (clamav-1.5.4.tar.gz) or a 3-year written offer; libmspack LGPL-2.1; UnRAR licence.',
    rec: 'Recommend NOT signing. Talos signs with SHA-1, which the gate rejects; apply-batch will refuse ClamAV whatever is signed.' },
  subfinder: { proposed: 'needs-owner-decision', stage: 'single binary — bytes NOT on this Mac (re-download from the recorded URL, accepted only if the sha256 matches)', missing: ['Go module notices', 'a full Armor scan of the binary (Ghidra could not finish on this 8 GB Mac; only a partial table scan exists)'], gomodsStatic: true,
    rec: 'Recommend holding until the Go module notices exist. Signing the acknowledgement means accepting a binary that was never fully analysed (the "verdict:unscanned-engine-error" row).' },
  httpx: { proposed: 'needs-owner-decision', stage: 'single binary — bytes NOT on this Mac (re-download from the recorded URL, accepted only if the sha256 matches)', missing: ['Go module notices (some modules commonly MPL-2.0: source offer)', 'a full Armor scan of the binary'],
    rec: 'Recommend holding until the Go module notices exist (it links modules commonly published under MPL-2.0, which need a source offer). Signing the acknowledgement accepts a binary that was never fully analysed.' },
  katana: { proposed: 'needs-owner-decision', stage: 'single binary — bytes NOT on this Mac (re-download from the recorded URL, accepted only if the sha256 matches)', missing: ['Go module notices (some modules commonly MPL-2.0: source offer)', 'a full Armor scan of the binary'],
    rec: 'Recommend holding until the Go module notices exist. Signing the acknowledgement accepts a binary that was never fully analysed.' },
  nuclei: { proposed: 'needs-owner-decision', stage: 'single binary — bytes NOT on this Mac (re-download from the recorded URL, accepted only if the sha256 matches)', missing: ['Go module notices for 379 modules (several commonly MPL-2.0: source offer)', 'a full Armor scan of the 120 MB+ binary', 'a curated nuclei-templates subset (MIT) — nuclei is not useful without templates'],
    rec: 'Recommend holding until the module notices and a curated template set exist. Signing the acknowledgement accepts a binary that was never fully analysed.' },
  hashcat: { proposed: 'needs-owner-decision', stage: 'SOURCE tree — nothing built', missing: ['a build (Metal backend)', 'licence files for three bundled deps (scrypt-jane, yescrypt, ztex-bitstreams)'],
    rec: 'Recommend holding. Source only; 11 critical rows (Docker recipes, CI and tools/install_dependencies.sh — pipe-to-interpreter installers, classified suspicious-owner-review, which must never run); dependency licence evidence incomplete.' },
  'temurin-jdk': { proposed: 'needs-owner-decision', stage: 'Armor\'s own engine JDK (Ghidra) — not a Little Brother toolkit tool; the app build takes it via SCRIPTURE_JDK_HOME', missing: ['a source offer: point to Adoptium\'s OpenJDK25U-jdk-sources_25.0.5_8.tar.gz (same release)', 'reading the one legal/ file that matched an EULA-like phrase'], copyleft: 'GPL-2.0-only WITH Classpath-exception-2.0: ship legal/ unchanged and offer the corresponding source.',
    rec: 'Recommend signing if you accept GPL-2.0+Classpath-exception with Adoptium\'s published source as the source offer. The critical rows are the JDK\'s own process-launch code (jspawnhelper, ProcessImpl.forkAndExec, JDWP transport) — expected for a JVM.' },
  node: { proposed: 'needs-owner-decision', stage: 'runtime — staged by the build through SCRIPTURE_NODE_DIST (runtime-admission.mjs), not the toolkit; bytes NOT on this Mac', missing: ['reading the GPL-mentioning section of the aggregated LICENSE (expected to be a build-tool notice, not a shipped GPL component)', 'a full Armor scan of bin/node (Ghidra timeout on this host)'],
    rec: 'Recommend signing if you accept shipping bin/node without a full analysis: it is the official nodejs.org build, OpenPGP-verified. Armor ships only bin/node + LICENSE (npm/corepack are not shipped).' },
  'python-runtime': { proposed: 'needs-owner-decision', stage: 'runtime for the card (portable runtimes) — not staged by the macOS app build; bytes NOT on this Mac', missing: ['either drop pip/ensurepip, or ship certifi\'s MPL-2.0 source', 'third-party notices under python/share or the PSF LICENSE.txt'], copyleft: 'MPL-2.0 (certifi, vendored by pip): file-level copyleft — make those files\' source available.',
    rec: 'Recommend signing only together with removing pip/ensurepip (or shipping certifi\'s source). The critical rows are interpreter capabilities (Tcl exec, pydoc/pager/trace launching processes) — expected for a runtime, but read them.' },
};

// ---------------------------------------------------------------------------------------------------------------
function args(argv) { const f = {}; for (let i = 0; i < argv.length; i++) if (argv[i].startsWith('--')) f[argv[i].slice(2)] = argv[i + 1] && !argv[i + 1].startsWith('--') ? argv[++i] : true; return f; }

/** Index regular files under dir by sha256 (skips links; size-capped so a huge tree is not re-hashed needlessly). */
function hashIndex(dir, { maxBytes = 64 * 1024 * 1024 } = {}) {
  const idx = new Map();
  if (!dir || !fs.existsSync(dir)) return idx;
  const walk = (d) => { for (const e of fs.readdirSync(d, { withFileTypes: true })) { const p = path.join(d, e.name); if (e.isSymbolicLink()) continue; if (e.isDirectory()) walk(p); else if (e.isFile() && fs.statSync(p).size <= maxBytes) { const h = sha256(p); if (!idx.has(h)) idx.set(h, []); idx.get(h).push(p); } } };
  walk(dir); return idx;
}

function goModules(file) {
  const r = spawnSync('go', ['version', '-m', file], { encoding: 'utf8', env: { ...process.env, GOTOOLCHAIN: 'local', GOPROXY: 'off', GOFLAGS: '', GONOSUMDB: '', GOWORK: 'off' }, timeout: 60000 });
  if (r.status !== 0) return null;
  const lines = r.stdout.split('\n');
  const goVersion = lines[0]?.split(':').pop().trim();
  const deps = lines.filter((l) => /^\s+dep\s/.test(l)).map((l) => { const [, , p, v] = l.split(/\s+/); return `${p}@${v}`; });
  const main = lines.find((l) => /^\s+mod\s/.test(l))?.trim().split(/\s+/).slice(1, 3).join('@') ?? null;
  return { source: `go version -m (offline, ${spawnSync('go', ['version'], { encoding: 'utf8' }).stdout.trim()}) on the gated binary`, goVersion, main, count: deps.length, modules: deps };
}
const COMMONLY_MPL = /^github\.com\/(hashicorp\/|go-sql-driver\/mysql@|gosimple\/)/;

function severityCounts(findings) { const c = Object.fromEntries(SEV.map((s) => [s, 0])); for (const f of findings) c[f.severity] = (c[f.severity] ?? 0) + 1; return c; }
const fmtCounts = (c) => SEV.filter((s) => c[s]).map((s) => `${s} ${c[s]}`).join(', ') || 'none';
const short = (h) => `${h.slice(0, 12)}…`;

function provenanceText(rec) {
  const d = decide(rec, {});
  const hard = d.status === 'quarantined' && d.releasable === false;
  const sigs = (rec.signatures ?? []).map((s) => `${s.kind}: ${s.status}${s.publisherSigns ? ' (publisher signs)' : ''}${s.signer?.signerUser ? ` — ${s.signer.signerUser}` : ''}`).join('; ') || 'none recorded';
  return { hard, hardReasons: hard ? d.reasons.filter((r) => !(rec.scans ?? []).some((s) => r.startsWith(`${s.path}:`))) : [], checksum: `${rec.checksum?.status ?? 'missing'}${rec.checksum?.checksumSource ? ` against ${rec.checksum.checksumSource}` : ''}${rec.checksum?.detail ? ` (${rec.checksum.detail})` : ''}`, sigs };
}

export function buildReview({ inventoryFile = path.join(HERE, 'inventory.json'), out, payloadRoot = null, gomodsFile = null, date = new Date().toISOString().slice(0, 10) } = {}) {
  if (!out || fs.existsSync(out)) throw new Error(`--out must name a NEW folder (${out})`);
  const invText = fs.readFileSync(inventoryFile, 'utf8'); const inv = JSON.parse(invText);
  if (inv.schema !== INVENTORY_SCHEMA) throw new Error('not a supply-gate inventory');
  const matrix = JSON.parse(fs.readFileSync(path.join(HERE, 'licence-matrix-2026-11-17.json'), 'utf8'));
  const cls = JSON.parse(fs.readFileSync(path.join(HERE, 'findings-classification-2026-11-17.json'), 'utf8'));
  // Classification rows are not always at the gate's granularity (e.g. one '(whole file)' row per rule): join exact
  // (file sha256 + rule + location), else by file + rule, else by file (most cautious class of that file wins).
  const PRI = ['suspicious-owner-review', 'false-positive-not-fixed', 'true-capability-expected', 'gate-fact-not-a-behaviour', 'false-positive-fixed'];
  const clsIdx = new Map(); const ruleIdx = new Map(); const fileIdx = new Map();
  const better = (a, b) => (a == null || PRI.indexOf(b) < PRI.indexOf(a) ? b : a);
  for (const r of cls.rows) {
    clsIdx.set(`${r.sha256}|${r.rule}|${r.location}`, r.class);
    ruleIdx.set(`${r.sha256}|${r.rule}`, better(ruleIdx.get(`${r.sha256}|${r.rule}`), r.class));
    if (!fileIdx.has(r.sha256)) fileIdx.set(r.sha256, new Set()); fileIdx.get(r.sha256).add(r.class);
  }
  const classify = (f) => { const rule = f.rule.replace(/^partial:/, '');
    for (const [k, how] of [[`${f.file_sha256}|${f.rule}|${f.location}`, 'exact'], [`${f.file_sha256}|${rule}|${f.location}`, 'exact']]) if (clsIdx.has(k)) return { class: clsIdx.get(k), how };
    for (const k of [`${f.file_sha256}|${f.rule}`, `${f.file_sha256}|${rule}`]) if (ruleIdx.has(k)) return { class: ruleIdx.get(k), how: 'same file+rule' };
    if (fileIdx.has(f.file_sha256)) return { class: `file-level: ${[...fileIdx.get(f.file_sha256)].sort((a, b) => PRI.indexOf(a) - PRI.indexOf(b)).join(' + ')}`, how: 'same file, other rule' };
    return { class: null, how: null }; };
  const gomods = gomodsFile && fs.existsSync(gomodsFile) ? JSON.parse(fs.readFileSync(gomodsFile, 'utf8')) : {};
  const existingDrafts = path.join(HERE, 'drafts-2026-11-18');

  const entries = [];
  for (const [tool, ps] of Object.entries(inv.tools)) {
    const r = ps['darwin-arm64'];
    if (r?.gate?.status === 'quarantined' && K[tool]) entries.push({ name: tool, tool, platform: 'darwin-arm64', rec: r, full: true });
  }
  for (const tool of RUNTIMES) for (const [platform, r] of Object.entries(inv.tools[tool] ?? {})) if (platform !== 'darwin-arm64' && r?.gate?.status === 'quarantined') entries.push({ name: `${tool}@${platform}`, tool, platform, rec: r, full: false });
  const unknown = Object.entries(inv.tools).filter(([t, ps]) => ps['darwin-arm64']?.gate?.status === 'quarantined' && !K[t]).map(([t]) => t);

  fs.mkdirSync(out, { recursive: true });
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'owner-review-copy-'));
  const summary = [];
  try {
    for (const e of entries) {
      const { tool, platform, rec } = e; const k = K[tool]; const m = matrix.tools.find((x) => x.tool === tool);
      const ed = path.join(out, e.name); fs.mkdirSync(ed);
      const payload = payloadRoot ? path.join(payloadRoot, tool) : null;
      const idx = e.full ? hashIndex(payload) : new Map();
      const archiveScan = (rec.scans ?? []).find((s) => s.path.startsWith('(archive) '));
      const artifactLocal = archiveScan ? (idx.get(rec.origin?.sha256) ?? [])[0] ?? null : null;
      // ---- evidence: every licence/notice file the gate recorded from the artifact (+ the matrix's restriction files)
      const evMap = new Map();
      const add = (p, s, size, source) => { if (!p || !/^[a-f0-9]{64}$/.test(s ?? '')) return; const key = `${p}|${s}`; if (!evMap.has(key)) evMap.set(key, { path: p, sha256: s, ...(size ? { size } : {}), source }); };
      if (tool === 'node') for (const x of rec.licence?.evidence ?? []) add(x.path, x.sha256, x.size, 'gate record licence.evidence (Armor ships only bin/node + LICENSE)');
      else {
        for (const x of rec.licence?.evidence ?? []) add(x.path, x.sha256, x.size, 'gate record licence.evidence');
        for (const x of rec.notices ?? []) add(x.path, x.sha256, x.size, 'gate record notices (read from the artifact)');
        // matrix evidence only where the gate scanned that very file (same path AND sha256) in THIS artifact — the
        // 2026-11-17 matrix predates some re-gated versions (e.g. python 3.13 -> 3.15), whose files must not be cited.
        const scanned = new Set((rec.scans ?? []).map((x) => `${x.path}|${x.sha256}`));
        if (e.full) for (const x of m?.evidence ?? []) if (scanned.has(`${x.path}|${x.sha256}`) || (rec.notices ?? []).some((n) => n.path === x.path && n.sha256 === x.sha256)) add(x.path, x.sha256, x.size, 'licence matrix 2026-11-17 (file scanned in this artifact)');
      }
      const evidence = [...evMap.values()].map((x) => {
        const hits = idx.get(x.sha256) ?? [];
        const hit = hits.find((p) => p.endsWith(x.path.split('/').pop()));
        return { ...x, localCheck: hit ? `re-hashed OK: ${hit}` : artifactLocal ? 'NOT found in the local payload (recorded by the gate)' : 'artifact bytes not present locally (sha256 as recorded by the gate)' };
      });
      // ---- artifact + Go modules
      let modules = null;
      const goBin = (rec.scans ?? []).find((s) => s.scan?.cls === 'binary' && (s.path === tool || s.path.endsWith(`/${tool}`)));
      const local = goBin ? (idx.get(goBin.sha256) ?? [])[0] : null;
      if (local && e.full) modules = goModules(local);
      if (!modules && gomods[tool]?.deps) modules = { source: 'go build info parsed from the gated binary on 2026-11-17 (armor-supply-final gomods.json; binary not on this Mac now)', goVersion: gomods[tool].goVersion, main: `${gomods[tool].main?.path}@${gomods[tool].main?.version}`, count: gomods[tool].deps.length, modules: gomods[tool].deps };
      if (!modules && m?.goModules) modules = { source: 'licence matrix 2026-11-17 (Go build info; full list not available here)', goVersion: m.goModules.goVersion, count: m.goModules.modules, modules: null, commonlyMPL2: m.goModules.modulesCommonlyMPL2 };
      if (modules && modules.modules) modules.commonlyMPL2 = modules.modules.filter((x) => COMMONLY_MPL.test(x));
      // ---- findings
      const findings = findingsToAcknowledge(rec.scans ?? []);
      const counts = severityCounts(findings);
      const withClass = findings.map((f) => { const c = classify(f); return { ...f, class: c.class, classMatch: c.how }; });
      const classCounts = {}; for (const f of withClass) { const c = f.classMatch === 'same file, other rule' ? 'file classified, not this rule' : (f.class ?? 'unclassified'); classCounts[c] = (classCounts[c] ?? 0) + 1; }
      const prov = provenanceText(rec);
      const obligations = [rec.obligations, rec.licence?.obligations, m?.noticeObligations ? `licence matrix: ${m.noticeObligations}` : null, modules ? `Go: ${GO_NOTE}` : null, k?.copyleft ?? null].filter(Boolean);
      const missing = [...(e.full ? k.missing : ['out of this review\'s darwin-arm64 scope: no admission drafted; the acknowledgement is the existing 2026-11-18 draft']),
        ...(e.full && rec.missingDependencies?.length ? rec.missingDependencies.map((x) => `runtime dependency: ${x}`) : [])];
      const proposal = { schema: PROPOSAL_SCHEMA, tool, platform, version: rec.version ?? null, kind: rec.kind ?? null, upstream: rec.upstream ?? null, artifact_url: rec.origin?.url ?? null,
        artifact_sha256: rec.origin?.sha256 ?? null, artifact_local: artifactLocal ? `re-hashed OK: ${artifactLocal}` : 'not present locally',
        licence: { spdx: rec.licence?.spdx ?? null, class: rec.licence?.class ?? null, ...(rec.licence?.thirdParty ? { thirdParty: rec.licence.thirdParty } : {}), ...(m ? { matrix: m.licence, matrixVerdict: m.redistributionPaidCommercialBundle, matrixWhy: m.why } : {}) },
        evidence, linked_modules: modules, obligations, source_offer: k?.copyleft ?? (modules?.commonlyMPL2?.length ? `MPL-2.0 modules (commonly; verify): ${modules.commonlyMPL2.join(', ')}` : null),
        missing_before_release: missing, stageable_today: e.full ? k.stage : 'n/a (other platform)', proposed_decision: e.full ? k.proposed : null, recommendation: e.full ? k.rec : null,
        not_admissible_by_signature: prov.hard ? prov.hardReasons : [],
        decision: null, decision_note: 'Left for the owner. Signing admission.UNSIGNED.json (owner-ack.mjs sign-batch) records redistribution \'yes\' with EXACTLY this evidence when apply-batch verifies it; not signing (or --exclude) records nothing.',
        generated: date, generator: 'littlebrother/supply/owner-review.mjs (read-only on the inventory)' };
      fs.writeFileSync(path.join(ed, 'licence-proposal.json'), `${JSON.stringify(proposal, null, 2)}\n`);
      // ---- ack draft: exactly draftAck(); for runtimes the existing 2026-11-18 draft must be byte-for-byte that
      const ack = draftAck({ inventoryFile, tool, platform });
      let ackNote = 'draftAck() output';
      if (RUNTIMES.includes(tool)) {
        const ex = path.join(existingDrafts, `${tool}-${platform}.ack.UNSIGNED.json`);
        if (fs.existsSync(ex)) ackNote = canonicalJson(JSON.parse(fs.readFileSync(ex, 'utf8'))) === canonicalJson(ack) ? `identical to the existing drafts-2026-11-18/${path.basename(ex)}` : `REGENERATED: drafts-2026-11-18/${path.basename(ex)} no longer matches the record`;
      }
      fs.writeFileSync(path.join(ed, BATCH_DRAFTS.ack), `${JSON.stringify(ack, null, 2)}\n`);
      // ---- admission draft: draftAdmission() on a throw-away COPY whose licence is 'yes' with exactly this evidence
      let admNote = 'not drafted';
      if (e.full && evidence.length) {
        const copy = JSON.parse(invText); copy.tools[tool][platform].licence = { ...(copy.tools[tool][platform].licence ?? {}), redistribution: 'yes', evidence: evidence.map(({ path: p, sha256: s }) => ({ path: p, sha256: s })) };
        const cf = path.join(tmp, `${e.name}.inventory.COPY.json`); fs.writeFileSync(cf, JSON.stringify(copy));
        const adm = draftAdmission({ inventoryFile: cf, tool, platform }); fs.rmSync(cf);
        if (canonicalJson(adm) !== canonicalJson(admissionDraftFor(rec, proposal))) throw new Error(`${tool}: draftAdmission and admissionDraftFor disagree`);
        fs.writeFileSync(path.join(ed, BATCH_DRAFTS.admission), `${JSON.stringify(adm, null, 2)}\n`);
        admNote = `draftAdmission() on an inventory COPY with licence 'yes' + ${evidence.length} evidence file(s)`;
      } else if (e.full) admNote = 'NOT drafted: no licence evidence in the artifact';
      // ---- findings.md
      const fl = [`# ${tool} ${rec.version ?? ''} (${platform}) — every finding the acknowledgement covers`, '', `Artifact sha256 \`${rec.origin?.sha256}\`. ${findings.length} row(s): ${fmtCounts(counts)}. Class = 2026-11-17 classification (findings-classification-2026-11-17.json), joined on file sha256 + rule + location ("exact"), else file + rule, else file (most cautious class of that file); "unclassified" = no classification row for these exact bytes (e.g. bytes re-gated after 2026-11-17).`, '',
        '| # | Severity | Rule | File | Location | Class (match) |', '|---|---|---|---|---|---|',
        ...withClass.map((f, i) => `| ${i + 1} | ${f.severity} | ${f.rule} | ${String(f.path).replace(/\|/g, '\\|')} | ${String(f.location).replace(/\|/g, '\\|').slice(0, 160)} | ${f.class ? `${f.class} (${f.classMatch})` : 'unclassified'} |`)];
      fs.writeFileSync(path.join(ed, 'findings.md'), `${fl.join('\n')}\n`);
      summary.push({ e, k, rec, proposal, counts, classCounts, withClass, prov, ackNote, admNote, modules, digest: proposalDigest(proposal), hasAdm: fs.existsSync(path.join(ed, BATCH_DRAFTS.admission)) });
    }
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
  if (sha256(inventoryFile) !== createHash('sha256').update(invText).digest('hex')) throw new Error('inventory changed while the review was generated');
  writeReviewMd(out, summary, { date, unknown });
  writeSignOnce(out, summary, { date });
  return { entries: summary.length, full: summary.filter((s) => s.e.full).length, admissions: summary.filter((s) => s.hasAdm).length, unknown };
}

function writeReviewMd(out, S, { date, unknown }) {
  const full = S.filter((s) => s.e.full); const extra = S.filter((s) => !s.e.full);
  const L = [];
  L.push(`# Little Brother toolkit — owner review (${date})`, '');
  L.push(`**What this is.** Everything drafted for your one sitting: per tool a licence proposal with its evidence, an UNSIGNED scan acknowledgement (exactly what \`owner-ack.mjs draftAck\` produces) and, where licence evidence exists, an UNSIGNED admission (exactly what \`draftAdmission\` produces once the licence decision is 'yes' with that evidence). Nothing here is signed, decided or recorded. The real inventory (\`littlebrother/supply/inventory.json\`) was only read. How to sign: \`SIGN-ONCE.md\`.`, '');
  L.push(`**True count.** ${full.length} darwin-arm64 records are quarantined, not 16: ${full.filter((s) => !RUNTIMES.includes(s.e.tool)).length} tools (${full.filter((s) => !RUNTIMES.includes(s.e.tool)).map((s) => s.e.tool).join(', ')}) plus the 2 runtimes (node, python-runtime). The signing set also carries the ${extra.length} existing runtime acknowledgement drafts for the other platforms (${extra.map((s) => s.e.name).join(', ')}) — acknowledgement only, no admission. ghidra (Armor's own engine, platform "all") is outside this set.${unknown.length ? ` Not covered (no reviewer entry): ${unknown.join(', ')}.` : ''}`, '');
  L.push(`**What signing can and cannot do.** Three tools cannot be admitted by any signature because their provenance fails (ffuf, john, clamav): apply-batch refuses them. A signed admission records a licence 'yes' only with the exact evidence listed in that tool's licence-proposal.json. Only single-binary tools can be packaged in today's toolkit layout, and of those only gobuster has both local bytes and admissible evidence (see "Stageable today").`, '');
  L.push('## Summary', '', '| # | Tool | Version | Provenance | Findings to acknowledge | Licence (SPDX / class) | Admission drafted | Stageable today | Recommendation |', '|---|---|---|---|---|---|---|---|---|');
  full.forEach((s, i) => {
    const recWord = /^Recommend NOT/.test(s.k.rec) ? '**do not ship**' : /^Recommend signing/.test(s.k.rec) ? 'sign (with conditions)' : /^Owner\/legal/.test(s.k.rec) ? 'owner/legal choice' : 'hold';
    L.push(`| ${i + 1} | ${s.e.tool} | ${s.rec.version} | ${s.prov.hard ? '**FAILS (not acknowledgeable)**' : 'verified'} | ${s.withClass.length} (${fmtCounts(s.counts)}) | ${s.rec.licence?.spdx ?? '?'} / ${s.rec.licence?.class ?? '?'} | ${s.hasAdm ? `yes (${s.proposal.evidence.length} file${s.proposal.evidence.length === 1 ? '' : 's'})` : '**no** — no evidence'} | ${s.k.stage.split(' — ')[0]} | ${recWord} |`);
  });
  L.push('', 'Severity "gate" = a coverage fact (file not analysed / not fully analysed), not an observed behaviour. Every finding with its location is in `<tool>/findings.md`.', '');
  for (const s of full) {
    const { e, rec, proposal, prov } = s;
    L.push(`## ${e.tool} ${rec.version}`, '');
    L.push(`- **Upstream:** ${rec.upstream ?? '?'} — artifact ${rec.origin?.url ?? '?'}`);
    L.push(`- **Artifact sha256:** \`${rec.origin?.sha256}\` (${proposal.artifact_local})`);
    L.push(`- **Provenance:** checksum ${prov.checksum}; signatures: ${prov.sigs}. ${prov.hard ? `**Not acknowledgeable — the gate refuses this tool whatever is signed:** ${prov.hardReasons.join('; ')}` : 'Clears the provenance part of the gate.'}`);
    L.push(`- **Scan findings to acknowledge:** ${s.withClass.length} — ${fmtCounts(s.counts)}. By class: ${Object.entries(s.classCounts).map(([c, n]) => `${c} ${n}`).join(', ')}.`);
    const isGateBin = (f) => f.severity === 'gate' && /^verdict:(unscanned|executable-not-analysed)/.test(f.rule) && !(/\/(test|tests|t|fuzz|corpus|testdata)\//.test(f.path));
    const crit = s.withClass.filter((f) => f.severity === 'critical' || f.class === 'suspicious-owner-review' || isGateBin(f));
    if (crit.length) { L.push(`- **Critical / owner-review / not-analysed rows (read these):**`); for (const f of crit.slice(0, 15)) L.push(`  - ${f.severity} \`${f.rule}\` in \`${f.path}\` at \`${String(f.location).slice(0, 120)}\`${f.class ? ` — ${f.class}` : ''}`); if (crit.length > 15) L.push(`  - … ${crit.length - 15} more in findings.md`); }
    const notCrit = s.withClass.filter((f) => !crit.includes(f));
    if (notCrit.length) L.push(`- **Other rows:** ${notCrit.length}, e.g. ${notCrit.slice(0, 3).map((f) => `${f.severity} \`${f.rule}\` @ \`${String(f.path).split('/').pop()}\`:\`${String(f.location).slice(0, 60)}\``).join('; ')} — full list in \`${e.name}/findings.md\`.`);
    L.push(`- **Licence:** ${rec.licence?.spdx ?? '?'} (class ${rec.licence?.class ?? '?'}).${proposal.licence.matrix ? ` Licence matrix: ${proposal.licence.matrix} — verdict ${proposal.licence.matrixVerdict}.` : ''}`);
    if (proposal.source_offer) L.push(`- **Source-offer / copyleft duty:** ${proposal.source_offer}`);
    if (s.modules) L.push(`- **Linked Go modules:** ${s.modules.count} (${s.modules.goVersion ?? '?'}; source: ${s.modules.source}).${s.modules.commonlyMPL2?.length ? ` Commonly MPL-2.0 (verify): ${s.modules.commonlyMPL2.join(', ')}.` : ' None of the commonly-MPL-2.0 names.'} Full list in licence-proposal.json.`);
    L.push(`- **Obligations:** ${proposal.obligations.join(' | ')}`);
    L.push(`- **Licence evidence the admission binds to (${proposal.evidence.length}):** ${proposal.evidence.length ? proposal.evidence.slice(0, 6).map((x) => `\`${x.path}\` ${short(x.sha256)} (${x.localCheck.startsWith('re-hashed OK') ? 're-hashed OK' : x.localCheck.startsWith('artifact bytes') ? 'as recorded; bytes not on this Mac' : x.localCheck.split(' (')[0]})`).join('; ') + (proposal.evidence.length > 6 ? `; … ${proposal.evidence.length - 6} more` : '') : '**none — no licence file in the artifact**'}`);
    L.push(`- **Still missing before release:** ${proposal.missing_before_release.join('; ')}`);
    L.push(`- **Stageable today:** ${s.k.stage}`);
    L.push(`- **Drafts:** ack — ${s.ackNote}; admission — ${s.admNote}. Proposal digest \`${s.digest}\` (bound into the signed admission's statement).`);
    L.push(`- **Proposed licence verdict:** ${proposal.proposed_decision} (the \`decision\` field is left null for you).`);
    L.push(`- **Recommendation:** ${s.k.rec}`, '');
  }
  if (extra.length) {
    L.push('## Runtime acknowledgements for the other platforms (existing drafts, acknowledgement only)', '', '| Entry | Version | Findings | Draft |', '|---|---|---|---|');
    for (const s of extra) L.push(`| ${s.e.name} | ${s.rec.version} | ${s.withClass.length} (${fmtCounts(s.counts)}) | ${s.ackNote} |`);
    L.push('', 'Signing these releases the scan findings only (state owner-released); without an admission none of them is admitted for packaging.', '');
  }
  fs.writeFileSync(path.join(out, 'REVIEW.md'), `${L.join('\n')}\n`);
}

function writeSignOnce(out, S, { date }) {
  const notRec = S.filter((s) => s.e.full && /^Recommend NOT/.test(s.k.rec)).map((s) => s.e.tool);
  const total = S.reduce((a, s) => a + 1 + (s.hasAdm ? 1 : 0), 0);
  const kept = S.filter((s) => !notRec.includes(s.e.tool));
  const keptDrafts = kept.reduce((a, s) => a + 1 + (s.hasAdm ? 1 : 0), 0);
  const rel = 'littlebrother/supply/owner-review-' + date;
  const L = [`# Sign once — the owner's exact commands (${date})`, '',
    'Run from the `scripture-armor/` folder of the repository, in a normal Terminal (the passphrase is read without echo). Every step is your own act; no agent runs any of it. Read `REVIEW.md` first.', '',
    '## 0. One time only: your key (skip if you already have one)', '', '```sh',
    'mkdir -p ~/scripture-owner-key && chmod 700 ~/scripture-owner-key',
    'node littlebrother/supply/owner-ack.mjs keygen --private ~/scripture-owner-key/owner-ack.key',
    '#   -> prints the key fingerprint; asks for a passphrase of at least 12 characters (keep it; it is never stored)',
    'cp ~/scripture-owner-key/owner-ack.key.pub.pem littlebrother/supply/owner-ack-key.pub.pem   # install the PUBLIC key (pins it)',
    'git add littlebrother/supply/owner-ack-key.pub.pem && git commit -m "supply gate: pin the owner acknowledgement key"', '```', '',
    'Keep `~/scripture-owner-key/owner-ack.key` off the repository and off any shared drive; only the `.pub.pem` is committed.', '',
    '## 1. Sign everything in one sitting', '',
    `The command shows a summary (every tool, its finding counts, and every licence decision being made), then asks you to type one confirmation line. One passphrase entry signs the whole batch.`, '',
    `As recommended (leaves the tools recommended NOT to ship unsigned: ${notRec.join(', ')}):`, '', '```sh',
    `node littlebrother/supply/owner-ack.mjs sign-batch --dir ${rel} \\`,
    '  --private ~/scripture-owner-key/owner-ack.key --by "<your name>" \\',
    '  --statement "I reviewed REVIEW.md and every finding listed in each acknowledgement; I accept the licence obligations in each licence-proposal.json" \\',
    `  --exclude ${notRec.join(',')}`,
    `#   type at the prompt exactly: SIGN ${keptDrafts} DRAFTS FOR ${kept.length} ENTRIES`, '```', '',
    `To sign everything instead, drop the \`--exclude\` line (the prompt then asks for \`SIGN ${total} DRAFTS FOR ${S.length} ENTRIES\`). Signing an admission IS the licence decision 'yes' for that tool; signing ffuf, john or clamav changes nothing (provenance refuses them).`, '',
    '## 2. Apply (records only what verifies under your pinned key)', '', '```sh',
    `node littlebrother/supply/owner-ack.mjs apply-batch --dir ${rel}`,
    '#   prints per tool: admitted / security-released / refused (with reasons) / not-signed',
    `git add littlebrother/supply/inventory.json ${rel} && git commit -m "supply gate: owner-signed acknowledgements and admissions (${date})"`, '```', '',
    '## 3. Build with the admitted tools and rerun the product-flow gate', '', '```sh',
    'S=/private/tmp/claude-502/-Users-robbiebrown/22865811-f7f2-4b38-a5ec-e1da526780da/scratchpad',
    '$S/heavy-run.sh stage-toolkit-and-gate 3600 test/release/stage-toolkit-and-gate.sh \\',
    '  --payload-dir $S/lb-supply/stage/quarantine --scratch $S/stage-toolkit --evidence ~/Documents/Codex/2026-11-16/grok-handoff/proofs/release-readiness-2026-11-17/product-flow-toolkit', '```', '',
    'The script assembles the toolkit only from tools the gate now admits (re-verifying security, provenance, licence and your admission for the exact bytes), builds the unsigned candidate with it, runs `test/release/run-product-flow.sh`, and deletes the build afterwards. The payload folder is the scratch quarantine; bytes that are not there (nuclei, httpx, subfinder, katana) must first be re-downloaded from their recorded official URL and are accepted only if their sha256 equals the inventory record.', '',
    '## What will still not be clean after signing', '',
    '- The product-flow check after "ships a verified Little Brother toolkit" runs an `http-probe` plan, which needs a shippable `curl` in the toolkit. None of the reviewed tools is curl (macOS `/usr/bin/curl` is a system binary that is never shipped), so that run step will be reported unavailable until a separately licensed curl build is gated and admitted.',
    '- Go module notices are missing for every Go tool (assembly marks `releaseReady: false` while `notices.status` is missing).',
    '- Two unit tests assert that NO owner key exists in the tree (they guard against an agent creating one): `test/lb-assemble.test.mjs` ("no owner key exists; none was created") and `test/runtime-admission.test.mjs` ("no owner acknowledgement key may be created by an agent"). Once you pin your key they fail by design; they should then be changed to assert your key\'s fingerprint (printed by keygen) instead.',
    '- Only gobuster is packageable from this set today: the other single-binary tools either fail provenance (ffuf), have no licence text (dalfox) or are not on this Mac (nuclei, httpx, subfinder, katana); script trees, source trees, the ClamAV pkg, the JDK and the runtimes have no place in the one-executable-per-tool toolkit layout.', ''];
  fs.writeFileSync(path.join(out, 'SIGN-ONCE.md'), `${L.join('\n')}\n`);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const f = args(process.argv.slice(2));
  try {
    const r = buildReview({ out: f.out && path.resolve(f.out), payloadRoot: f['payload-root'] ? path.resolve(f['payload-root']) : null, gomodsFile: f.gomods ? path.resolve(f.gomods) : null, ...(f.inventory ? { inventoryFile: path.resolve(f.inventory) } : {}), ...(f.date ? { date: f.date } : {}) });
    process.stdout.write(`${JSON.stringify(r, null, 2)}\n`);
  } catch (e) { process.stderr.write(`${e.message}\n`); process.exitCode = 1; }
}
