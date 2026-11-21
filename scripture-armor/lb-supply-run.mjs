// lb-supply-run.mjs — drive Little Brother's supply recipes through lb-supply-gate.mjs (2026-11-17).
//
//   node lb-supply-run.mjs --staging <scratch dir> --tool <name> [--openpgp <OpenPGP.js dist/node/openpgp.mjs>]
//        [--ghidra-home <dir> --jdk-home <dir>] [--lock <heavy.lock dir>] [--keep-archive] [--inventory <file>]
//        [--partial-on-engine-error]   (attach a labelled load-only PARTIAL record beside an unscanned-engine-error)
//        [--partial-mode static]       (scan-rules/3 static-table partial: nm/otool in the sandbox, no Ghidra)
//        [--platform <id>]             (recipes exist per platform, e.g. node darwin-arm64 … win-x64)
//        [--ghidra-max-mb N]           (do not hand binaries over N MB to Ghidra: recorded unscanned-engine-error + partial)
//
// For one recipe: fetch (allow-listed origin) -> publisher checksum -> signatures/attestations -> sandboxed extraction ->
// Armor scan of the archive and every executable/library/script -> gate decision -> quarantine or admit -> record in
// littlebrother/supply/inventory.json. Nothing is executed before the scan, nothing quarantined is ever executed, no
// installer is run, nothing is installed. Behavioural tests (sandboxed) run only for ADMITTED tools.
// Recipes live in littlebrother/supply/recipes.mjs. Heavy steps take the shared heavy lock when --lock is given.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import {
  fetchArtifact, verifyChecksum, verifyGhAttestationBundle, verifyPkgSignature, inspectCodeSignature, verifyOpenPgp, extractInSandbox, listTree, needsMemberAnalysis, analyseArchiveMembers, applySignatureExceptions,
  fileKind, armorScan, decide, quarantine, recordInventory, linkedLibraries, OWNER_ACK_KEY_FILE, INVENTORY_FILE, sha256File, findingsToAcknowledge, ghEnv,
  fileRole, sniffsAsScript,
} from './lb-supply-gate.mjs';
import { RECIPES } from './littlebrother/supply/recipes.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const log = (...a) => console.error(`[supply ${new Date().toISOString().slice(11, 19)}]`, ...a);

export function resources() {
  const pressure = Number(execFileSync('/usr/sbin/sysctl', ['-n', 'kern.memorystatus_vm_pressure_level'], { encoding: 'utf8' }).trim());
  const df = execFileSync('/bin/df', ['-k', '/'], { encoding: 'utf8' }).trim().split('\n').pop().split(/\s+/);
  return { pressure, freeGiB: Math.round((Number(df[3]) / 1024 / 1024) * 10) / 10 };
}
async function guard(minFreeGiB = 5) {
  for (;;) {
    const r = resources();
    if (r.pressure >= 4) { log(`memory pressure critical (${r.pressure}); pausing`); await new Promise((s) => setTimeout(s, 30000)); continue; }
    if (r.freeGiB < minFreeGiB) throw new Error(`refusing heavy step: only ${r.freeGiB} GiB free (< ${minFreeGiB})`);
    return r;
  }
}
async function withLock(lock, what, fn) {
  if (!lock) return fn();
  for (;;) { try { fs.mkdirSync(lock); break; } catch { await new Promise((s) => setTimeout(s, 15000)); } }
  fs.writeFileSync(path.join(lock, 'owner'), `supply ${what}\n`);
  try { return await fn(); } finally { fs.rmSync(lock, { recursive: true, force: true }); }
}

/** git blob sha1 of a file (to match an extracted tag archive against the GitHub tree of that tag). */
const gitBlob = (p) => { const b = fs.readFileSync(p); return createHash('sha1').update(`blob ${b.length}\0`).update(b).digest('hex'); };
function ghJson(args) { return JSON.parse(execFileSync('gh', ['api', ...args], { encoding: 'utf8', maxBuffer: 256 * 1024 * 1024, env: ghEnv() })); }

/** Verify an extracted GitHub tag archive file-by-file against the git tree of that tag (GitHub API). */
export function verifyGitTree(tree, { repo, tag, stripPrefix }) {
  const ref = ghJson([`repos/${repo}/git/refs/tags/${tag}`]);
  let commit = ref.object.sha; let tagObject = null;
  if (ref.object.type === 'tag') { tagObject = ghJson([`repos/${repo}/git/tags/${ref.object.sha}`]); commit = tagObject.object.sha; }
  const c = ghJson([`repos/${repo}/git/commits/${commit}`]);
  const t = ghJson([`repos/${repo}/git/trees/${c.tree.sha}?recursive=1`]);
  if (t.truncated) return { status: 'unverifiable', detail: 'GitHub tree listing truncated' };
  const blobs = new Map(t.tree.filter((e) => e.type === 'blob').map((e) => [e.path, e.sha]));
  const mismatched = []; const extra = []; let matched = 0;
  for (const f of tree.files) {
    const rel = f.path.split(path.sep).slice(stripPrefix ? 1 : 0).join('/');
    const want = blobs.get(rel);
    if (!want) { if (rel !== 'pax_global_header') extra.push(rel); continue; }
    if (gitBlob(path.join(tree.root, f.path)) === want) { matched++; blobs.delete(rel); } else mismatched.push(rel);
  }
  // Symlinks in git are blobs too; account for them so they are not reported missing.
  for (const l of tree.links) { const rel = l.path.split(path.sep).slice(stripPrefix ? 1 : 0).join('/'); blobs.delete(rel); }
  const missing = [...blobs.keys()];
  const ok = !mismatched.length && !extra.length;
  return { status: ok ? 'verified' : 'mismatch', algo: 'git-blob-sha1 (per file)', checksumSource: `GitHub git tree ${c.tree.sha} of ${repo} tag ${tag} (commit ${commit})`, matched, mismatched, extra, missingFromArchive: missing.length, commit,
    tagSignature: tagObject ? { verified: tagObject.verification?.verified ?? false, reason: tagObject.verification?.reason ?? null, tagger: tagObject.tagger?.name ?? null } : null,
    commitSignature: { verified: c.verification?.verified ?? false, reason: c.verification?.reason ?? null } };
}

async function fetchText(tool, url, dir, name) {
  const dest = path.join(dir, name);
  const rec = await fetchArtifact(tool, url, dest);
  return { rec, text: fs.readFileSync(dest, 'utf8'), file: dest };
}

/**
 * Steps 2-3 of the gate for one recipe: publisher checksum and signatures/attestations, fetched fresh from the recipe's
 * allow-listed official URLs into `dl`. Returns { checksum, signatures, _checksumFile }. git-tree / git-tag checks are
 * completed after extraction by finishTreeProvenance(). Read-only with respect to the inventory.
 */
export async function verifyProvenance(r, { dl, artifactFile, origin, openpgp = null }) {
  const entry = { origin, signatures: [] };
  const ck = r.checksum;
  if (ck.type === 'file') {
    const { rec, text, file } = await fetchText(r.tool, ck.url, dl, ck.name);
    entry.checksum = { ...verifyChecksum(origin, text, { name: r.artifact.name, checksumSource: ck.url }), checksumFileSha256: rec.sha256 };
    entry._checksumFile = file;
  } else if (ck.type === 'github-digest') {
    const a = ghJson([`repos/${ck.repo}/releases/tags/${ck.tag}`]).assets.find((x) => x.name === r.artifact.name);
    const want = a?.digest?.replace(/^sha256:/, '');
    entry.checksum = want ? (want === origin.sha256 ? { status: 'verified', algo: 'sha256', checksumSource: `GitHub release asset digest for ${ck.repo}@${ck.tag}/${r.artifact.name} (publisher has no checksum file; digest computed by GitHub at upload)`, expected: want } : { status: 'mismatch', expected: want, actual: origin.sha256, checksumSource: 'GitHub release asset digest' }) : { status: 'not-listed', detail: 'no GitHub asset digest' };
    if (ck.alsoReleaseNotes) {
      const body = ghJson([`repos/${ck.repo}/releases/tags/${ck.tag}`]).body ?? '';
      entry.checksum.releaseNotesSha256 = body.includes(origin.sha256) ? 'listed in release notes (matches)' : 'NOT found in release notes';
      if (!body.includes(origin.sha256)) entry.checksum.status = 'mismatch';
      else entry.checksum.checksumSource = `publisher release notes of ${ck.repo}@${ck.tag} (SHA-256 line) + GitHub asset digest`;
    }
  } else if (ck.type === 'pypi') {
    const meta = await fetchText(r.tool, `https://pypi.org/pypi/${ck.project}/${r.version}/json`, dl, 'pypi.json');
    const u = JSON.parse(meta.text).urls.find((x) => x.filename === r.artifact.name);
    entry.checksum = u ? (u.digests.sha256 === origin.sha256 ? { status: 'verified', algo: 'sha256', checksumSource: `PyPI JSON API digest (pypi.org/pypi/${ck.project}/${r.version}/json)`, expected: u.digests.sha256 } : { status: 'mismatch', expected: u.digests.sha256, actual: origin.sha256 }) : { status: 'not-listed' };
  } else if (ck.type === 'git-tree') {
    entry.checksum = { status: 'pending-extraction', checksumSource: `git tree of ${ck.repo}@${ck.tag}` };
  } else if (ck.type === 'signature') {
    entry.checksum = { status: 'pending-signature', checksumSource: 'publisher OpenPGP signature over the exact artifact bytes (no separate checksum file is published)' };
  } else entry.checksum = { status: 'none-published', detail: ck.detail ?? 'publisher publishes no checksum' };

  // 3. signatures / attestations
  for (const s of r.signatures ?? []) {
    // Keychain hold (2026-11-17): attestations are verified from the public API's Sigstore bundle, offline, never via a gh login.
    if (s.type === 'gh-attestation') entry.signatures.push(await verifyGhAttestationBundle(artifactFile, s.repo, { tool: r.tool, work: path.join(dl, 'attestation') }));
    else if (s.type === 'pkg') entry.signatures.push({ ...verifyPkgSignature(artifactFile), publisherSigns: true });
    else if (s.type === 'openpgp') {
      const sig = await fetchArtifact(r.tool, s.sigUrl, path.join(dl, path.basename(new URL(s.sigUrl).pathname)));
      const keys = []; const keyFetchErrors = [];
      for (const [i, k] of s.keyUrls.entries()) {
        try { keys.push((await fetchText(r.tool, k, dl, `key-${i}-${path.basename(new URL(k).pathname)}`)).text); } catch (e) { keyFetchErrors.push(`${k}: ${e.message}`); }
      }
      if (!keys.length) { entry.signatures.push({ kind: 'openpgp', status: 'key-unavailable', publisherSigns: true, signs: s.of, signatureUrl: s.sigUrl, expectFingerprints: s.expectFingerprints ?? null, keyFetchErrors, keyListSource: s.keyListSource ?? null }); continue; }
      const dataFile = s.of === 'checksum' ? entry._checksumFile : artifactFile;
      const v = await verifyOpenPgp({ dataFile, signatureFile: path.join(dl, path.basename(new URL(s.sigUrl).pathname)), keys, openpgpModule: openpgp, cleartext: !!s.cleartext });
      const expect = s.expectFingerprints ?? null;
      if (v.status === 'verified' && expect && !expect.includes(v.signer.signerFingerprint)) { v.status = 'failed'; v.detail = `signer ${v.signer.signerFingerprint} is not one of the publisher's listed keys`; }
      if (v.status === 'unknown-signer' && s.expectFingerprints) v.detail = `signature key ${v.signer?.keyID} = publisher fingerprint ${s.expectFingerprints.join(', ')}, but that public key is not published at any allow-listed key source (${s.keyUrls.join(', ')})`;
      entry.signatures.push({ ...v, keyFetchErrors, publisherSigns: true, signs: s.of, signatureUrl: s.sigUrl, signatureSha256: sig.sha256, keySources: s.keyUrls, keyListSource: s.keyListSource ?? null });
    } else if (s.type === 'git-tag') entry.signatures.push({ kind: 'git-tag-signature', status: 'pending-extraction', repo: s.repo, tag: s.tag });
    else if (s.type === 'none') entry.signatures.push({ kind: s.kind ?? 'publisher-signature', status: 'none-published', detail: s.detail });
  }

  if (ck.type === 'signature') {
    const s = entry.signatures.find((x) => x.kind === 'openpgp' && x.signs === 'artifact');
    entry.checksum = s?.status === 'verified' ? { status: 'verified', algo: 'openpgp-signature', checksumSource: `${s.signatureUrl} verified with key ${s.signer.signerFingerprint}`, sha256: origin.sha256 } : { status: 'not-verified', detail: `artifact signature ${s?.status ?? 'missing'}` };
  }

  return { checksum: entry.checksum, signatures: entry.signatures, _checksumFile: entry._checksumFile };
}

/** After sandboxed extraction: per-file git-tree verification and the git tag/commit signature (GitHub API). */
export function finishTreeProvenance(r, entry, tree) {
  const ck = r.checksum;
  if (ck.type === 'git-tree') {
    entry.checksum = verifyGitTree(tree, { repo: ck.repo, tag: ck.tag, stripPrefix: true });
    const gs = entry.signatures.find((s) => s.kind === 'git-tag-signature');
    if (gs) {
      const ts = entry.checksum.tagSignature; const cs = entry.checksum.commitSignature;
      if (ts?.verified) Object.assign(gs, { status: 'verified', detail: `annotated tag signed by ${ts.tagger}; GitHub verification: ${ts.reason}`, verifier: 'GitHub API tag verification' });
      else if (cs?.verified) Object.assign(gs, { status: 'verified', detail: `tag commit signature verified by GitHub (${cs.reason})`, verifier: 'GitHub API commit verification', note: 'commit signed, tag itself unsigned/lightweight' });
      else Object.assign(gs, { status: 'none-published', detail: `tag ${ts ? `unsigned (${ts.reason})` : 'lightweight'}; commit ${cs?.reason ?? 'unsigned'}` });
    }
  }
}

export async function processRecipe(r, ctx) {
  const slot = r.platform && r.platform !== 'darwin-arm64' ? `${r.tool}-${r.platform}` : r.tool;
  const dl = path.join(ctx.staging, 'dl', slot); const ex = path.join(ctx.staging, 'extract', slot);
  if (fs.existsSync(dl) || fs.existsSync(ex)) throw new Error(`${r.tool}: staging dirs already exist (${dl}); use a fresh staging dir or remove your own previous run`);
  fs.mkdirSync(dl, { recursive: true, mode: 0o700 });
  const entry = { tool: r.tool, displayName: r.displayName ?? r.tool, version: r.version, platform: r.platform, kind: r.kind, recordedAt: new Date().toISOString(),
    licence: r.licence, upstream: r.upstream ?? null, signatures: [], scans: [] };
  const artifactFile = path.join(dl, r.artifact.name);

  // 1. origin
  await guard();
  const big = (r.artifact.approxMB ?? 0) > 50;
  log(`${r.tool}: fetching ${r.artifact.url}`);
  entry.origin = await (big ? withLock(ctx.lock, `download ${r.tool}`, () => fetchArtifact(r.tool, r.artifact.url, artifactFile)) : fetchArtifact(r.tool, r.artifact.url, artifactFile));
  entry.origin.file = r.artifact.name;

  // 2-3. checksum + signatures / attestations (shared with lb-supply-reverify.mjs)
  Object.assign(entry, await verifyProvenance(r, { dl, artifactFile, origin: entry.origin, openpgp: ctx.openpgp }));

  // 4. sandboxed extraction
  await guard();
  const include = r.artifact.extractInclude ?? [];
  const tree = await withLock(ctx.lock, `extract ${r.tool}`, () => extractInSandbox(artifactFile, ex, r.artifact.extract, { include }));
  entry.extraction = { sandbox: 'sandbox-exec: network denied, writes only to the extraction dir', tool: r.artifact.extract, files: tree.files.length, links: tree.links.length, problems: tree.problems, ...(tree.modes ? { modes: tree.modes } : {}),
    ...(include.length ? { partial: true, include, why: r.artifact.extractWhy ?? 'selective extraction' } : {}) };
  if (r.artifact.extract === 'pkg') {
    // A flat .pkg expands to <name>.pkg/Payload/... and Scripts; record install scripts (never run).
    entry.extraction.installerScripts = tree.files.filter((f) => /\/Scripts\//.test(f.path)).map((f) => f.path);
  }
  finishTreeProvenance(r, entry, tree);
  entry.notices = tree.files.filter((f) => /(^|\/)(LICEN[CS]E|COPYING|NOTICE|COPYRIGHT|THIRD[-_]PARTY|ACKNOWLEDG|AUTHORS)[^/]*$/i.test(f.path) || /\/legal\//.test(f.path)).map((f) => ({ path: f.path, sha256: f.sha256, size: f.size }));

  // 5. Armor scan: the archive itself, then every executable / library / script (or everything for source trees).
  const toScan = [{ abs: artifactFile, rel: `(archive) ${r.artifact.name}`, sha256: entry.origin.sha256, executable: false }];
  let sniff = null; try { sniff = (await import('./scan.mjs')).sniffScriptLanguage; } catch {}
  for (const f of tree.files) {
    const abs = path.join(tree.root, f.path); const k = fileKind(abs);
    const want = r.scanAll ? true : (k !== 'other' || f.executable || /\.(sh|bash|pl|pm|py|rb|js|mjs|php|lua|dylib|so|jnilib|command|plugin|cgi)$/i.test(f.path) || (r.scanExtra ?? []).some((re) => re.test(f.path)) || !!sniffsAsScript(abs, sniff));
    if (want) toScan.push({ abs, rel: f.path, sha256: f.sha256, executable: f.executable || k === 'macho' || k === 'elf', kind: k });
  }
  entry.scanPlan = { files: toScan.length, binaries: toScan.filter((t) => ['macho', 'elf', 'pe'].includes(t.kind)).length, ghidraTimeoutS: ctx.policy.scan.timeout_s };
  log(`${r.tool}: scanning ${toScan.length} file(s) (${entry.scanPlan.binaries} binaries via Ghidra)`);
  await guard();
  {
    // The heavy lock is taken per Ghidra run (a binary scan), so a long batch never starves the other agent.
    for (const t of toScan) {
      if (fs.existsSync(path.join(ctx.staging, 'STOP'))) throw new Error('STOP file present');
      const heavy = ['macho', 'elf', 'pe'].includes(t.kind);
      if (heavy) await guard();
      const role = fileRole(t.rel);
      const opts = { policy: ctx.policy, storeDir: ctx.storeDir, executable: t.executable, role: role.role, partialOnEngineError: !!ctx.partial, partialMode: ctx.partialMode ?? undefined, ghidraMaxBytes: ctx.ghidraMaxBytes ?? null, partialScratch: ctx.partialScratch ?? null };
      let scan = heavy ? await withLock(ctx.lock, `armor-scan ${r.tool} ${t.rel}`, () => armorScan(t.abs, opts)) : await armorScan(t.abs, opts);
      if (needsMemberAnalysis(t.rel, t.abs, scan)) {
        scan = await analyseArchiveMembers(t.abs, scan, { scratch: path.join(ctx.staging, 'member-scratch', r.tool), scanMember: (m, kind) => (['macho', 'elf', 'pe'].includes(kind)
          ? withLock(ctx.lock, `armor-scan ${r.tool} ${t.rel} member ${path.basename(m)}`, () => armorScan(m, { ...opts, executable: true }))
          : armorScan(m, { ...opts, executable: true })) });
        log(`  ${t.rel}: fixture archive member analysis -> ${scan.verdict} (${(scan.memberAnalysis?.members ?? []).map((x) => `${x.member}=${x.verdict}`).join(', ')})`);
      }
      const rec = { path: t.rel, sha256: t.sha256, role: role.role, scan };
      if (t.kind === 'macho') rec.codesign = inspectCodeSignature(t.abs);
      if (t.kind === 'macho') rec.linked = linkedLibraries(t.abs);
      entry.scans.push(rec);
      if (heavy) log(`  ${t.rel}: ${scan.verdict}${scan.error ? ` (${scan.error.slice(0, 120)})` : ''}`);
    }
  }
  const counts = {}; for (const s of entry.scans) counts[s.scan.verdict] = (counts[s.scan.verdict] ?? 0) + 1;
  entry.scanSummary = counts;
  const byRole = {}; for (const s of entry.scans) { const b = (byRole[s.role ?? 'shipped'] ??= {}); b[s.scan.verdict] = (b[s.scan.verdict] ?? 0) + 1; }
  entry.scanSummaryByRole = byRole;

  // 6. decision
  let ack = null; let ownerKeyPem = null;
  try { ownerKeyPem = fs.readFileSync(OWNER_ACK_KEY_FILE, 'utf8'); } catch {}
  const ackFile = path.join(HERE, 'littlebrother', 'supply', 'acks', `${r.tool}-${r.platform}.json`);
  try { ack = JSON.parse(fs.readFileSync(ackFile, 'utf8')); } catch {}
  delete entry._checksumFile;
  entry.signatures = applySignatureExceptions(r.tool, entry.signatures);
  entry.gate = decide(entry, { ack, ownerKeyPem });
  entry.gate.findingsToAcknowledgeCount = findingsToAcknowledge(entry.scans).length;
  if (entry.gate.status === 'quarantined') {
    const q = quarantine(ctx.staging, slot, [artifactFile, ex], entry.gate);
    entry.quarantine = { status: 'quarantined', dir: q.dir, reasons: entry.gate.reasons.slice(0, 40), releasable: entry.gate.releasable };
    entry.behaviour = { result: 'blocked', evidence: 'quarantined by the supply gate before execution; the gate never executes a quarantined artifact' };
  } else {
    entry.quarantine = { status: 'not-quarantined' };
    entry.admittedTree = ex;
    if (r.behaviour) {
      try { entry.behaviour = await r.behaviour({ root: tree.root, entry, ctx }); } catch (e) { entry.behaviour = { result: 'blocked', evidence: `behaviour harness error: ${e.message}` }; }
    } else entry.behaviour = { result: 'not-available', evidence: 'no behavioural test defined' };
  }
  if (r.build) entry.build = entry.gate.status === 'quarantined'
    ? { status: 'not-attempted', plan: r.build, reason: 'the source tree was QUARANTINED by the supply gate before any build script (configure/make/cargo) ran — building would execute code from an unadmitted tree' }
    : { status: 'pending', plan: r.build };
  if (r.build && entry.gate.status === 'quarantined') entry.behaviour = { result: 'not-available', evidence: 'no build exists (source quarantined before build); nothing was executed' };
  entry.obligations = r.obligations; entry.missingDependencies = r.missingDependencies ?? [];
  entry.notes = r.notes ?? [];
  if (!ctx.keepArchive && entry.gate.status !== 'quarantined') { fs.rmSync(artifactFile, { force: true }); entry.origin.archiveDeleted = 'deleted from scratch after verification and recording'; }
  recordInventory(r.tool, r.platform, entry, ctx.inventory);
  log(`${r.tool}: gate ${entry.gate.status} — ${JSON.stringify(counts)}`);
  return entry;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2); const opt = (k) => { const i = args.indexOf(k); return i >= 0 ? args[i + 1] : undefined; };
  const staging = path.resolve(opt('--staging') ?? ''); const tools = (opt('--tool') ?? '').split(',').filter(Boolean);
  const ctx = { staging, lock: opt('--lock') ?? null, openpgp: opt('--openpgp') ?? null, keepArchive: args.includes('--keep-archive'), inventory: opt('--inventory') ?? INVENTORY_FILE, partial: args.includes('--partial-on-engine-error'), partialMode: opt('--partial-mode') ?? null, ghidraMaxBytes: opt('--ghidra-max-mb') ? Number(opt('--ghidra-max-mb')) * 1024 * 1024 : null, platform: opt('--platform') ?? null,
    storeDir: path.join(staging, 'armor-store'),
    policy: { scan: { ghidra_home: opt('--ghidra-home') ?? null, jdk_home: opt('--jdk-home') ?? null, timeout_s: Number(opt('--timeout') ?? 900) } } };
  fs.mkdirSync(ctx.storeDir, { recursive: true, mode: 0o700 });
  (async () => {
    for (const t of tools) {
      const r = RECIPES.find((x) => x.tool === t && (!ctx.platform || x.platform === ctx.platform)); if (!r) { console.error(`unknown recipe ${t}`); process.exitCode = 2; continue; }
      try { const e = await processRecipe(r, ctx); console.log(JSON.stringify({ tool: t, gate: e.gate.status, scans: e.scanSummary, checksum: e.checksum.status, signatures: e.signatures.map((s) => `${s.kind}:${s.status}`) })); }
      catch (e) { console.error(`${t}: ${e.message}`); process.exitCode = 1; }
    }
  })();
}
