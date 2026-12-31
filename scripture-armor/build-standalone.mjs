#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { verifyPrerequisites } from './prerequisite-readiness.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const requireBuildModule = createRequire(import.meta.url);
export const SOURCE_COMPONENTS = [
  'armor.mjs', 'vaultd.mjs', 'cell.mjs', 'airlock.mjs', 'scan.mjs', 'finding-explain.mjs', 'finding-reports.mjs', 'launch.mjs',
  'terms.mjs', 'open-standalone.mjs', 'dashboard.mjs', 'dashboard-view.mjs', 'scan-progress.mjs', 'tool-catalog.json', 'tool-registry.json', 'arsenal-confinement.json', 'credential-vault.mjs',
  'entitlement-client.mjs', 'account-session.mjs', 'account-session-store.mjs', 'submit-request.mjs', 'submit-transport-guard.mjs', 'installation-health.mjs', 'activation-flow.mjs', 'activation-record.mjs', 'canary-outbox.mjs', 'canary-home.mjs', 'decoy-files.mjs', 'sealed-controls.mjs', 'live-feed.mjs', 'phone-node.mjs', 'phone-controls.mjs', 'live-controls.mjs', 'permissions-controls.mjs', 'app-permissions.mjs', 'glass-style.mjs', 'mobile/mobile-tools.js', 'mobile/mobile-tools.json',
  'refit-net.mjs', 'package.json', 'README.md', 'FORMAT.md', 'LICENSE',
  'product-paths.mjs', 'product.json', 'vault-paths.mjs', 'prerequisite-readiness.mjs', 'daemon-transport.mjs',
  'installation-metadata.mjs', 'protection-status.mjs', 'analysis-runtime.mjs',
  'protection-feed.mjs', 'agnostic-review.mjs', 'format-inspect.mjs', 'review-worker.mjs', 'review-presentation.mjs', 'review-intake.mjs', 'scan-capacity.mjs', 'run-program-controls.mjs', 'repository-review.mjs', 'repository-stream.mjs', 'review-controls.mjs', 'brain-controls.mjs', 'brain-picker-binding.mjs', 'review-ejection.mjs', 'web-test-findings.mjs', 'compliance-report.mjs', 'sandbox-review.mjs', 'sandbox-execute.mjs', 'sandbox-review-linux.mjs', 'linux-review-inner.sh', 'linux-scan-inner.sh', 'linux-scan-seccomp.py', 'cell-seccomp.py', 'device-protection.mjs', 'device-scan-roots.json', 'key-transition.mjs', 'retired-key-recovery.mjs', 'rotation-candidate.mjs',
  'dns-shield.mjs', 'dns-shield', 'dns-profiles', 'ghidra-scripts', 'mac', 'linux', 'windows', 'ui',
  'ghidra-prune-manifest.json', 'bundle-exclude-manifest.json', 'bundle-allowlist.json', 'fixtures/upx-tamper',
  // Shield-Builder layer: scan.mjs loads its detector rule pack from
  // shield-packs/ at runtime, and vaultd + the review lanes import the
  // retention + attempts modules — the bundle is incomplete without them.
  'shield-ledger.mjs', 'shield-collect.mjs', 'shield-attempts.mjs', 'shield-aggregator.mjs',
  'shield-rulepack.mjs', 'shield-registry.mjs', 'shield-rea.mjs', 'shield-eval.mjs',
  'shield-generator.mjs', 'shield-gate.mjs', 'shield-loop.mjs', 'shield-review-harness.mjs',
  'shield-extract-pack.mjs', 'shield-packs',
  // Little Brother bridge + its host wiring: dashboard.mjs imports
  // lb-host.mjs, which imports littlebrother-integration.mjs — the
  // bundle is incomplete (dashboard would fail to load) without both.
  'littlebrother-integration.mjs', 'lb-host.mjs',
  // Flagship wiring (2026-11-23): batch intake, the completion watcher
  // and the updater core. dashboard.mjs imports the first two — an
  // unlisted module silently does not ship, so all three are named here.
  'batch-intake.mjs', 'completion-watcher.mjs', 'updater.mjs',
  // Flagship fold-in (2026-11-23): the purge module (Part 4 — built
  // this build; dashboard wiring rides the assembled-build proof),
  // the firewall bridge (Part 1 — dashboard.mjs imports it), and the
  // carried-over card-lane firewall set itself (firewall/: first-
  // install, status, policy, foundation). NOTE: 'firewall' is a
  // mandatory component — until the carry-over lands in the tree,
  // this build REFUSES at staging instead of silently shipping a
  // bundle whose dashboard cannot load its firewall seam. That
  // refusal is the anti-silent-seam rule working as designed.
  'purge.mjs', 'firewall-bridge.mjs', 'blocklist-feed.mjs', 'firewall',
  // Flagship Part 3: the PQC transport wrap (dashboard.mjs imports
  // it). Inert unless SCRIPTURE_ARMOR_PQC_WRAP=1, but it must ship —
  // an unlisted import is a bundle that dies at startup.
  'pqc-wrap.mjs',
  // Flagship follow-up (2026-11-23): the pf anchor reload channel
  // (blocklist-feed.mjs imports it after every changed feed) and
  // the updater's pinned issuer PUBLIC key (dashboard.mjs reads
  // issuer-key.pem beside itself; provisioned 2026-11-23 — the
  // private half never enters this tree, it lives only in the
  // owner's ~/.scripture-armor-issuer). Both are mandatory like
  // every component: a checkout missing either refuses at staging
  // instead of silently shipping a bundle whose reload channel or
  // updater is dead. pqc-server.mjs is deliberately NOT listed: it
  // is the server-side unwrap counterpart and never ships in the
  // desktop payload.
  'pf-anchor-reload.mjs', 'issuer-key.pem',
  // Step 8 (2026-11-27): the gate scanners. dashboard.mjs imports
  // gate-scanners.mjs at startup — the frozen build's first boot
  // died on exactly this omission (the module was landed and
  // fixture-proven but never registered here, so the payload
  // shipped without it and the service exited at import).
  'gate-scanners.mjs',
  // Arsenal wiring 3/3 (2026-11-27): the runner dashboard.mjs
  // imports at startup to call the bound Colosseum tools in
  // sequence — unlisted, the bundle dies at import, same rule
  // as every module above.
  'arsenal-runner.mjs', 'arsenal-boundary.mjs', 'probe-policy.mjs',
  // Repeat-until-clean code scan and bug reports (dashboard.mjs imports them).
  'code-scan-loop.mjs', 'code-scan-controls.mjs', 'live-source.mjs', 'bounty.mjs', 'finding-reports.mjs',
  'local-model-analysis.mjs',
  // Green-up belt output (2026-11-27): data-form invocation
  // templates the runner loads at startup, one per belt-verified
  // tool. Ships empty until the belt's first verified greens land.
  'arsenal-templates.json',
  // Arsenal wiring (2026-11-27, owner ruling: no inventory-only
  // tools — every tool active): the Colosseum fold-in trees. They
  // landed in the source tree on 2026-11-27 and were committed,
  // but this list never named them, so every build shipped
  // without the arsenal while the registry counted it. The
  // registry bindings + stage runner ride the same wiring pass.
  'tools/colosseum',
  // Ronin-authored replacements for foreign prebuilt tools (owner ruling
  // 2026-12-09): readable source, tracked in git, so always present.
  'tools/ronin',
];
// Optional source components (PR #23 review P1, 2026-12-08): the Colosseum
// fold-in trees are 4+ GB of third-party code kept out of the public repo
// (.gitignore). When present in the checkout they stage exactly as before;
// when absent the build continues WITHOUT the arsenal and says so loudly, so
// a clean checkout builds. arsenal-runner.mjs already reports an unbound tool
// whose executable is absent instead of failing the run.
export const OPTIONAL_SOURCE_COMPONENTS = Object.freeze(['tools/colosseum']);
// The bug-hunt MCP server lives at the repo root, beside scripture-armor/, not
// inside the package. Every bundle mirrors it under tools/armor-bughunt-mcp.
export const BUGHUNT_MCP_COMPONENT = 'tools/armor-bughunt-mcp';
// Only these files ship inside the app. The test file stays in the checkout.
export const BUGHUNT_MCP_FILES = Object.freeze(['server.mjs', 'README.md', 'macos-smoke.mjs']);
// The bug-hunt server reads its trusted Gitleaks config from
// tools/blackhat-gitleaks beside its own folder. The config ships with the app;
// the Mac arm64 binary ships too when it is present and is a Mach-O file.
export const BUGHUNT_GITLEAKS_COMPONENT = 'tools/blackhat-gitleaks';
// Build flavors of the SAME product (owner, 2026-11-05): 'full' is the
// unchanged default — full local runtimes embedded, exactly as this build
// line has always produced it. 'small' is the streaming flavor: the heavy
// runtime payload (Ghidra + JDK, copied in below as tools/ghidra and
// tools/jdk) is NOT embedded; the build ships the streaming binding, the
// per-device choice surface, and the daily churn scan instead. The choice
// is per-device at install/config time and never forced either way.
export const BUILD_FLAVORS = Object.freeze(['full', 'small']);
// Explicit, inert packaging additions. Absence means the historical bundle
// layout exactly; profiles never activate a component or alter install state.
export const OPTIONAL_PACKAGE_PROFILES = Object.freeze(['offline-static-review']);
const SMALL_STREAMING_FILES = ['streaming-binding.mjs', 'churn-scan.mjs', 'streaming-choice.md'];
const SMALL_STREAMING_UNITS = ['streaming-churn.service', 'streaming-churn.timer'];
// WALL-BUNDLE-RESIDENT-PULLER clearing (Item 5, 2026-11-06): the small
// bundle must carry the Brain Library puller INSIDE the bundle, under
// streaming/, so a staged bundle streams without a source checkout on the
// resolution path. This is the puller's full transitive import closure
// from lib/brain-puller.mjs, traced first-hand at 56dc9f0:
//   brain-puller -> brain-library
//   brain-library -> mac-profiles, model-bench, weight-hunter-references
//   model-bench -> fast-route, local-turn, tool-call
//   fast-route/local-turn/tool-call -> token-meter (+ mac-profiles)
//   weight-hunter-references -> weight-hunter-references.json, hash-util
// No other relative imports exist in the closure (all other imports are
// node: builtins); there are no dynamic relative imports in the chain.
// The files are staged FLAT under streaming/ so every relative import in
// the chain resolves inside streaming/ unchanged (brain-puller at
// streaming/brain-puller.mjs is streaming-binding.mjs's first candidate).
// Small flavor only: the full flavor's staged set is untouched.
export const SMALL_STREAMING_LIB_FILES = Object.freeze([
  'brain-puller.mjs', 'brain-library.mjs', 'mac-profiles.mjs', 'model-bench.mjs',
  'fast-route.mjs', 'local-turn.mjs', 'tool-call.mjs', 'token-meter.mjs',
  'hash-util.mjs', 'weight-hunter-references.mjs', 'weight-hunter-references.json',
]);
// Brain Library dropdown chain (2026-12-20): the dashboard ships in BOTH
// flavors and its brain panel binds to lib/brain-picker.mjs through
// brain-picker-binding.mjs, so every bundle carries the picker's full
// transitive import closure, staged FLAT under brain-picker/ from the lib
// directory (reaDir) — the same staging discipline as the streaming puller
// chain above, so the binding's bundle-resident candidate resolves and
// every relative import in the chain resolves inside brain-picker/
// unchanged. Traced first-hand from lib/brain-picker.mjs:
//   brain-picker -> brain-library, mac-profiles, models
//   brain-library -> mac-profiles, model-bench, weight-hunter-references
//   model-bench -> fast-route, local-turn, tool-call
//   fast-route/local-turn/tool-call -> token-meter (+ mac-profiles)
//   weight-hunter-references -> weight-hunter-references.json, hash-util
//   paths -> fork
// No other relative imports exist in the closure (everything else is
// node: builtins); fork.mjs's only dynamic import sits inside
// forkBackendLaunch, off the resolvePaths() path.
export const BRAIN_PICKER_LIB_FILES = Object.freeze([
  'brain-picker.mjs', 'brain-library.mjs', 'mac-profiles.mjs', 'models.mjs', 'model-bench.mjs',
  'fast-route.mjs', 'local-turn.mjs', 'tool-call.mjs', 'token-meter.mjs',
  'weight-hunter-references.mjs', 'weight-hunter-references.json', 'hash-util.mjs', 'paths.mjs', 'fork.mjs',
]);

export function buildStandalone(args = process.argv.slice(2)) {
  const opt = (name) => { const i = args.indexOf(name); return i >= 0 ? args[i + 1] : null; };
  const out = path.resolve(opt('--out') || 'dist/scripture-armor');
  const flavor = opt('--flavor') || 'full';
  if (!BUILD_FLAVORS.includes(flavor)) throw new Error(`release refused: unknown build flavor: ${flavor}`);
  const profiles = args.filter(arg => arg === '--package-profile' || arg.startsWith('--package-profile='));
  const packageProfile = profiles.length === 0 ? null : opt('--package-profile');
  if (profiles.length > 0 && (profiles.length !== 1 || !OPTIONAL_PACKAGE_PROFILES.includes(packageProfile)))
    throw new Error('release refused: specify one valid --package-profile value');
  const ghidraHome = opt('--ghidra-home') || process.env.SCRIPTURE_GHIDRA_HOME;
  const jdkHome = opt('--jdk-home') || process.env.SCRIPTURE_JDK_HOME || process.env.JAVA_HOME;
  const reaDir = path.resolve(opt('--rea-dir') || path.join(HERE, '..', 'lib'));
  const bughuntDir = path.resolve(opt('--bughunt-dir') || path.join(HERE, '..', 'tools', 'armor-bughunt-mcp'));
  const gitleaksDir = path.resolve(opt('--gitleaks-dir') || path.join(HERE, '..', 'tools', 'blackhat-gitleaks'));
  const readiness = flavor === 'small' ? null : verifyPrerequisites({ ghidraHome, jdkHome });

  if (flavor === 'full' && (!ghidraHome || !fs.existsSync(path.join(ghidraHome, 'support', process.platform === 'win32' ? 'analyzeHeadless.bat' : 'analyzeHeadless')))) {
    throw new Error('release refused: a runnable Ghidra home is required (--ghidra-home or SCRIPTURE_GHIDRA_HOME)');
  }
  if (flavor === 'full' && (!jdkHome || !fs.existsSync(path.join(jdkHome, 'bin', process.platform === 'win32' ? 'java.exe' : 'java')))) {
    throw new Error('release refused: a runnable JDK is required (--jdk-home, SCRIPTURE_JDK_HOME, or JAVA_HOME)');
  }
  for (const file of ['rea.mjs', 'rea-rules.mjs']) {
    if (!fs.existsSync(path.join(reaDir, file))) throw new Error(`release refused: REA component missing: ${file}`);
  }
  if (fs.existsSync(out)) throw new Error(`release refused: output already exists: ${out}`);


  const staged = stageStandaloneSources(out, { reaDir, bughuntDir, gitleaksDir, flavor, packageProfile, cloneRuntimes: args.includes('--clone-runtimes') });
  if (flavor === 'full') {
    copyRuntime(ghidraHome, path.join(out, 'tools', 'ghidra'), { cloneRuntimes: args.includes('--clone-runtimes') });
    // Route B (2026-11-05): the staged Ghidra is pruned per the manifest kept
    // as data beside this builder. The source Ghidra home is never modified —
    // the Mac native build compiles from it before staging. (The JDK copy
    // below is pruned too, of its jmods — see the notarization note there;
    // an earlier version of this comment claimed the bundled JDK was
    // "pre-signed upstream and drew no flags," which two notary rejections
    // disproved.)
    // The small flavor embeds no runtimes, so there is nothing to prune there.
    const stagedGhidra = path.join(out, 'tools', 'ghidra');
    const prune = args.includes('--prepruned-ghidra')
      ? verifyGhidraAlreadyPruned(stagedGhidra)
      : applyGhidraPrune(stagedGhidra);
    console.log(args.includes('--prepruned-ghidra')
      ? `ghidra prune: verified ${prune.entries} deny paths already absent`
      : `ghidra prune: removed ${prune.removedFiles} files, ${prune.removedBytes} bytes (${prune.entries} manifest entries, ${prune.skippedIfPresent} build-product entries absent)`);
    // macOS app builds only. The manifest prune keeps every os/ tree because
    // REA loads the macOS natives in some of them. This pass deletes the
    // other platforms and any leftover Windows binaries. It does not run for
    // a non-macOS standalone bundle, which still needs its own natives.
    if (args.includes('--strip-non-mac-ghidra')) {
      const stripped = stripNonMacGhidraPlatforms(stagedGhidra);
      console.log(`ghidra platform prune: removed ${stripped.removedDirs} non-macOS OS directories and ${stripped.removedBinaries} Windows binaries; macOS natives kept: ${stripped.kept.length}`);
    }
    copyRuntime(jdkHome, path.join(out, 'tools', 'jdk'), { cloneRuntimes: args.includes('--clone-runtimes') });
    // Notarization seam (2026-11-23, submissions af853956 + 016c27b1): a
    // .jmod file is a zip archive, and Apple's notary unpacks it and checks
    // every Mach-O inside. The JDK's jmod copies of java, javac and the
    // native libraries carry no Developer ID signature and no secure
    // timestamp, and a file sealed inside an archive cannot be signed in
    // place — 146 of round 2's 213 issues were exactly these. jmods exist
    // only so jlink can assemble custom runtimes; nothing in the shipped
    // product runs jlink (Ghidra and the review lanes run bin/java
    // directly). The staged copy ships without them; the source JDK home
    // is never modified. Stripped here, BEFORE collectBundleRecords, so
    // the manifest describes the payload that actually ships.
    const jmodsDir = path.join(out, 'tools', 'jdk', 'jmods');
    if (fs.existsSync(jmodsDir)) {
      fs.rmSync(jmodsDir, { recursive: true, force: true });
      console.log('jdk jmods stripped from the staged payload (archive-sealed binaries cannot be notarized)');
    }
    const jdkStrip = stripUnusedJdkBinaries(path.join(out, 'tools', 'jdk'));
    console.log(`jdk listener/server binaries stripped: ${jdkStrip.removed.join(', ') || 'none present'}`);
    // Homebrew OpenJDK ships in-tree symlinks (legal/*/LICENSE and others).
    // The pre-sign walk rejects every symlink, so a macOS app build replaces
    // an in-tree link with a regular copy and aborts if one points outside
    // the staged JDK. The symlink check itself is unchanged.
    if (args.includes('--dereference-jdk-symlinks')) {
      const links = dereferenceInTreeSymlinks(path.join(out, 'tools', 'jdk'));
      console.log(`jdk staging: replaced ${links.replaced} in-tree symlinks with regular copies`);
    }
  }

  const records = collectBundleRecords(out);
  const required = [
    'armor.mjs', 'vaultd.mjs', 'dashboard.mjs', 'brain-controls.mjs', 'brain-picker-binding.mjs', ...BRAIN_PICKER_LIB_FILES.map((f) => `brain-picker/${f}`),
    'credential-vault.mjs', 'scan.mjs', 'daemon-transport.mjs',
    'entitlement-client.mjs', 'account-session.mjs', 'account-session-store.mjs', 'submit-request.mjs', 'submit-transport-guard.mjs', 'installation-health.mjs', 'activation-flow.mjs', 'activation-record.mjs', 'canary-outbox.mjs', 'canary-home.mjs', 'decoy-files.mjs', 'sealed-controls.mjs', 'live-feed.mjs', 'phone-node.mjs', 'phone-controls.mjs', 'live-controls.mjs', 'permissions-controls.mjs', 'app-permissions.mjs', 'glass-style.mjs', 'mobile/mobile-tools.js', 'mobile/mobile-tools.json',
    'web-test-findings.mjs', 'compliance-report.mjs', 'rea/rea.mjs', 'rea/rea-rules.mjs', 'rea/scan-langs.mjs', 'lib/keychain-seal.mjs', 'ghidra-scripts/ScriptureScan.java',
    'ui/scripture-armor-crest-ronin.png', 'ui/scripture-armor-crest-report.png', 'ui/emblem-knot-mask.png', 'ui/emblem-network-mask.png', 'ui/emblem-crest-mask.png', 'ui/uncial-antiqua.woff2', 'ui/sealed-hand.woff2',
    'mac/ScriptureArmorApp.swift', 'mac/build-native-app.sh',
    'tools/armor-bughunt-mcp/server.mjs', 'tools/armor-bughunt-mcp/README.md', 'tools/armor-bughunt-mcp/macos-smoke.mjs',
    'tools/blackhat-gitleaks/gitleaks.toml',
  ];
  if (flavor === 'small') required.push('streaming-binding.mjs', 'churn-scan.mjs', 'streaming-choice.md', 'streaming/config.json', ...SMALL_STREAMING_LIB_FILES.map((f) => `streaming/${f}`));
  for (const rel of required) if (!records.some((r) => r.path === rel && r.size > 0)) throw new Error(`release refused: empty or missing component: ${rel}`);
  if (flavor === 'full' && !records.some((r) => /(^|\/)support\/analyzeHeadless(\.bat)?$/.test(r.path) && r.size > 0)) throw new Error('release refused: packaged Ghidra analyzeHeadless missing');
  if (flavor === 'full' && !records.some((r) => /(^|\/)tools\/jdk\/bin\/java(\.exe)?$/.test(r.path) && r.size > 0)) throw new Error('release refused: packaged JDK java missing');
  if (flavor === 'full') {
    for (const name of UNUSED_JDK_BINARIES) {
      if (records.some((r) => r.path === `tools/jdk/bin/${name}` || r.path === `tools/jdk/bin/${name}.exe`)) {
        throw new Error('release refused: unused JDK listener/server binary still packaged: ' + name);
      }
    }
    for (const rel of STRIPPED_GHIDRA_SURFACES) {
      if (records.some((r) => r.path === `tools/ghidra/${rel}` || r.path.startsWith(`tools/ghidra/${rel}/`))) {
        throw new Error('release refused: dormant Ghidra surface still packaged: ' + rel);
      }
    }
  }
  const manifest = { schema: 'scripture-armor.standalone-bundle/1', version: '1.4.4', product: 'standalone', ...(flavor === 'small' ? { flavor, streaming: { schema: 'scripture-armor.streaming/1', awareness: 'invocation-aware-only', embeddedRuntimes: [] } } : { prerequisites: readiness }), ...(packageProfile ? { packageProfile } : {}), files: records.sort((a, b) => a.path.localeCompare(b.path)) };
  fs.writeFileSync(path.join(out, 'BUNDLE.json'), `${JSON.stringify(manifest, null, 2)}\n`);
  writeBuildAttestation(out);
  console.log(`built ${out}: ${records.length} verified files`);
  if (staged.omittedOptional.length) console.warn(`WARNING: this bundle was built WITHOUT optional component(s): ${staged.omittedOptional.join(', ')}`);

}

function recordKind(out, record) {
  if (record.type === 'symlink') return 'symlink';
  const magic = executableMagic(path.join(out, record.path));
  return magic === 'Mach-O' || magic === 'Mach-O (fat)' ? 'macho' : 'file';
}

// Sibling of the bundle directory, never a file inside it. codesign may
// change Mach-O bytes; the attestation is the trusted pre-sign record.
export function writeBuildAttestation(out) {
  const files = collectBundleRecords(out)
    .filter((record) => record.path !== 'BUNDLE.json')
    .map((record) => ({ ...record, kind: recordKind(out, record) }))
    .sort((a, b) => a.path.localeCompare(b.path));
  const dest = path.resolve(`${out}.attestation.json`);
  fs.writeFileSync(dest, `${JSON.stringify({ schema: 'scripture-armor.build-attestation/1', files }, null, 2)}\n`);
  return dest;
}

// First-party Mach-O executables compiled into the .app, outside the armor
// payload. Their sha256 is appended to the external attestation so the
// pre-sign gate can require those exact bytes. pins[] is not involved.
export function recordCompiledMachOs(attestationFile, bundleRoot, relativePaths) {
  if (!Array.isArray(relativePaths) || !relativePaths.length) {
    throw new Error('release refused: no compiled Mach-O paths to record');
  }
  const bundle = fs.realpathSync(bundleRoot);
  let attReal;
  try { attReal = fs.realpathSync(attestationFile); } catch {
    throw new Error('release refused: build attestation is missing');
  }
  const attRel = path.relative(bundle, attReal);
  if (attRel === '' || (!attRel.startsWith('..') && !path.isAbsolute(attRel))) {
    throw new Error('release refused: build attestation is inside the bundle');
  }
  const doc = JSON.parse(fs.readFileSync(attReal, 'utf8'));
  if (doc.schema !== 'scripture-armor.build-attestation/1' || !Array.isArray(doc.files)) {
    throw new Error('release refused: invalid build attestation');
  }
  if (doc.compiled !== undefined && !Array.isArray(doc.compiled)) {
    throw new Error('release refused: invalid build attestation');
  }
  // `files` stays the armor payload. Refresh compares that list exactly.
  // The swiftc executables live outside it, so they are a separate list the
  // pre-sign gate also requires. They are not allowlist pins.
  const compiled = (doc.compiled || []).filter((record) => record && typeof record.path === 'string');
  for (const rel of relativePaths) {
    if (typeof rel !== 'string' || !rel || path.isAbsolute(rel)
      || rel.split('/').some((part) => !part || part === '.' || part === '..')
      || !rel.startsWith('Contents/') || rel.startsWith('Contents/Resources/')) {
      throw new Error('release refused: compiled Mach-O path escapes the app executable tree: ' + rel);
    }
    const abs = path.join(bundle, ...rel.split('/'));
    let lst;
    try { lst = fs.lstatSync(abs); } catch {
      throw new Error('release refused: compiled Mach-O missing: ' + rel);
    }
    if (lst.isSymbolicLink() || !lst.isFile()) throw new Error('release refused: compiled Mach-O is not a regular file: ' + rel);
    const real = fs.realpathSync(abs);
    if (real !== bundle && !real.startsWith(bundle + path.sep)) {
      throw new Error('release refused: compiled Mach-O escapes the bundle: ' + rel);
    }
    const magic = executableMagic(abs);
    if (magic !== 'Mach-O' && magic !== 'Mach-O (fat)') {
      throw new Error('release refused: compiled output is not a Mach-O executable: ' + rel);
    }
    const bytes = fs.readFileSync(abs);
    const record = {
      path: rel, size: bytes.length, mode: lst.mode & 0o777,
      sha256: crypto.createHash('sha256').update(bytes).digest('hex'),
      kind: 'macho', scope: 'app-bundle',
    };
    const existing = compiled.findIndex((entry) => entry.path === rel);
    if (existing >= 0) compiled[existing] = record;
    else compiled.push(record);
  }
  doc.compiled = compiled.sort((a, b) => a.path.localeCompare(b.path));
  fs.writeFileSync(attReal, `${JSON.stringify(doc, null, 2)}\n`);
  return relativePaths.map((rel) => doc.compiled.find((entry) => entry.path === rel));
}

function loadCompiledMachOs(file) {
  const doc = JSON.parse(fs.readFileSync(file, 'utf8'));
  if (doc.compiled === undefined) return [];
  if (!Array.isArray(doc.compiled)) throw new Error('release refused: invalid build attestation');
  return doc.compiled;
}

export function loadBuildAttestation(file, bundleDir) {
  const bundle = fs.realpathSync(bundleDir);
  let real;
  try { real = fs.realpathSync(file); } catch {
    throw new Error('release refused: build attestation is missing');
  }
  const rel = path.relative(bundle, real);
  if (rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel))) {
    throw new Error('release refused: build attestation is inside the bundle');
  }
  const doc = JSON.parse(fs.readFileSync(real, 'utf8'));
  if (doc.schema !== 'scripture-armor.build-attestation/1' || !Array.isArray(doc.files)) {
    throw new Error('release refused: invalid build attestation');
  }
  return doc.files;
}

export function assertManifestStable(out, previous, next) {
  const prev = new Map(previous.filter((r) => r.path !== 'BUNDLE.json').map((r) => [r.path, r]));
  const nxt = new Map(next.filter((r) => r.path !== 'BUNDLE.json').map((r) => [r.path, r]));
  const missing = [...prev.keys()].filter((p) => !nxt.has(p));
  const added = [...nxt.keys()].filter((p) => !prev.has(p));
  if (missing.length || added.length) {
    throw new Error(`release refused: staged file set does not match the build-time manifest (added ${added.slice(0, 3).join(', ') || 'none'}; missing ${missing.slice(0, 3).join(', ') || 'none'})`);
  }
  const changed = [];
  for (const [rel, rec] of nxt) {
    const old = prev.get(rel);
    if (rec.type === 'symlink' || old.type === 'symlink' || old.kind === 'symlink') {
      if (rec.target !== old.target) changed.push(rel);
      continue;
    }
    const newKind = executableMagic(path.join(out, rel));
    const newMacho = newKind === 'Mach-O' || newKind === 'Mach-O (fat)';
    if (old.kind === 'macho' && newMacho) continue;
    if (old.sha256 !== rec.sha256) changed.push(rel);
  }
  if (changed.length) throw new Error(`release refused: non-Mach-O content changed after the build-time manifest: ${changed.slice(0, 5).join(', ')}`);
}

export function refreshBundleManifest(out, { baseline } = {}) {
  if (!baseline) throw new Error('release refused: refresh requires a build attestation outside the bundle');
  const previous = loadBuildAttestation(baseline, out);
  const manifestPath = path.join(out, 'BUNDLE.json');
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  if (manifest.schema !== 'scripture-armor.standalone-bundle/1' || !Array.isArray(manifest.files)) {
    throw new Error('release refused: invalid bundle manifest for refresh');
  }
  const next = collectBundleRecords(out)
    .filter((record) => record.path !== 'BUNDLE.json')
    .sort((a, b) => a.path.localeCompare(b.path));
  assertManifestStable(out, previous, next);
  manifest.files = next;
  fs.writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`);
  return manifest.files.length;
}

// Copy SOURCE_COMPONENTS from the checkout into a staged output. Exported
// with root/components overridable so the optional-component rule is tested
// on a tiny fixture instead of the multi-GB trees.
// Sentinel must-fix 2026-12-09: stage the arsenal from an ALLOWLIST.
export function loadBundleAllowlist(root = HERE) {
  const a = JSON.parse(fs.readFileSync(path.join(root, 'bundle-allowlist.json'), 'utf8'));
  if (a.schema !== 'scripture-armor.bundle-allowlist/1') throw new Error('release refused: unknown bundle allowlist schema');
  const reg = JSON.parse(fs.readFileSync(path.join(root, 'tool-registry.json'), 'utf8'));
  const list = Array.isArray(reg) ? reg : (reg.tools || Object.values(reg).find(Array.isArray) || []);
  const bound = a.registryBound ? [...new Set(list.map((t) => t.toolPath).filter((p) => typeof p === 'string' && p.startsWith('tools/colosseum/')))] : [];
  for (const p of [...bound, ...a.reference.map((r) => r.path), ...(a.pins || []).map((pin) => pin && pin.path)]) {
    if (typeof p === 'string' && p.split('/').includes('..')) throw new Error('release refused: allowlist path escapes: ' + p);
  }
  const pins = new Map();
  for (const pin of a.pins || []) {
    if (!pin || typeof pin.path !== 'string' || typeof pin.sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(pin.sha256) || pin.path.split('/').includes('..') || path.isAbsolute(pin.path)) {
      throw new Error('release refused: invalid allowlist pin');
    }
    pins.set(pin.path, pin.sha256);
  }
  const staticWoff2 = staticWoff2Set(a.staticWoff2);
  return {
    bound, reference: a.reference, pins, staticWoff2,
    allowsDir: (rel) => rel === 'tools/colosseum' || [...pins.keys()].some((p) => p.startsWith(rel + '/')),
    allowsFile: (rel) => pins.has(rel),
  };
}

// A static font under ui/. One path segment, lowercase, .woff2 only.
// Never a script: .js/.mjs cannot match, and pins is not how this ships.
const STATIC_WOFF2_PATH = /^ui\/[a-z0-9][a-z0-9._-]*\.woff2$/;

function staticWoff2Set(entries) {
  if (entries === undefined) return new Set();
  if (!Array.isArray(entries)) throw new Error('release refused: staticWoff2 must be an array');
  const set = new Set();
  for (const entry of entries) {
    if (typeof entry !== 'string' || !STATIC_WOFF2_PATH.test(entry) || entry.split('/').includes('..') || path.isAbsolute(entry)) {
      throw new Error('release refused: static font must be a ui/*.woff2 path: ' + entry);
    }
    set.add(entry);
  }
  return set;
}

function woff2Magic(file) {
  const head = readHead(file, 4);
  return !!head && head.length >= 4 && head.toString('latin1', 0, 4) === 'wOF2';
}

// True only for an allowlisted ui/*.woff2 path. A hand-built set that names
// a script still fails this check, so base64Blob keeps covering .js/.mjs.
function namedStaticWoff2(inner, allowlist) {
  if (!allowlist || !allowlist.staticWoff2 || typeof allowlist.staticWoff2.has !== 'function' || !allowlist.staticWoff2.has(inner)) return false;
  return typeof inner === 'string' && STATIC_WOFF2_PATH.test(inner) && !inner.split('/').includes('..');
}

// Minimum deny, even if a staged manifest omits it. Case-insensitive.
const BINARY_EXTENSIONS = new Set(['.wasm', '.bin', '.exe', '.dll']);
const TEXT_OR_MEDIA_EXT = new Set(['.py', '.js', '.mjs', '.cjs', '.md', '.txt', '.json', '.yml', '.yaml', '.html', '.css', '.xml', '.svg', '.sh', '.go', '.rs', '.c', '.h', '.java', '.rb', '.pl', '.php', '.toml', '.ini', '.cfg', '.conf', '.csv', '.sql', '.ts', '.tsx', '.jsx', '.lock', '.map', '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.class']);

function readHead(file, n = 8192) {
  let fd;
  try {
    fd = fs.openSync(file, 'r');
    const buf = Buffer.alloc(n);
    const got = fs.readSync(fd, buf, 0, n, 0);
    return buf.subarray(0, got);
  } catch { return null; }
  finally { if (fd !== undefined) try { fs.closeSync(fd); } catch { /* closed */ } }
}

function wasmMagic(file) {
  const head = readHead(file, 4);
  return !!head && head.length >= 4 && head[0] === 0x00 && head.toString('latin1', 1, 4) === 'asm';
}

function base64Blob(text) {
  const runs = text.match(/[A-Za-z0-9+/]{4096,}={0,2}/g);
  if (!runs) return false;
  for (const run of runs) {
    const decoded = Buffer.from(run.slice(0, 8192), 'base64');
    if (!decoded.length) return true;
    if (decoded.includes(0)) return true;
    let odd = 0;
    for (const b of decoded) if (b < 9 || (b > 13 && b < 32)) odd += 1;
    if (odd / decoded.length > 0.3) return true;
  }
  return false;
}

// Every base64 run in the whole file, including a run that crosses a read.
function embeddedPayload(file) {
  let fd;
  try {
    fd = fs.openSync(file, 'r');
    const size = fs.fstatSync(fd).size;
    const chunk = 256 * 1024;
    let carry = '';
    let offset = 0;
    while (offset < size) {
      const buf = Buffer.alloc(Math.min(chunk, size - offset));
      const n = fs.readSync(fd, buf, 0, buf.length, offset);
      if (n <= 0) break;
      offset += n;
      const text = carry + buf.subarray(0, n).toString('latin1');
      if (base64Blob(text)) return true;
      const tail = text.match(/[A-Za-z0-9+/=]{0,8192}$/);
      carry = tail ? tail[0].slice(-8192) : '';
    }
    return base64Blob(carry);
  } catch { return true; }
  finally { if (fd !== undefined) try { fs.closeSync(fd); } catch { /* closed */ } }
}

function unknownBinary(file, rel) {
  const ext = path.extname(rel).toLowerCase();
  if (TEXT_OR_MEDIA_EXT.has(ext)) return false;
  const head = readHead(file);
  if (!head) return true;
  if (wasmMagic(file) || executableMagic(file)) return true;
  if (head.includes(0)) return true;
  if (!head.length) return false;
  let odd = 0;
  for (const b of head) if (b < 9 || (b > 13 && b < 32)) odd += 1;
  return odd / head.length > 0.3;
}

const ARMOR_IN_APP = 'Contents/Resources/armor/';

// A path from `find "$APP"` is Contents/Resources/armor/<armor-relative>.
// Rules and pins are armor-relative. A bare armor dir is already that form.
export function armorRelative(rel) {
  if (rel === 'Contents/Resources/armor') return '';
  if (rel.startsWith(ARMOR_IN_APP)) return rel.slice(ARMOR_IN_APP.length);
  return rel;
}

function fileSha256(filePath) {
  let bytes;
  try { bytes = fs.readFileSync(filePath); } catch { return null; }
  return crypto.createHash('sha256').update(bytes).digest('hex');
}

// Hashes from the external build attestation. A Mach-O ships only when one
// of these, or an allowlist pin, matches. A path is not enough.
export function pinsFromAttestation(files) {
  const pins = new Map();
  for (const rec of files || []) {
    if (!rec || typeof rec.path !== 'string' || typeof rec.sha256 !== 'string') continue;
    if (rec.type === 'symlink' || rec.kind === 'symlink') continue;
    pins.set(rec.path, rec.sha256);
  }
  return pins;
}

function attestedMachO(rel, filePath, machoPins) {
  if (!machoPins || !machoPins.size) return false;
  const inner = armorRelative(rel);
  const expected = machoPins.get(rel) || machoPins.get(inner);
  if (!expected) return false;
  return fileSha256(filePath) === expected;
}

// Why this staged file must not ship, or null when it may. Fail closed:
// unreadable content under the arsenal is a violation. A pin keeps a file
// only when the bytes match the repo-pinned sha256. pins is empty in the
// repo, so no colosseum file ships until one is pinned. A Mach-O anywhere,
// including Contents/MacOS, tools/jdk, and tools/ghidra, needs the same
// kind of hash from machoPins (the build attestation).
export function stagedFileViolation(rel, filePath, { allowlist, manifest, machoPins } = {}) {
  let lst;
  try { lst = fs.lstatSync(filePath); } catch { return 'unreadable'; }
  if (lst.isSymbolicLink()) return 'symlink';
  const inner = armorRelative(rel);
  const underCol = inner === 'tools/colosseum' || inner.startsWith('tools/colosseum/');
  const pin = allowlist.pins && (allowlist.pins.get(inner) || allowlist.pins.get(rel));
  if (pin) {
    const hash = fileSha256(filePath);
    if (!hash) return 'unreadable';
    return hash === pin ? null : 'pin mismatch';
  }
  if (underCol) return 'unpinned';
  if (inner && (isExcluded(inner, manifest) || manifest.denyName.some((d) => d.re.test(path.basename(inner))))) return 'excluded';
  const ext = path.extname(inner || rel).toLowerCase();
  if (BINARY_EXTENSIONS.has(ext)) return 'denied extension ' + ext;
  if (wasmMagic(filePath)) return 'wasm magic';
  const magic = executableMagic(filePath);
  if (magic === 'Mach-O' || magic === 'Mach-O (fat)') {
    return attestedMachO(rel, filePath, machoPins) ? null : 'unattested executable';
  }
  if (magic) return 'executable magic';
  // A named ui/*.woff2 must actually be a wOFF2. The path cannot match a
  // .js/.mjs file, and the embedded-payload scan below still runs, so this
  // is not a pin and not a way to hide a base64 blob. pins stays the hash
  // list for prebuilt binaries and remains empty in this repo.
  if (namedStaticWoff2(inner, allowlist) && !woff2Magic(filePath)) return 'font magic';
  if (embeddedPayload(filePath)) return 'embedded payload';
  return null;
}

// Walk a staged armor dir: every arsenal file must be allowlisted and not
// excluded. Used after staging and by the signing scripts before codesign.
export function verifyStagedAllowlist(armorDir, { policyDir = HERE, allowlist, manifest, attestation, machoPins } = {}) {
  const allow = allowlist || loadBundleAllowlist(policyDir);
  const man = manifest || loadBundleExcludeManifest(path.join(policyDir, 'bundle-exclude-manifest.json'));
  const pins = new Map(machoPins || []);
  if (attestation) {
    const attested = loadBuildAttestation(attestation, armorDir);
    for (const [pathKey, hash] of pinsFromAttestation(attested)) pins.set(pathKey, hash);
    for (const [pathKey, hash] of pinsFromAttestation(loadCompiledMachOs(attestation))) pins.set(pathKey, hash);
  }
  const bad = [];
  let files = 0;
  const colosseum = fs.existsSync(path.join(armorDir, 'tools', 'colosseum'))
    || fs.existsSync(path.join(armorDir, 'Contents', 'Resources', 'armor', 'tools', 'colosseum'));
  const walk = (dir) => {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      const abs = path.join(dir, e.name);
      // lstat via the dirent. A symlink is never followed and never accepted.
      if (e.isSymbolicLink()) {
        files += 1;
        const rel = path.relative(armorDir, abs).split(path.sep).join('/');
        bad.push(`${rel} (symlink)`);
        continue;
      }
      if (e.isDirectory()) { walk(abs); continue; }
      if (!e.isFile()) continue;
      files += 1;
      const rel = path.relative(armorDir, abs).split(path.sep).join('/');
      const why = stagedFileViolation(rel, abs, { allowlist: allow, manifest: man, machoPins: pins });
      if (why) bad.push(`${rel} (${why})`);
    }
  };
  if (fs.existsSync(armorDir)) walk(armorDir);
  if (bad.length) throw new Error(`release refused: ${bad.length} staged file(s) outside the bundle allowlist / exclude manifest, e.g. ${bad.slice(0, 5).join(', ')}`);
  return { files, colosseum };
}

export function stageSourceComponents(out, { root = HERE, components = SOURCE_COMPONENTS, optional = OPTIONAL_SOURCE_COMPONENTS, cloneRuntimes = false } = {}) {
  const omittedOptional = [];
  for (const rel of components) {
    const source = path.join(root, rel);
    if (!fs.existsSync(source) && optional.includes(rel)) {
      omittedOptional.push(rel);
      console.warn(`WARNING: optional component missing, building without it: ${rel} (${source} not found). The bundle will not carry the Colosseum arsenal; restore the trees into this checkout to include them.`);
      continue;
    }
    if (!fs.existsSync(source)) throw new Error(`release refused: mandatory component missing: ${rel}`);
    // dereference:false + verbatimSymlinks:true, the runtime copy's
    // own rule below: without them cpSync rewrites relative links
    // into absolute paths back into this source tree, and the
    // bundle validator rightly refuses the staged result (first
    // hit by the Colosseum trees' fixture links, 2026-11-27).
    let filter;
    if (rel === 'tools/colosseum') {
      const policyRoot = fs.existsSync(path.join(root, 'bundle-allowlist.json')) ? root : HERE;
      const allow = loadBundleAllowlist(policyRoot);
      const manifestPath = fs.existsSync(path.join(root, 'bundle-exclude-manifest.json')) ? path.join(root, 'bundle-exclude-manifest.json') : path.join(HERE, 'bundle-exclude-manifest.json');
      const manifest = loadBundleExcludeManifest(manifestPath);
      const srcRoot = path.resolve(source);
      filter = (src) => {
        const r = path.relative(srcRoot, path.resolve(src));
        if (r === '') return true;
        const relPath = 'tools/colosseum/' + r.split(path.sep).join('/');
        let st; try { st = fs.lstatSync(src); } catch { return false; }
        if (st.isDirectory()) return allow.allowsDir(relPath);
        return allow.allowsFile(relPath) && !stagedFileViolation(relPath, src, { allowlist: allow, manifest });
      };
    }
    if (cloneRuntimes && rel === 'tools/colosseum') {
      copyRuntime(source, path.join(out, rel), { cloneRuntimes, filter });
    } else {
      fs.cpSync(source, path.join(out, rel), { recursive: true, errorOnExist: true, dereference: false, verbatimSymlinks: true, ...(filter ? { filter } : {}) });
    }
  }
  const excluded = components.includes('tools/colosseum') && fs.existsSync(path.join(out, 'tools', 'colosseum'))
    ? applyBundleExclusions(out, loadBundleExcludeManifest(fs.existsSync(path.join(root, 'bundle-exclude-manifest.json')) ? path.join(root, 'bundle-exclude-manifest.json') : path.join(HERE, 'bundle-exclude-manifest.json'))) : { removed: [], absent: [] };
  if (components.includes('tools/colosseum') && fs.existsSync(path.join(out, 'tools', 'colosseum'))) {
    const src = (f) => (fs.existsSync(path.join(root, f)) ? root : HERE);
    verifyStagedAllowlist(out, { allowlist: loadBundleAllowlist(src('bundle-allowlist.json')), manifest: loadBundleExcludeManifest(path.join(src('bundle-exclude-manifest.json'), 'bundle-exclude-manifest.json')) });
  }
  return { omittedOptional, excluded };
}

// Owner ruling 2026-12-08: implant/stager payloads ("effectively a
// backdoor") and unsignable third-party artifacts never ship. Removed from
// the STAGED output only (the source trees are not touched), then the whole
// staged arsenal is re-walked so a renamed or newly vendored payload that
// matches a denyName pattern refuses the release instead of shipping.
export function loadBundleExcludeManifest(manifestPath = path.join(HERE, 'bundle-exclude-manifest.json')) {
  const m = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  if (m.schema !== 'scripture-armor.bundle-exclude/1' || !Array.isArray(m.deny) || !Array.isArray(m.denyName)) throw new Error('release refused: invalid bundle exclude manifest: ' + manifestPath);
  for (const e of m.deny) {
    if (!e || typeof e.path !== 'string' || !e.path.startsWith('tools/') || e.path.split('/').includes('..') || path.isAbsolute(e.path) || typeof e.reason !== 'string') throw new Error('release refused: invalid bundle exclude entry: ' + JSON.stringify(e));
  }
  const trees = m.denyTree || [], dirsNamed = m.denyDirsNamed || [];
  const safeRel = (p) => typeof p === 'string' && p.startsWith('tools/') && !p.split('/').includes('..') && !path.isAbsolute(p);
  for (const e of trees) if (!e || !safeRel(e.path) || typeof e.reason !== 'string') throw new Error('release refused: invalid bundle exclude tree: ' + JSON.stringify(e));
  for (const e of dirsNamed) if (!e || !safeRel(e.under) || typeof e.name !== 'string' || !/^[\w.-]+$/.test(e.name) || typeof e.reason !== 'string') throw new Error('release refused: invalid bundle exclude dir rule: ' + JSON.stringify(e));
  return { deny: m.deny, denyTree: trees, denyDirsNamed: dirsNamed, denyExecutableMagic: !!(m.denyExecutableMagic && m.denyExecutableMagic.enabled), denyName: m.denyName.map((e) => ({ ...e, re: new RegExp(e.pattern) })) };
}

// Opaque prebuilt executable? ELF, PE/MZ, thin or fat Mach-O (fat only when
// the arch count is small — Java .class files share the 0xCAFEBABE magic).
export function executableMagic(file) {
  let fd;
  try {
    fd = fs.openSync(file, 'r');
    const b = Buffer.alloc(8);
    if (fs.readSync(fd, b, 0, 8, 0) < 4) return null;
    if (b[0] === 0x7f && b.toString('latin1', 1, 4) === 'ELF') return 'ELF';
    if (b[0] === 0x4d && b[1] === 0x5a) return 'PE';
    const be = b.readUInt32BE(0);
    if ([0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe].includes(be)) return 'Mach-O';
    if (be === 0xcafebabe && b.readUInt32BE(4) > 0 && b.readUInt32BE(4) < 30) return 'Mach-O (fat)';
    return null;
  } catch { return null; } finally { if (fd !== undefined) try { fs.closeSync(fd); } catch {} }
}

// True when a staged relative path falls under any exclusion rule.
export function isExcluded(rel, manifest) {
  if (manifest.deny.some((e) => e.path === rel)) return true;
  if ((manifest.denyTree || []).some((e) => rel === e.path || rel.startsWith(e.path + '/'))) return true;
  return (manifest.denyDirsNamed || []).some((e) => rel.startsWith(e.under + '/') && rel.slice(e.under.length + 1).split('/').slice(0, -1).includes(e.name));
}
export function applyBundleExclusions(out, manifest) {
  const root = fs.realpathSync(out);
  const removed = [], absent = [];
  for (const entry of manifest.deny) {
    const target = path.join(root, entry.path);
    if (!fs.existsSync(target)) { absent.push(entry.path); continue; }
    const real = fs.realpathSync(target);
    if (!real.startsWith(root + path.sep)) throw new Error('release refused: bundle exclusion escapes the staged output: ' + entry.path);
    fs.rmSync(target, { force: true });
    if (fs.existsSync(target)) throw new Error('release refused: bundle exclusion failed to remove: ' + entry.path);
    removed.push(entry.path);
  }
  // Whole folders (an excluded tool's leftover tree, a prebuilt dist/).
  for (const entry of manifest.denyTree || []) {
    const target = path.join(root, entry.path);
    if (!fs.existsSync(target)) { absent.push(entry.path); continue; }
    const real = fs.realpathSync(target);
    if (!real.startsWith(root + path.sep)) throw new Error('release refused: bundle exclusion escapes the staged output: ' + entry.path);
    fs.rmSync(target, { recursive: true, force: true });
    if (fs.existsSync(target)) throw new Error('release refused: bundle exclusion failed to remove: ' + entry.path);
    removed.push(entry.path + '/');
  }
  // Every directory with a given name under a subtree (e.g. each atomics/*/bin).
  for (const rule of manifest.denyDirsNamed || []) {
    const under = path.join(root, rule.under);
    if (!fs.existsSync(under)) { absent.push(rule.under + '/**/' + rule.name); continue; }
    const collect = () => {
      const hits = [];
      const walk = (dir, rel) => {
        for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
          if (!e.isDirectory() || e.isSymbolicLink()) continue;
          const r = rel + '/' + e.name;
          if (e.name === rule.name) hits.push(r); else walk(path.join(dir, e.name), r);
        }
      };
      walk(under, rule.under);
      return hits;
    };
    for (const r of collect()) { fs.rmSync(path.join(root, r), { recursive: true, force: true }); removed.push(r + '/'); }
    const left = collect();
    if (left.length) throw new Error('release refused: excluded directory still present: ' + left[0]);
  }
  // Every opaque prebuilt executable left in the staged arsenal.
  if (manifest.denyExecutableMagic) {
    const arsenalRoot = path.join(root, 'tools', 'colosseum');
    const sweep = (dir, rel) => {
      for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
        const abs = path.join(dir, e.name), r = rel + '/' + e.name;
        if (e.isDirectory()) sweep(abs, r);
        else if (e.isFile() && executableMagic(abs)) { fs.rmSync(abs, { force: true }); removed.push(r); }
      }
    };
    if (fs.existsSync(arsenalRoot)) sweep(arsenalRoot, 'tools/colosseum');
  }
  const offenders = [];
  const walk = (dir, rel) => {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      const r = rel + '/' + e.name;
      if (e.isDirectory()) walk(path.join(dir, e.name), r);
      else if (manifest.denyName.some((d) => d.re.test(e.name))) offenders.push(r);
    }
  };
  const arsenal = path.join(root, 'tools', 'colosseum');
  if (fs.existsSync(arsenal)) walk(arsenal, 'tools/colosseum');
  if (offenders.length) throw new Error('release refused: excluded payload class still in the staged bundle: ' + offenders.slice(0, 5).join(', '));
  if (removed.length) console.log(`bundle exclusions: removed ${removed.length} payload/unsignable file(s) from the staged arsenal (source untouched)`);
  return { removed, absent };
}

// Stage tools/armor-bughunt-mcp from the repo root into the bundle at
// tools/armor-bughunt-mcp, beside the Armor files the server drives. Copies
// only the named files, so test files stay in the checkout.
export function stageBughuntMcp(out, { source = path.join(HERE, '..', 'tools', 'armor-bughunt-mcp') } = {}) {
  const src = path.resolve(source);
  for (const file of BUGHUNT_MCP_FILES) {
    const f = path.join(src, file);
    let st;
    try { st = fs.lstatSync(f); } catch { throw new Error(`release refused: mandatory component missing: ${BUGHUNT_MCP_COMPONENT}/${file} (${src} not found)`); }
    if (!st.isFile() || st.isSymbolicLink()) throw new Error(`release refused: bug-hunt MCP component is not a regular file: ${BUGHUNT_MCP_COMPONENT}/${file}`);
  }
  const dest = path.join(out, BUGHUNT_MCP_COMPONENT);
  fs.mkdirSync(dest, { recursive: true });
  for (const file of BUGHUNT_MCP_FILES) {
    fs.copyFileSync(path.join(src, file), path.join(dest, file), fs.constants.COPYFILE_EXCL);
  }
  return { source: src, files: [...BUGHUNT_MCP_FILES] };
}

// Stage the trusted Gitleaks config at tools/blackhat-gitleaks/gitleaks.toml,
// where the bundled bug-hunt server looks for it. A Mach-O binary at
// bin/gitleaks is staged too when present; a binary for another platform is
// skipped with a warning.
export function stageBughuntGitleaks(out, { source = path.join(HERE, '..', 'tools', 'blackhat-gitleaks') } = {}) {
  const src = path.resolve(source);
  const config = path.join(src, 'gitleaks.toml');
  let st;
  try { st = fs.lstatSync(config); } catch { throw new Error(`release refused: mandatory component missing: ${BUGHUNT_GITLEAKS_COMPONENT}/gitleaks.toml (${src} not found)`); }
  if (!st.isFile() || st.isSymbolicLink()) throw new Error(`release refused: Gitleaks config is not a regular file: ${BUGHUNT_GITLEAKS_COMPONENT}/gitleaks.toml`);
  const dest = path.join(out, BUGHUNT_GITLEAKS_COMPONENT);
  fs.mkdirSync(dest, { recursive: true });
  fs.copyFileSync(config, path.join(dest, 'gitleaks.toml'), fs.constants.COPYFILE_EXCL);
  let binary = false;
  const binSrc = path.join(src, 'bin', 'gitleaks');
  if (fs.existsSync(binSrc)) {
    const binSt = fs.lstatSync(binSrc);
    if (binSt.isSymbolicLink() || !binSt.isFile()) throw new Error(`release refused: Gitleaks binary is not a regular file: ${BUGHUNT_GITLEAKS_COMPONENT}/bin/gitleaks`);
    const magic = executableMagic(binSrc);
    if (magic === 'Mach-O' || magic === 'Mach-O (fat)') {
      const binDest = path.join(dest, 'bin');
      fs.mkdirSync(binDest, { recursive: true });
      fs.copyFileSync(binSrc, path.join(binDest, 'gitleaks'), fs.constants.COPYFILE_EXCL);
      fs.chmodSync(path.join(binDest, 'gitleaks'), 0o755);
      binary = true;
    } else {
      console.warn(`WARNING: Gitleaks binary at ${binSrc} is not a Mach-O file; not staged. Build it on this Mac with node tools/blackhat-gitleaks/build-macos.mjs.`);
    }
  }
  return { source: src, files: binary ? ['gitleaks.toml', 'bin/gitleaks'] : ['gitleaks.toml'] };
}

export function stageStandaloneSources(out, { reaDir = path.join(HERE, '..', 'lib'), bughuntDir = path.join(HERE, '..', 'tools', 'armor-bughunt-mcp'), gitleaksDir = path.join(HERE, '..', 'tools', 'blackhat-gitleaks'), flavor = 'full', packageProfile = null, cloneRuntimes = false } = {}) {
  if (!BUILD_FLAVORS.includes(flavor)) throw new Error(`release refused: unknown build flavor: ${flavor}`);
  if (packageProfile !== null && !OPTIONAL_PACKAGE_PROFILES.includes(packageProfile))
    throw new Error(`release refused: unknown package profile: ${packageProfile}`);
  let offlineStager;
  if (packageProfile === 'offline-static-review') {
    // Optional source-build helper only. A default build or npm install never
    // loads, bundles, or activates the profile or its helpers.
    const helper = './test/offline-static-review/stage-installer-component.mjs';
    if (!fs.existsSync(path.join(HERE, helper)))
      throw new Error('release refused: offline-static-review requires a source checkout');
    offlineStager = requireBuildModule(helper);
    offlineStager.assertOfflineStageDestination(out);
  }
  if (fs.existsSync(out)) throw new Error('release refused: source output already exists: ' + out);
  fs.mkdirSync(out, offlineStager ? { mode:0o700 } : { recursive: true });
  const { omittedOptional } = stageSourceComponents(out, { cloneRuntimes });
  stageBughuntMcp(out, { source: bughuntDir });
  stageBughuntGitleaks(out, { source: gitleaksDir });
  // The source checkout is Kingmaker-bundled; the independent distribution has
  // its own explicit, shipped product policy instead of rewriting key paths.
  fs.writeFileSync(path.join(out, 'product.json'), JSON.stringify(flavor === 'small'
    ? { schema: 'scripture-armor.product/1', product: 'standalone', flavor: 'small', streaming: { schema: 'scripture-armor.streaming/1', awareness: 'invocation-aware-only' } }
    : { schema: 'scripture-armor.product/1', product: 'standalone' }) + '\n');
  // Brain Library dropdown chain (see BRAIN_PICKER_LIB_FILES): staged for
  // EVERY flavor — the dashboard ships in both — flat under brain-picker/
  // from the lib directory (reaDir), byte-identical to the checkout's lib/
  // copies, so the bundle form and the checkout form run the same picker
  // code and the binding's bundle-resident candidate resolves.
  fs.mkdirSync(path.join(out, 'brain-picker'));
  for (const file of BRAIN_PICKER_LIB_FILES) {
    const source = path.join(reaDir, file);
    if (!fs.existsSync(source)) throw new Error(`release refused: brain picker chain component missing: ${file}`);
    fs.copyFileSync(source, path.join(out, 'brain-picker', file), fs.constants.COPYFILE_EXCL);
  }
  if (flavor === 'small') {
    // The streaming flavor's additions. None of these files are in
    // SOURCE_COMPONENTS, so the full flavor's staged output is untouched.
    for (const file of SMALL_STREAMING_FILES) {
      const source = path.join(HERE, file);
      if (!fs.existsSync(source)) throw new Error(`release refused: streaming component missing: ${file}`);
      fs.copyFileSync(source, path.join(out, file), fs.constants.COPYFILE_EXCL);
    }
    fs.mkdirSync(path.join(out, 'streaming'));
    for (const file of SMALL_STREAMING_UNITS) fs.copyFileSync(path.join(HERE, file), path.join(out, 'streaming', file.replace('streaming-', 'scripture-armor-')), fs.constants.COPYFILE_EXCL);
    // Bundle-resident puller chain (see SMALL_STREAMING_LIB_FILES): copied
    // from the lib directory (reaDir, the same source the REA components
    // come from) flat into streaming/, byte-identical to the checkout's
    // lib/ copies, so the bundle form and the checkout form run the same
    // puller code and the binding's bundle-resident candidate resolves.
    for (const file of SMALL_STREAMING_LIB_FILES) {
      const source = path.join(reaDir, file);
      if (!fs.existsSync(source)) throw new Error(`release refused: streaming puller chain component missing: ${file}`);
      fs.copyFileSync(source, path.join(out, 'streaming', file), fs.constants.COPYFILE_EXCL);
    }
    // The per-device choice lives here at install/config time: 'streaming'
    // (this build's binding active) or 'full' (a full build replaces this
    // one). Recorded in the open; changing it never happens silently.
    fs.writeFileSync(path.join(out, 'streaming', 'config.json'), `${JSON.stringify({
      schema: 'scripture-armor.streaming/1',
      choice: 'streaming',
      awareness: 'invocation-aware-only',
      note: 'This build is invocation-aware only: streamed capability is inert until a function call invokes it, and nothing here watches between calls. Omni-awareness is the full build.',
      portionStore: 'portions',
      churn: { schedule: 'daily', command: 'node churn-scan.mjs --store <portion-store>', staleDays: 30, maxBytes: 2147483648 },
      binding: { puller: 'streaming/brain-puller.mjs (bundle-resident Brain Library streaming layer; checkout fallback ../lib/brain-puller.mjs)', status: 'resolved at invocation time; fails closed when absent' },
    }, null, 2)}\n`);
  }
  fs.mkdirSync(path.join(out, 'rea'));
  for (const file of ['rea.mjs', 'rea-rules.mjs']) fs.copyFileSync(path.join(reaDir, file), path.join(out, 'rea', file), fs.constants.COPYFILE_EXCL);
  // The every-language source rules the repeat-until-clean code scan reads with.
  const langs = path.join(HERE, '..', 'scan-langs.mjs');
  if (!fs.existsSync(langs)) throw new Error('release refused: mandatory component missing: scan-langs.mjs');
  fs.copyFileSync(langs, path.join(out, 'rea', 'scan-langs.mjs'), fs.constants.COPYFILE_EXCL);

  // The account-session adapter is package-local (lib/keychain-seal.mjs,
  // byte-identical to the repo-level lib/ copy) and imported as
  // './lib/keychain-seal.mjs', so the npm package and this bundle share one
  // layout and nothing is rewritten at staging time.
  const adapter = path.join(HERE, 'lib', 'keychain-seal.mjs');
  if (!fs.existsSync(adapter)) throw new Error('release refused: mandatory component missing: lib/keychain-seal.mjs');
  fs.mkdirSync(path.join(out, 'lib'));
  fs.copyFileSync(adapter, path.join(out, 'lib', 'keychain-seal.mjs'), fs.constants.COPYFILE_EXCL);
  const original = fs.readFileSync(path.join(out, 'account-session-store.mjs'), 'utf8');
  if (original.split("from './lib/keychain-seal.mjs'").length !== 2 || original.includes("from '../lib/")) throw new Error('release refused: unexpected account session adapter import');
  if (offlineStager) {
    offlineStager.stageOfflineAnalyzerInstallerComponent(path.join(out, 'installer-components'));
  }
  return { omittedOptional };
}

export const UNUSED_JDK_BINARIES = Object.freeze(['rmiregistry', 'jwebserver', 'jstatd', 'jdb']);
export const STRIPPED_GHIDRA_SURFACES = Object.freeze([
  'Ghidra/Features/PDB',
  'Ghidra/Features/MicrosoftCodeAnalyzer',
  'Ghidra/Configurations/Public_Release/data/PDB_SYMBOL_SERVER_URLS.pdburl',
  'Ghidra/Configurations/Public_Release/data/DWARF.debuginfod_urls',
  'support/ghidraDebug',
  'support/bsim',
  'support/bsim_ctl',
  'support/pyghidraRun',
  'support/updateServerAllowList',
  'support/GhidraGo',
  'support/ghidraGo',
  'support/gradle',
  'support/jshellRun',
]);

export function stripUnusedJdkBinaries(jdkHome) {
  const removed = [];
  const bin = path.join(jdkHome, 'bin');
  for (const name of UNUSED_JDK_BINARIES) {
    for (const file of [path.join(bin, name), path.join(bin, name + '.exe')]) {
      if (!fs.existsSync(file)) continue;
      fs.rmSync(file, { force: true });
      if (fs.existsSync(file)) throw new Error('release refused: failed to strip unused JDK binary: ' + file);
      removed.push(path.basename(file));
    }
  }
  return { removed };
}

export function loadGhidraPruneManifest(manifestPath = path.join(HERE, 'ghidra-prune-manifest.json')) {
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  if (manifest.schema !== 'scripture-armor.ghidra-prune/1' || !Array.isArray(manifest.deny) || !manifest.deny.length) {
    throw new Error('release refused: invalid Ghidra prune manifest: ' + manifestPath);
  }
  for (const entry of manifest.deny) {
    if (!entry || typeof entry.path !== 'string' || !entry.path || path.isAbsolute(entry.path)
      || entry.path.split('/').some((part) => !part || part === '.' || part === '..')) {
      throw new Error('release refused: invalid Ghidra prune manifest entry: ' + JSON.stringify(entry));
    }
  }
  if (manifest.denyIfPresent !== undefined) {
    if (!Array.isArray(manifest.denyIfPresent)) throw new Error('release refused: invalid Ghidra prune manifest denyIfPresent');
    for (const entry of manifest.denyIfPresent) {
      if (!entry || typeof entry.path !== 'string' || !entry.path || path.isAbsolute(entry.path)
        || entry.path.split('/').some((part) => !part || part === '.' || part === '..')) {
        throw new Error('release refused: invalid Ghidra prune manifest denyIfPresent entry: ' + JSON.stringify(entry));
      }
    }
  }
  return manifest;
}

// Removes the manifest's deny paths from a STAGED COPY of the Ghidra home
// (never from a source home: callers pass the bundle-internal destination).
// Fail-closed by this tree's convention: a Ghidra version other than the
// manifest's basis, or a deny path that is absent (layout drift), refuses
// the release instead of silently shipping an unpruned or wrongly pruned
// payload. Deny paths that are bundles of locally built natives the REA
// runtime actually loads (Decompiler/os, GPL/DemanglerGnu/os) are refused
// as manifest errors — the prune exists to cut what REA never loads.
export function applyGhidraPrune(stagedGhidraHome, { manifest = loadGhidraPruneManifest() } = {}) {
  const root = fs.realpathSync(stagedGhidraHome);
  const props = fs.readFileSync(path.join(root, 'Ghidra', 'application.properties'), 'utf8');
  const version = /^application.version=(.+)$/m.exec(props)?.[1]?.trim();
  if (version !== manifest.ghidraVersion) {
    throw new Error(`release refused: Ghidra prune manifest is written for Ghidra ${manifest.ghidraVersion}, staged home is ${version || 'unknown'}`);
  }
  for (const entry of manifest.deny) {
    if (/(^|\/)os$/.test(entry.path) || entry.path.includes('/os/')) {
      throw new Error('release refused: Ghidra prune manifest may not deny a native os payload: ' + entry.path);
    }
  }
  let removedFiles = 0, removedBytes = 0, skippedIfPresent = 0;
  const removeEntry = (entry, { required }) => {
    const target = path.join(root, entry.path);
    if (!fs.existsSync(target)) {
      if (required) throw new Error('release refused: Ghidra prune target absent (layout drift?): ' + entry.path);
      skippedIfPresent += 1;
      return;
    }
    const real = fs.realpathSync(target);
    if (real !== root && !real.startsWith(root + path.sep)) throw new Error('release refused: Ghidra prune target escapes the staged home: ' + entry.path);
    const tally = (dir) => {
      for (const name of fs.readdirSync(dir)) {
        const file = path.join(dir, name), st = fs.lstatSync(file);
        if (st.isDirectory()) tally(file);
        else if (st.isFile()) { removedFiles += 1; removedBytes += st.size; }
      }
    };
    const st = fs.lstatSync(target);
    if (st.isDirectory()) tally(target);
    else if (st.isFile()) { removedFiles += 1; removedBytes += st.size; }
    fs.rmSync(target, { recursive: true, force: true });
    if (fs.existsSync(target)) throw new Error('release refused: Ghidra prune failed to remove: ' + entry.path);
  };
  for (const entry of manifest.deny) {
    if (/(^|\/)os$/.test(entry.path) || entry.path.includes('/os/')) {
      throw new Error('release refused: Ghidra prune manifest may not deny a native os payload: ' + entry.path);
    }
    removeEntry(entry, { required: true });
  }
  // denyIfPresent covers build products (gradle buildNatives output trees)
  // that exist only on a home where natives were built locally — on the Mac
  // release home they are duplicate native copies and are removed; on any
  // other home their absence is normal and is not drift.
  for (const entry of manifest.denyIfPresent || []) {
    if (/(^|\/)os$/.test(entry.path) || entry.path.includes('/os/')) {
      throw new Error('release refused: Ghidra prune manifest may not deny a native os payload: ' + entry.path);
    }
    removeEntry(entry, { required: false });
  }
  return { entries: manifest.deny.length, removedFiles, removedBytes, skippedIfPresent };
}

// Brings an already-pruned Ghidra home up to the CURRENT deny manifest by
// removing only the denied paths that are still present. Unlike
// applyGhidraPrune it does not require older deny paths to exist: a pinned
// pre-pruned asset was cut against an earlier manifest, so those paths are
// already gone. Used by CI before the strict verifyGhidraAlreadyPruned gate.
export function reconcilePreprunedGhidraHome(ghidraHome, { manifest = loadGhidraPruneManifest() } = {}) {
  const root = fs.realpathSync(ghidraHome);
  const props = fs.readFileSync(path.join(root, 'Ghidra', 'application.properties'), 'utf8');
  const version = /^application.version=(.+)$/m.exec(props)?.[1]?.trim();
  if (version !== manifest.ghidraVersion) {
    throw new Error(`release refused: Ghidra prune manifest is written for Ghidra ${manifest.ghidraVersion}, staged home is ${version || 'unknown'}`);
  }
  const entries = [...manifest.deny, ...(manifest.denyIfPresent || [])];
  for (const entry of entries) {
    if (/(^|\/)os$/.test(entry.path) || entry.path.includes('/os/')) {
      throw new Error('release refused: Ghidra prune manifest may not deny a native os payload: ' + entry.path);
    }
  }
  const removed = [];
  for (const entry of entries) {
    const target = path.join(root, entry.path);
    if (!fs.existsSync(target)) continue;
    const real = fs.realpathSync(target);
    if (real !== root && !real.startsWith(root + path.sep)) throw new Error('release refused: Ghidra prune target escapes the staged home: ' + entry.path);
    fs.rmSync(target, { recursive: true, force: true });
    if (fs.existsSync(target)) throw new Error('release refused: Ghidra prune failed to remove: ' + entry.path);
    removed.push(entry.path);
  }
  return { entries: entries.length, removed };
}

export function verifyGhidraAlreadyPruned(stagedGhidraHome, { manifest = loadGhidraPruneManifest() } = {}) {
  const root = fs.realpathSync(stagedGhidraHome);
  const props = fs.readFileSync(path.join(root, 'Ghidra', 'application.properties'), 'utf8');
  const version = /^application.version=(.+)$/m.exec(props)?.[1]?.trim();
  if (version !== manifest.ghidraVersion) {
    throw new Error(`release refused: Ghidra prune manifest is written for Ghidra ${manifest.ghidraVersion}, staged home is ${version || 'unknown'}`);
  }
  const denied = [...manifest.deny, ...(manifest.denyIfPresent || [])]
    .filter((entry) => fs.existsSync(path.join(root, entry.path)))
    .map((entry) => entry.path);
  if (denied.length) throw new Error(`release refused: pre-pruned Ghidra still contains denied path: ${denied[0]}`);
  return { entries: manifest.deny.length + (manifest.denyIfPresent || []).length };
}

// Platform directories Ghidra actually ships for macOS. Every other child of
// an os/ directory is a foreign native tree (win_*, linux_*, freebsd_*, …).
const MAC_GHIDRA_OS = new Set(['mac_arm_64', 'mac_x86_64']);

function stagedRel(root, abs) {
  return path.relative(root, abs).split(path.sep).join('/');
}

function removeStagedPath(root, abs) {
  const lst = fs.lstatSync(abs);
  if (lst.isSymbolicLink()) {
    fs.unlinkSync(abs);
    return;
  }
  const real = fs.realpathSync(abs);
  if (real !== root && !real.startsWith(root + path.sep)) {
    throw new Error('release refused: Ghidra prune target escapes the staged home: ' + stagedRel(root, abs));
  }
  fs.rmSync(abs, { recursive: true, force: true });
  if (fs.existsSync(abs)) throw new Error('release refused: Ghidra prune failed to remove: ' + stagedRel(root, abs));
}

// Drops non-macOS os/* trees and any leftover .dll/.exe from a staged Ghidra
// home. mac_arm_64 and mac_x86_64 are kept. The manifest is not allowed to
// name os/ paths; this is a separate, deterministic pass.
export function stripNonMacGhidraPlatforms(stagedGhidraHome) {
  const root = fs.realpathSync(stagedGhidraHome);
  const props = path.join(root, 'Ghidra', 'application.properties');
  let propsStat;
  try { propsStat = fs.lstatSync(props); } catch {
    throw new Error('release refused: staged Ghidra home is missing application.properties');
  }
  if (!propsStat.isFile()) throw new Error('release refused: staged Ghidra home is missing application.properties');
  const kept = [];
  let removedDirs = 0;
  let removedBinaries = 0;
  const walkOs = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const abs = path.join(dir, entry.name);
      if (entry.isSymbolicLink()) continue;
      if (!entry.isDirectory()) continue;
      if (entry.name === 'os') {
        for (const child of fs.readdirSync(abs, { withFileTypes: true })) {
          const childAbs = path.join(abs, child.name);
          if (!child.isDirectory() && !child.isSymbolicLink()) continue;
          if (MAC_GHIDRA_OS.has(child.name) && child.isDirectory() && !child.isSymbolicLink()) {
            kept.push(stagedRel(root, childAbs));
            walkOs(childAbs);
            continue;
          }
          if (MAC_GHIDRA_OS.has(child.name)) continue;
          removeStagedPath(root, childAbs);
          removedDirs += 1;
        }
        continue;
      }
      walkOs(abs);
    }
  };
  walkOs(root);
  const sweepBinaries = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const abs = path.join(dir, entry.name);
      if (entry.isDirectory() && !entry.isSymbolicLink()) {
        sweepBinaries(abs);
        continue;
      }
      if (!/\.(dll|exe)$/i.test(entry.name)) continue;
      removeStagedPath(root, abs);
      removedBinaries += 1;
    }
  };
  sweepBinaries(root);
  const leftovers = [];
  const verify = (dir) => {
    const parent = path.basename(dir);
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const abs = path.join(dir, entry.name);
      if (parent === 'os' && (entry.isDirectory() || entry.isSymbolicLink()) && !MAC_GHIDRA_OS.has(entry.name)) {
        leftovers.push(stagedRel(root, abs));
      }
      if (/\.(dll|exe)$/i.test(entry.name)) leftovers.push(stagedRel(root, abs));
      if (entry.isDirectory() && !entry.isSymbolicLink()) verify(abs);
    }
  };
  verify(root);
  if (leftovers.length) throw new Error('release refused: non-macOS Ghidra binary still staged: ' + leftovers[0]);
  for (const rel of kept) {
    if (!fs.statSync(path.join(root, rel)).isDirectory()) {
      throw new Error('release refused: macOS Ghidra natives were removed: ' + rel);
    }
  }
  return { removedDirs, removedBinaries, kept };
}

function assertNoSymlinks(root) {
  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const abs = path.join(dir, entry.name);
      if (entry.isSymbolicLink()) {
        throw new Error('release refused: staged JDK still contains a symlink: ' + stagedRel(root, abs));
      }
      if (entry.isDirectory()) walk(abs);
    }
  };
  walk(root);
}

function resolveJdkLink(root, linkPath) {
  const rel = stagedRel(root, linkPath);
  let real;
  try { real = fs.realpathSync(linkPath); } catch {
    throw new Error('release refused: JDK symlink is broken or loops: ' + rel);
  }
  if (!real.startsWith(root + path.sep)) throw new Error('release refused: JDK symlink escapes the staged JDK: ' + rel);
  return { rel, real };
}

function copyResolvedInside(root, real, dest, stack, rel) {
  if (dest === real || dest.startsWith(real + path.sep)) {
    throw new Error('release refused: JDK symlink loops inside the staged JDK: ' + rel);
  }
  const target = fs.lstatSync(real);
  if (target.isFile()) {
    fs.copyFileSync(real, dest, fs.constants.COPYFILE_EXCL);
    fs.chmodSync(dest, target.mode & 0o777);
    return;
  }
  if (!target.isDirectory()) throw new Error('release refused: JDK symlink target is not a regular file: ' + rel);
  if (stack.has(real)) throw new Error('release refused: JDK symlink loops inside the staged JDK: ' + rel);
  stack.add(real);
  fs.mkdirSync(dest, { mode: 0o755 });
  for (const name of fs.readdirSync(real)) copyJdkEntry(root, path.join(real, name), path.join(dest, name), stack);
  fs.chmodSync(dest, target.mode & 0o777);
  stack.delete(real);
}

function copyJdkEntry(root, source, dest, stack) {
  const lst = fs.lstatSync(source);
  if (lst.isSymbolicLink()) {
    const { rel, real } = resolveJdkLink(root, source);
    copyResolvedInside(root, real, dest, stack, rel);
    return;
  }
  if (lst.isDirectory()) {
    if (stack.has(source)) throw new Error('release refused: JDK symlink loops inside the staged JDK: ' + stagedRel(root, source));
    stack.add(source);
    fs.mkdirSync(dest, { mode: 0o755 });
    for (const name of fs.readdirSync(source)) copyJdkEntry(root, path.join(source, name), path.join(dest, name), stack);
    fs.chmodSync(dest, lst.mode & 0o777);
    stack.delete(source);
    return;
  }
  if (lst.isFile()) {
    fs.copyFileSync(source, dest, fs.constants.COPYFILE_EXCL);
    fs.chmodSync(dest, lst.mode & 0o777);
    return;
  }
  throw new Error('release refused: JDK symlink target is not a regular file: ' + stagedRel(root, source));
}

// Replaces a symlink with a regular copy when its realpath stays strictly
// inside the staged JDK. A dangling link, a loop, or a target outside the
// JDK aborts the release before the outside bytes are copied.
export function dereferenceInTreeSymlinks(rootDir) {
  const root = fs.realpathSync(rootDir);
  let replaced = 0;
  const visit = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const abs = path.join(dir, entry.name);
      if (entry.isSymbolicLink()) {
        const { rel, real } = resolveJdkLink(root, abs);
        fs.unlinkSync(abs);
        copyResolvedInside(root, real, abs, new Set(), rel);
        replaced += 1;
        continue;
      }
      if (entry.isDirectory()) visit(abs);
    }
  };
  visit(root);
  assertNoSymlinks(root);
  return { replaced };
}

export function copyRuntime(source, destination, { cloneRuntimes = false, filter = null } = {}) {
  if (cloneRuntimes && typeof fs.constants.COPYFILE_FICLONE_FORCE !== 'number') throw new Error('release refused: forced filesystem cloning is unavailable');
  const root = fs.realpathSync(source), seen = new Set();
  function validate(dir) {
    const real = fs.realpathSync(dir);
    if (real !== root && !real.startsWith(root + path.sep)) throw new Error('release refused: prerequisite link escapes its runtime root');
    if (seen.has(real)) return;
    if (fs.statSync(dir).isDirectory()) { seen.add(real); for (const name of fs.readdirSync(dir)) validate(path.join(dir, name)); }
  }
  validate(root);
  // The validation above resolves every source link and refuses anything that
  // escapes the runtime root. Preserve those relative internal links verbatim:
  // Node's dereferencing copier rewrites them to absolute Homebrew Cellar
  // targets, which would make the distributable depend on this build machine.
  fs.cpSync(root, destination, { recursive: true, errorOnExist: true, dereference: false, verbatimSymlinks: true, ...(filter ? { filter } : {}), ...(cloneRuntimes ? { mode: fs.constants.COPYFILE_FICLONE_FORCE } : {}) });
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const reconcileAt = process.argv.indexOf('--prune-prepruned-ghidra');
  if (reconcileAt >= 0) {
    const dir = process.argv[reconcileAt + 1];
    if (!dir || dir.startsWith('--')) throw new Error('release refused: --prune-prepruned-ghidra requires a Ghidra home');
    const result = reconcilePreprunedGhidraHome(path.resolve(dir));
    console.log(result.removed.length
      ? `pre-pruned Ghidra: removed ${result.removed.length} denied path(s) still present: ${result.removed.join(', ')}`
      : `pre-pruned Ghidra: already matches the current deny manifest (${result.entries} entries)`);
    process.exit(0);
  }
  const recordAt = process.argv.indexOf('--record-compiled-macho');
  if (recordAt >= 0) {
    const attestation = process.argv[recordAt + 1];
    const appAt = process.argv.indexOf('--app');
    const app = appAt >= 0 ? process.argv[appAt + 1] : '';
    if (!attestation || attestation.startsWith('--') || !app || app.startsWith('--')) {
      throw new Error('release refused: --record-compiled-macho requires an attestation file and --app');
    }
    const machos = [];
    for (let i = 0; i < process.argv.length; i += 1) {
      if (process.argv[i] !== '--macho') continue;
      const rel = process.argv[i + 1];
      if (!rel || rel.startsWith('--')) throw new Error('release refused: --macho requires a bundle-relative path');
      machos.push(rel);
    }
    const recorded = recordCompiledMachOs(path.resolve(attestation), path.resolve(app), machos);
    for (const record of recorded) console.log(`attested ${record.path} ${record.sha256}`);
    process.exit(0);
  }
  const verifyAt = process.argv.indexOf('--verify-allowlist');
  if (verifyAt >= 0) {
    const dir = process.argv[verifyAt + 1];
    if (!dir || dir.startsWith('--')) throw new Error('release refused: --verify-allowlist requires the staged armor dir');
    const policyAt = process.argv.indexOf('--policy');
    const policyDir = policyAt >= 0 ? process.argv[policyAt + 1] : HERE;
    if (!policyDir || policyDir.startsWith('--')) throw new Error('release refused: --policy requires the repo policy directory');
    const attAt = process.argv.indexOf('--attestation');
    const attestation = attAt >= 0 ? process.argv[attAt + 1] : '';
    const result = verifyStagedAllowlist(path.resolve(dir), {
      policyDir: path.resolve(policyDir),
      ...(attestation && !attestation.startsWith('--') ? { attestation: path.resolve(attestation) } : {}),
    });
    console.log(result.colosseum
      ? `bundle allowlist: scanned ${result.files} staged file(s); arsenal paths allowlisted and none excluded`
      : `bundle allowlist: colosseum absent; scanned ${result.files} staged file(s); no denied payload`);
    process.exit(0);
  }
  const refreshAt = process.argv.indexOf('--refresh-manifest');
  if (refreshAt >= 0) {
    const out = process.argv[refreshAt + 1];
    if (!out) throw new Error('release refused: --refresh-manifest requires a bundle path');
    const baselineAt = process.argv.indexOf('--baseline');
    const baseline = baselineAt >= 0 ? process.argv[baselineAt + 1] : '';
    if (!baseline || baseline.startsWith('--')) throw new Error('release refused: --refresh-manifest requires --baseline pointing at a build attestation outside the bundle');
    console.log(`refreshed ${refreshBundleManifest(path.resolve(out), { baseline: path.resolve(baseline) })} bundle records after signing`);
  } else buildStandalone();
}

export function collectBundleRecords(out) {
  const records = [];
  // macOS exposes the temp directory through both /var and /private/var. Use
  // the canonical bundle root for containment comparisons so an internal link
  // is not falsely classified as external because of that path alias.
  const bundleRoot = fs.realpathSync(out);
  function walk(dir) {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const file = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(file);
      else if (entry.isFile()) {
        const rel = path.relative(out, file).split(path.sep).join('/');
        const bytes = fs.readFileSync(file);
        records.push({ path: rel, size: bytes.length, mode: fs.statSync(file).mode & 0o777, sha256: crypto.createHash('sha256').update(bytes).digest('hex') });
      } else if (entry.isSymbolicLink()) {
        const real = fs.realpathSync(file);
        if (real !== bundleRoot && !real.startsWith(bundleRoot + path.sep)) throw new Error('release refused: bundle symlink points outside the bundle: ' + file);
        records.push({ path: path.relative(out, file).split(path.sep).join('/'), type: 'symlink', target: path.relative(bundleRoot, real).split(path.sep).join('/') });
      }
    }
  }
  walk(out);
  return records;
}
