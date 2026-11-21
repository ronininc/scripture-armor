#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { verifyPrerequisites } from './prerequisite-readiness.mjs';
import { stageLbToolkit, LB_TOOLKIT_MANIFEST } from './lb-toolkit.mjs';
import { stageBundledNode, NODE_BIN_REL, PINNED_NODE_VERSION } from './node-runtime.mjs';
import { assertAdmittedNodeDist, assertPortableMachO, assertToolkitAdmitted, machoLinkage } from './runtime-admission.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const PRODUCT_VERSION = JSON.parse(fs.readFileSync(path.join(HERE, 'package.json'), 'utf8')).version;
const SOURCE_COMPONENTS = [
  'armor.mjs', 'vaultd.mjs', 'daemon-hardening.mjs', 'bounded-lines.mjs', 'dock-proof.mjs', 'output-seal.mjs', 'cell.mjs', 'airlock.mjs', 'scan.mjs', 'finding-explain.mjs', 'launch.mjs',
  'terms.mjs', 'open-standalone.mjs', 'dashboard.mjs', 'dashboard-view.mjs', 'security-test.mjs', 'active-proof.mjs', 'engagement.mjs', 'finding-lifecycle.mjs', 'compliance.mjs', 'evidence-bundle.mjs', 'export-report.mjs', 'scheduled-retest.mjs', 'critical-alert.mjs', 'findings-box.mjs', 'engagement-credentials.mjs', 'run-safety.mjs', 'client-view.mjs', 'retention.mjs', 'java4shell-module.mjs', 'php-shell-module.mjs', 'auto-shield.mjs', 'boot-sequence.mjs', 'breach-response.mjs', 'credential-vault.mjs',
  'entitlement-client.mjs', 'entitlement-gate.mjs', 'membership-trial.mjs', 'account-session.mjs', 'account-session-store.mjs', 'submit-request.mjs', 'submit-transport-guard.mjs', 'installation-health.mjs', 'activation-flow.mjs', 'paid-activation.mjs',
  'refit-net.mjs', 'package.json', 'README.md', 'FORMAT.md', 'LICENSE',
  'product-paths.mjs', 'product.json', 'vault-paths.mjs', 'prerequisite-readiness.mjs', 'daemon-transport.mjs',
  'installation-metadata.mjs', 'protection-status.mjs', 'analysis-runtime.mjs',
  'protection-feed.mjs', 'agnostic-review.mjs', 'format-inspect.mjs', 'review-worker.mjs', 'review-presentation.mjs', 'review-intake.mjs', 'repository-review.mjs', 'repository-stream.mjs', 'review-controls.mjs', 'review-ejection.mjs', 'sandbox-review.mjs', 'sandbox-review-linux.mjs', 'linux-review-inner.sh', 'device-protection.mjs', 'device-scan-roots.json', 'key-transition.mjs', 'retired-key-recovery.mjs', 'rotation-candidate.mjs',
  'dns-profiles', 'ghidra-scripts', 'mac', 'linux', 'windows', 'ui',
  'ghidra-prune-manifest.json',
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
  // Local tool calls (armor-tools.mjs + its manifest): Armor's own commands, individually or as groups.
  'armor-tools.mjs', 'armor-tools.json',
  // Armor-guarded npm install (armor-tools tool install.npm): pinned digest + full scan before npm runs.
  'guarded-install.mjs', 'lb-supply-gate.mjs',
  // Armor's canonical governed Little Brother module (Solomon cut; see
  // LB-OWNERSHIP.md). lb-host.mjs#armorLbModulePath() resolves here. The
  // native toolkit staged by --lb-toolkit shares the littlebrother/ dir
  // (toolkit.json, bin/, licenses/, templates/) without overlapping lib/.
  'littlebrother',
  // Incident observation + export layer: dashboard.mjs imports incidents/dashboard-api.mjs.
  'incidents',
  // Little Brother native toolkit: the engine + the manifest verifier. The
  // binaries themselves are staged only with --lb-toolkit <dir> (below).
  'lb-engine.mjs', 'lb-toolkit.mjs',
  // LB access boundary (entitlement + signed scope + trust anchor + opt-in Linux fallback). Without these a built bundle
  // fails closed with lb-boundary-missing. firewall/{signing,trust,profile-store}.mjs ship with the firewall/ runtime.
  'lb-entitlement.mjs', 'lb-scope.mjs', 'lb-trust-anchor.mjs', 'lb-container-fallback.mjs',
  // LB execution boundary (sandbox-exec + scope proxy natively; gate container for the Linux fallback). Its proof
  // evidence ships in littlebrother/boundary/attestations/ and is bound to this file's bytes.
  'lb-exec-boundary.mjs',
  // The bundled Node runtime's build/verify module (launchers import it).
  'node-runtime.mjs', 'runtime-admission.mjs', // node-runtime imports runtime-admission (admitted-runtime checks)
  // 1.2.5 A3 modules (A4 launch proof 2026-11-21: the first notarized 1.2.5 exited on first start without them):
  // dashboard.mjs imports account-reset.mjs (Forgot password) and updater.mjs (signed self-updater);
  // launch.mjs imports updater-rollback.mjs (first-start liveness + rollback).
  'account-reset.mjs', 'updater.mjs', 'updater-rollback.mjs',
];
// Runtime trees imported by vaultd/airlock (vault/) and the firewall layer
// (firewall/). They are staged FILTERED: runtime modules and the pinned
// policy data only. Tests, evidence logs, the netns bench, native-extension
// sources, reports and checksum sidecars never enter the bundle.
// firewall/policy/test-blocklist-feed.json is NOT a test fixture despite its
// name: firewall/baseline.mjs loads it at runtime under a pinned sha256.
export const PACKAGED_RUNTIME_TREES = Object.freeze({
  vault: { include: /\.mjs$/ },
  firewall: { include: /(\.mjs|^policy\/[^/]+\.json)$/ },
});
const PACKAGED_TREE_EXCLUDED_DIRS = new Set(['test', 'tests', 'evidence', 'netns', 'native-macos', 'fixtures', 'node_modules']);
export function packagedTreeFiles(tree, root = HERE) {
  const rule = PACKAGED_RUNTIME_TREES[tree];
  if (!rule) throw new Error('release refused: unknown packaged tree: ' + tree);
  const base = path.join(root, tree), out = [];
  (function walk(dir) {
    for (const ent of fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      const abs = path.join(dir, ent.name), rel = path.relative(base, abs).split(path.sep).join('/');
      if (ent.isSymbolicLink()) throw new Error('release refused: link in packaged runtime tree: ' + tree + '/' + rel);
      if (ent.isDirectory()) { if (!PACKAGED_TREE_EXCLUDED_DIRS.has(ent.name)) walk(abs); continue; }
      if (ent.isFile() && rule.include.test(rel) && !/\.test\.mjs$/.test(rel)) out.push(rel);
    }
  })(base);
  if (!out.length) throw new Error('release refused: packaged runtime tree is empty: ' + tree);
  return out;
}

// Content that must never ship: private keys, owner identity stores, test
// trees. Checked over everything Armor itself stages (the third-party Ghidra,
// JDK and Node runtimes are pinned by hash instead and are not ours to scan).
const LEAK_PATH = /(^|\/)(test|tests|fixtures|evidence|__fixtures__)\/|\.test\.mjs$|(^|\/)(identity\.json|\.env|id_rsa|id_ed25519)$|\.(pem|key|p12|pfx|keychain|scripture)$/i;
const LEAK_TEXT = /REMOVED/;
export function assertNoBundleLeaks(out, records) {
  for (const r of records) {
    if (r.type || r.path.startsWith('tools/') || r.path.startsWith('runtime/')) continue;
    if (LEAK_PATH.test(r.path)) throw new Error('release refused: test, fixture or key material would ship: ' + r.path);
    if (r.size <= 8 * 1024 * 1024 && LEAK_TEXT.test(fs.readFileSync(path.join(out, r.path), 'latin1'))) throw new Error('release refused: private key material would ship: ' + r.path);
  }
}
// Build flavors of the SAME product (owner, 2026-11-05): 'full' is the
// unchanged default — full local runtimes embedded, exactly as this build
// line has always produced it. 'small' is the streaming flavor: the heavy
// runtime payload (Ghidra + JDK, copied in below as tools/ghidra and
// tools/jdk) is NOT embedded; the build ships the streaming binding, the
// per-device choice surface, and the daily churn scan instead. The choice
// is per-device at install/config time and never forced either way.
export const BUILD_FLAVORS = Object.freeze(['full', 'small']);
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

export function buildStandalone(args = process.argv.slice(2)) {
  const opt = (name) => { const i = args.indexOf(name); return i >= 0 ? args[i + 1] : null; };
  const out = path.resolve(opt('--out') || 'dist/scripture-armor');
  const flavor = opt('--flavor') || 'full';
  if (!BUILD_FLAVORS.includes(flavor)) throw new Error(`release refused: unknown build flavor: ${flavor}`);
  const ghidraHome = opt('--ghidra-home') || process.env.SCRIPTURE_GHIDRA_HOME;
  const jdkHome = opt('--jdk-home') || process.env.SCRIPTURE_JDK_HOME || process.env.JAVA_HOME;
  const reaDir = path.resolve(opt('--rea-dir') || path.join(HERE, '..', 'lib'));
  // Bundled Node. RELEASE build (the default): --node-dist / SCRIPTURE_NODE_DIST names the OFFICIAL nodejs.org
  // distribution directory (bin/node + LICENSE) of PINNED_NODE_VERSION, and the supply-chain gate must have ADMITTED
  // exactly those bytes (runtime-admission.mjs) — checked before the binary is ever executed; fails closed otherwise.
  // TEST-ONLY build: --allow-nonportable-node with --node-bin (SCRIPTURE_NODE_BIN) accepts any Node >= 24 (e.g.
  // Homebrew's, which needs /opt/homebrew at run time); BUNDLE.json records testOnly:true, releaseEligible:false.
  const nodeDist = opt('--node-dist') || process.env.SCRIPTURE_NODE_DIST;
  const allowNonPortableNode = args.includes('--allow-nonportable-node');
  const testOnlyNode = allowNonPortableNode;
  const explicitBin = opt('--node-bin') || process.env.SCRIPTURE_NODE_BIN;
  if (!testOnlyNode && explicitBin) throw new Error('release refused: --node-bin / SCRIPTURE_NODE_BIN is for TEST-ONLY builds (with --allow-nonportable-node); a release build takes only SCRIPTURE_NODE_DIST, the gate-admitted official distribution');
  if (!testOnlyNode && !nodeDist) throw new Error('release refused: set SCRIPTURE_NODE_DIST (--node-dist) to the official Node distribution admitted by the supply-chain gate');
  if (testOnlyNode && !explicitBin && !nodeDist) throw new Error('test build refused: --allow-nonportable-node needs --node-bin or --node-dist');
  const nodeBin = explicitBin || path.join(nodeDist, process.platform === 'win32' ? 'node.exe' : path.join('bin', 'node'));
  const nodeLicense = opt('--node-license') || (nodeDist ? path.join(nodeDist, 'LICENSE') : null);
  const nodeAdmission = testOnlyNode ? null : assertAdmittedNodeDist(nodeDist);
  if (nodeAdmission && nodeAdmission.version !== PINNED_NODE_VERSION) throw new Error(`release refused: the admitted Node distribution is ${nodeAdmission.version}, this build pins ${PINNED_NODE_VERSION}`);
  const reuseManifest = opt('--verified-runtime-manifest');
  const reuseDigest = opt('--verified-runtime-sha256');
  if (reuseManifest || reuseDigest) verifyRuntimeReuse({ manifestPath: reuseManifest, sha256: reuseDigest, ghidraHome, jdkHome });
  const readiness = flavor === 'small' ? null : verifyPrerequisites({ ghidraHome, jdkHome, nodeBin, expectNodeVersion: testOnlyNode ? null : PINNED_NODE_VERSION });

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


  stageStandaloneSources(out, { reaDir, flavor });
  if (flavor === 'full') {
    copyRuntime(ghidraHome, path.join(out, 'tools', 'ghidra'), { cloneRuntimes: args.includes('--clone-runtimes') });
    // Route B (2026-11-05): the staged Ghidra is pruned per the manifest kept
    // as data beside this builder. The source Ghidra home is never modified —
    // the Mac native build compiles from it before staging — and the JDK copy
    // is unchanged (the bundled JDK is pre-signed upstream and drew no flags).
    // The small flavor embeds no runtimes, so there is nothing to prune there.
    const prune = reuseManifest ? { removedFiles: 0, removedBytes: 0, entries: 0, skippedIfPresent: 0 } : applyGhidraPrune(path.join(out, 'tools', 'ghidra'));
    console.log(`ghidra prune: removed ${prune.removedFiles} files, ${prune.removedBytes} bytes (${prune.entries} manifest entries, ${prune.skippedIfPresent} build-product entries absent)`);
    // A source home that Ghidra has ever run from in place carries empty
    // <lang>.sla.lock files (Ghidra 12.2 creates one per language). They are
    // runtime litter, not engine content: never ship or pin them.
    console.log(`ghidra lock files dropped from staged copy: ${removeGhidraLockFiles(path.join(out, 'tools', 'ghidra'))}`);
    copyRuntime(jdkHome, path.join(out, 'tools', 'jdk'), { cloneRuntimes: args.includes('--clone-runtimes') });
  }

  // Little Brother native toolkit (optional until the owner/legal licence
  // decisions land): a prepared, already-vetted directory — never a download.
  // Staging refuses any binary whose bytes differ from toolkit.json; the
  // records pass below then pins every staged file in BUNDLE.json.
  const nodeRuntime = stageBundledNode({ nodeBin, licenseFile: nodeLicense, out, allowNonPortable: allowNonPortableNode, expectVersion: testOnlyNode ? null : PINNED_NODE_VERSION });
  if (testOnlyNode) { nodeRuntime.testOnly = true; nodeRuntime.releaseEligible = false; } else nodeRuntime.supplyGate = nodeAdmission;

  const lbToolkitDir = opt('--lb-toolkit');
  // The supply gate is re-verified HERE, at build time, for the exact staged bytes against this tree's inventory and
  // pinned owner key (2026-11-18): a toolkit directory is never trusted because it exists.
  if (lbToolkitDir) assertToolkitAdmitted(path.resolve(lbToolkitDir));
  const lbStaged = lbToolkitDir ? stageLbToolkit(path.resolve(lbToolkitDir), out) : null;

  const records = collectBundleRecords(out);
  const required = [
    'armor.mjs', 'vaultd.mjs', 'daemon-hardening.mjs', 'bounded-lines.mjs', 'dock-proof.mjs', 'output-seal.mjs', 'dashboard.mjs', 'credential-vault.mjs', 'scan.mjs', 'daemon-transport.mjs',
    'entitlement-client.mjs', 'membership-trial.mjs', 'account-session.mjs', 'account-session-store.mjs', 'submit-request.mjs', 'submit-transport-guard.mjs', 'installation-health.mjs', 'activation-flow.mjs', 'paid-activation.mjs',
    'rea/rea.mjs', 'rea/rea-rules.mjs', 'lib/keychain-seal.mjs', 'ghidra-scripts/ScriptureScan.java',
    'ui/scripture-armor-crest-ronin.png',
    'mac/ScriptureArmorApp.swift', 'mac/build-native-app.sh',
  ];
  if (flavor === 'small') required.push('streaming-binding.mjs', 'churn-scan.mjs', 'streaming-choice.md', 'streaming/config.json', ...SMALL_STREAMING_LIB_FILES.map((f) => `streaming/${f}`));
  required.push(NODE_BIN_REL, 'runtime/node/LICENSE', 'node-runtime.mjs', 'vault/vault.mjs', 'vault/owner-approval.mjs', 'vault/airlock-profiles.mjs', 'vault/checkpoint.mjs', 'firewall/baseline.mjs', 'firewall/policy/baseline-policy.v2.json', 'littlebrother/lib/littlebrother.mjs', 'lb-entitlement.mjs', 'lb-scope.mjs', 'lb-trust-anchor.mjs', 'lb-exec-boundary.mjs', 'littlebrother/boundary/gate.sh', 'firewall/signing.mjs', 'firewall/trust.mjs', 'firewall/profile-store.mjs');
  for (const rel of required) if (!records.some((r) => r.path === rel && r.size > 0)) throw new Error(`release refused: empty or missing component: ${rel}`);
  // IMPORT CLOSURE (A4, 2026-11-21): every local module reachable from the shipped entry points must be in the bundle.
  // A hand-kept file list drifted once (1.2.5 first start: ERR_MODULE_NOT_FOUND account-reset.mjs); the build now
  // refuses instead of shipping a bundle that cannot load.
  const unresolved = missingBundleImports(out);
  if (unresolved.length) throw new Error(`release refused: bundle is missing imported module(s): ${unresolved.map((m) => `${m.missing} (imported by ${m.from})`).join('; ')}`);
  assertNoBundleLeaks(out, records);
  // Every bundled Mach-O may load only /usr/lib, /System or bundle-relative libraries (otool -l). A release build
  // fails closed; a TEST-ONLY build records what it would have refused (BUNDLE.json machoLinkage).
  let machoReport = null;
  if (process.platform === 'darwin') {
    if (testOnlyNode) { const r = machoLinkage(out); machoReport = { checked: r.machO, violations: r.violations.length, sample: r.violations.slice(0, 10), status: r.violations.length ? 'TEST-ONLY: not portable' : 'ok' }; }
    else { const r = assertPortableMachO(out); machoReport = { checked: r.machO, violations: 0, status: 'ok' }; }
  }
  for (const f of nodeRuntime.files) if (!records.some((r) => r.path === f.path && r.sha256 === f.sha256 && r.size === f.size)) throw new Error('release refused: bundled Node runtime changed after staging: ' + f.path);
  if (flavor === 'full' && !records.some((r) => /(^|\/)support\/analyzeHeadless(\.bat)?$/.test(r.path) && r.size > 0)) throw new Error('release refused: packaged Ghidra analyzeHeadless missing');
  if (flavor === 'full' && !records.some((r) => /(^|\/)tools\/jdk\/bin\/java(\.exe)?$/.test(r.path) && r.size > 0)) throw new Error('release refused: packaged JDK java missing');
  const manifest = { schema: 'scripture-armor.standalone-bundle/1', version: PRODUCT_VERSION, product: 'standalone', runtime: { node: nodeRuntime }, ...(machoReport ? { machoLinkage: machoReport } : {}), ...(lbStaged ? { littleBrother: { schema: 'scripture-armor.lb-toolkit/1', manifest: LB_TOOLKIT_MANIFEST, platform: lbStaged.platform, tools: lbStaged.tools } } : {}), ...(flavor === 'small' ? { flavor, streaming: { schema: 'scripture-armor.streaming/1', awareness: 'invocation-aware-only', embeddedRuntimes: ['node'] } } : { prerequisites: { ...readiness, node: { version: nodeRuntime.version, binary: nodeRuntime.binary, sha256: nodeRuntime.sha256, license: nodeRuntime.license, licenseSha256: nodeRuntime.licenseSha256, portable: nodeRuntime.portable, releaseEligible: nodeRuntime.releaseEligible } } }), files: records.sort((a, b) => a.path.localeCompare(b.path)) };
  fs.writeFileSync(path.join(out, 'BUNDLE.json'), `${JSON.stringify(manifest, null, 2)}\n`);
  console.log(`built ${out}: ${records.length} verified files`);

}

// --- A2: manifest-after-signing -------------------------------------------
// INVARIANT: BUNDLE.json must describe the bytes that actually ship. Anything
// that rewrites a pinned file AFTER buildStandalone writes the manifest during
// staging leaves verifyBundledNode re-hashing changed bytes at launch and
// refusing to start — a 1.2.4-class first-start failure.
//
// VERIFIED on this toolchain (2026-11-19): `codesign --force --deep` on the
// .app does NOT rewrite the bundled Node Mach-O under Contents/Resources/armor
// (it seals them via CodeResources; --deep only signs code in canonical bundle
// locations). So the app-level sign is NOT, by itself, a source of staleness
// here. But the full release pipeline (per-binary signing, hardened-runtime
// re-sign, notarization/stapling, DMG) can still touch bytes after staging,
// and the shipped 1.2.4 DMG did carry a node/libnode pin mismatch whose exact
// mutating step is not confirmed in-session. Rather than chase one mechanism,
// this makes the invariant enforceable: sign first, regenerate BUNDLE.json
// LAST over the final bytes, and FAIL THE BUILD if any pin still disagrees —
// so a 1.2.4-class mismatch becomes a build-time error, never a silent
// first-start refusal for users, whatever moved the bytes. Two modes:
//
//   --manifest-only  rewrite BUNDLE.json so every record matches disk NOW
//   --verify-manifest  fail (exit 1) if any pinned byte still disagrees
//
// Order that is correct AND idempotent under a Developer ID timestamp: the
// nested Mach-O are deep-signed exactly ONCE; then regenerateManifest pins
// those final bytes; then the outer bundle is re-sealed WITHOUT --deep, which
// re-hashes resources (so the new BUNDLE.json is covered) but never re-signs
// the nested binaries, so their bytes — and these pins — stay valid.
//
// BUNDLE.json is never self-listed in files[]; the app's _CodeSignature lives
// in Contents/_CodeSignature, outside `out` (Contents/Resources/armor), so
// signing adds no file inside the manifested tree.
function sha256Of(abs) { return crypto.createHash('sha256').update(fs.readFileSync(abs)).digest('hex'); }

export function regenerateManifest(out) {
  const bundleFile = path.join(out, 'BUNDLE.json');
  if (!fs.existsSync(bundleFile)) throw new Error('manifest regenerate refused: no BUNDLE.json at ' + bundleFile);
  const manifest = JSON.parse(fs.readFileSync(bundleFile, 'utf8'));
  const rt = manifest.runtime && manifest.runtime.node;
  if (!rt || !Array.isArray(rt.files) || !rt.files.length) throw new Error('manifest regenerate refused: BUNDLE.json carries no Node runtime record');
  // Re-pin every staged Node file over the bytes now on disk (post-signature).
  for (const f of rt.files) {
    const abs = path.join(out, f.path);
    if (!fs.existsSync(abs)) throw new Error('manifest regenerate refused: staged Node file vanished: ' + f.path);
    f.sha256 = sha256Of(abs);
    f.size = fs.statSync(abs).size;
  }
  // Mirror the (re-signed) node binary onto the runtime summary + prerequisites.
  const binRec = rt.files.find((f) => f.path === rt.binary) || rt.files[0];
  rt.sha256 = binRec.sha256;
  rt.size = binRec.size;
  if (manifest.prerequisites && manifest.prerequisites.node) manifest.prerequisites.node.sha256 = rt.sha256;
  // Re-pin the whole bundle over disk, EXCLUDING BUNDLE.json (never self-listed).
  const records = collectBundleRecords(out).filter((r) => r.path !== 'BUNDLE.json');
  manifest.files = records.sort((a, b) => a.path.localeCompare(b.path));
  fs.writeFileSync(bundleFile, `${JSON.stringify(manifest, null, 2)}\n`);
  return { files: manifest.files.length, node: rt.files.length };
}

export function verifyManifest(out) {
  const bundleFile = path.join(out, 'BUNDLE.json');
  if (!fs.existsSync(bundleFile)) throw new Error('manifest verify refused: no BUNDLE.json at ' + bundleFile);
  const manifest = JSON.parse(fs.readFileSync(bundleFile, 'utf8'));
  const problems = [];
  const check = (rel, size, want) => {
    const abs = path.join(out, rel);
    if (!fs.existsSync(abs)) { problems.push('missing: ' + rel); return; }
    const st = fs.statSync(abs);
    if (st.size !== size) problems.push(`size: ${rel} disk=${st.size} pin=${size}`);
    else if (sha256Of(abs) !== want) problems.push('sha256: ' + rel);
  };
  const rt = manifest.runtime && manifest.runtime.node;
  if (!rt || !Array.isArray(rt.files) || !rt.files.length) problems.push('no runtime.node record');
  else for (const f of rt.files) check(f.path, f.size, f.sha256);
  for (const r of (manifest.files || [])) { if (r.type === 'symlink') continue; check(r.path, r.size, r.sha256); }
  if ((manifest.files || []).some((r) => r.path === 'BUNDLE.json')) problems.push('BUNDLE.json self-listed in files[]');
  if (problems.length) throw new Error(`manifest verify FAILED (${problems.length} pinned file(s) changed after signing):\n  ` + problems.slice(0, 50).join('\n  '));
  return { files: (manifest.files || []).length, node: rt.files.length };
}

// Build-time-only trust anchors inside a shipped source component (2026-11-18). The owner's PINNED supply-gate public
// key (littlebrother/supply/owner-ack-key.pub.pem) is read by the build (lb-supply-gate / runtime-admission) to verify
// acknowledgements and admissions; nothing in the bundle reads it at run time. Shipping it would also (rightly) trip
// assertNoBundleLeaks (*.pem), so a build made after the owner pins the key failed. It is not copied; the leak check is
// unchanged and still refuses any .pem/.key that reaches the bundle.
export const BUILD_TIME_ONLY_FILES = Object.freeze(['littlebrother/supply/owner-ack-key.pub.pem']);
export const stagedSourceFilter = (absSource) => !BUILD_TIME_ONLY_FILES.includes(path.relative(HERE, absSource).split(path.sep).join('/'));

export function stageStandaloneSources(out, { reaDir = path.join(HERE, '..', 'lib'), flavor = 'full' } = {}) {
  if (!BUILD_FLAVORS.includes(flavor)) throw new Error(`release refused: unknown build flavor: ${flavor}`);
  if (fs.existsSync(out)) throw new Error('release refused: source output already exists: ' + out);
  fs.mkdirSync(out, { recursive: true });
  for (const rel of SOURCE_COMPONENTS) {
    const source = path.join(HERE, rel);
    if (!fs.existsSync(source)) throw new Error(`release refused: mandatory component missing: ${rel}`);
    fs.cpSync(source, path.join(out, rel), { recursive: true, errorOnExist: true, filter: stagedSourceFilter });
  }
  for (const tree of Object.keys(PACKAGED_RUNTIME_TREES)) {
    for (const rel of packagedTreeFiles(tree)) {
      fs.mkdirSync(path.dirname(path.join(out, tree, rel)), { recursive: true });
      fs.copyFileSync(path.join(HERE, tree, rel), path.join(out, tree, rel), fs.constants.COPYFILE_EXCL);
    }
  }
  // The source checkout is Kingmaker-bundled; the independent distribution has
  // its own explicit, shipped product policy instead of rewriting key paths.
  fs.writeFileSync(path.join(out, 'product.json'), JSON.stringify(flavor === 'small'
    ? { schema: 'scripture-armor.product/1', product: 'standalone', flavor: 'small', streaming: { schema: 'scripture-armor.streaming/1', awareness: 'invocation-aware-only' } }
    : { schema: 'scripture-armor.product/1', product: 'standalone' }) + '\n');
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

  const adapter = path.join(HERE, '..', 'lib', 'keychain-seal.mjs');
  fs.mkdirSync(path.join(out, 'lib'));
  fs.copyFileSync(adapter, path.join(out, 'lib', 'keychain-seal.mjs'), fs.constants.COPYFILE_EXCL);
  const store = path.join(out, 'account-session-store.mjs');
  const original = fs.readFileSync(store, 'utf8');
  const needle = "from '../lib/keychain-seal.mjs'";
  if (original.split(needle).length !== 2) throw new Error('release refused: unexpected account session adapter import');
  fs.writeFileSync(store, original.replace(needle, "from './lib/keychain-seal.mjs'"));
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

export function removeGhidraLockFiles(stagedGhidraHome) {
  let removed = 0;
  (function walk(dir) {
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      const file = path.join(dir, ent.name);
      if (ent.isDirectory()) walk(file);
      else if (ent.isFile() && ent.name.endsWith('.sla.lock')) {
        if (fs.statSync(file).size !== 0 || !fs.existsSync(file.slice(0, -'.lock'.length))) throw new Error('release refused: unexpected Ghidra lock file content: ' + file);
        fs.rmSync(file); removed += 1;
      }
    }
  })(stagedGhidraHome);
  return removed;
}

// Explicit reuse of a caller-reviewed, digest-pinned runtime inventory. Normal
// unpruned builds retain their strict layout gate. The pin is an input trust
// decision, not automatic provenance or a replacement for release signing.
export function verifyRuntimeReuse({manifestPath, sha256, ghidraHome, jdkHome}) {
  if (!manifestPath || !/^[a-f0-9]{64}$/.test(sha256 || '')) throw Error('release refused: runtime inventory pin required');
  const bytes = fs.readFileSync(manifestPath);
  if (bytes.length > 8*1024*1024 || crypto.createHash('sha256').update(bytes).digest('hex') !== sha256) throw Error('release refused: runtime inventory digest mismatch');
  const manifest = JSON.parse(bytes);
  if (manifest.schema !== 'scripture-armor.verified-runtime-reuse/1') throw Error('release refused: runtime inventory schema');
  for (const [name, home] of [['ghidra',ghidraHome],['jdk',jdkHome]]) {
    if (!home || !Array.isArray(manifest[name]) || !manifest[name].length) throw Error('release refused: runtime inventory missing');
    const actual = collectBundleRecords(home).sort((a,b)=>a.path.localeCompare(b.path));
    const expected = manifest[name].slice().sort((a,b)=>a.path.localeCompare(b.path));
    if (JSON.stringify(actual)!==JSON.stringify(expected)) throw Error('release refused: runtime tree differs from verified inventory: '+name);
  }
  const prune=loadGhidraPruneManifest();
  const props=fs.readFileSync(path.join(ghidraHome,'Ghidra/application.properties'),'utf8');
  if (/^application.version=(.+)$/m.exec(props)?.[1]?.trim() !== prune.ghidraVersion) throw Error('release refused: reused Ghidra version mismatch');
  for(const entry of [...prune.deny,...(prune.denyIfPresent||[])]) {
    try { fs.lstatSync(path.join(ghidraHome,entry.path)); } catch(e) { if(e.code==='ENOENT') continue; throw e; }
    throw Error('release refused: denied runtime path reappeared: '+entry.path);
  }
  return {manifestSha256:sha256, provenance:manifest.provenance};
}

export function copyRuntime(source, destination, { cloneRuntimes = false } = {}) {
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
  fs.cpSync(root, destination, { recursive: true, errorOnExist: true, dereference: false, verbatimSymlinks: true, ...(cloneRuntimes ? { mode: fs.constants.COPYFILE_FICLONE_FORCE } : {}) });
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const argv = process.argv.slice(2);
  const i = argv.indexOf('--out');
  const outArg = i >= 0 ? path.resolve(argv[i + 1]) : null;
  if (argv.includes('--manifest-only')) {
    if (!outArg) { console.error('--manifest-only requires --out <bundle dir>'); process.exit(1); }
    const r = regenerateManifest(outArg);
    console.log(`manifest regenerated over signed bytes: ${r.files} files, ${r.node} Node runtime files re-pinned`);
  } else if (argv.includes('--record-toolkit-signing')) {
    const k = argv.indexOf('--lb-toolkit'); const tm = argv.indexOf('--team');
    if (!outArg || k < 0) { console.error('--record-toolkit-signing requires --out <bundle dir> --lb-toolkit <admitted source dir>'); process.exit(1); }
    const { recordToolkitSigning } = await import('./lb-toolkit.mjs');
    const r = recordToolkitSigning(outArg, path.resolve(argv[k + 1]), { team: tm >= 0 ? argv[tm + 1] : null });
    console.log(`toolkit signing recorded (signature-only change proven): ${r.changed.join(', ') || 'none'}`);
  } else if (argv.includes('--verify-manifest')) {
    if (!outArg) { console.error('--verify-manifest requires --out <bundle dir>'); process.exit(1); }
    const r = verifyManifest(outArg);
    console.log(`manifest verify OK: ${r.files} files match disk (${r.node} Node runtime files)`);
  } else {
    buildStandalone();
  }
}

/** Local (./ ../) static and literal dynamic imports reachable from `entries` inside `out` that do not exist there. */
// Function declarations only (hoisted): the CLI block above runs buildStandalone() before later top-level consts initialise.
export function bundleEntryPoints() { return ['dashboard.mjs', 'launch.mjs', 'armor.mjs', 'vaultd.mjs']; }
export function missingBundleImports(out, entries = bundleEntryPoints()) {
  const IMPORT_RE = /(?:^|[^.\w$])(?:import|export)\s*(?:[\w$*{}\s,]+?\s*from\s*)?\(?\s*(['"])(\.{1,2}\/[^'"\n]+)\1/g;
  const root = fs.realpathSync(out); const seen = new Set(); const missing = [];
  const visit = (rel, from) => {
    if (seen.has(rel)) return; seen.add(rel);
    const abs = path.join(root, rel);
    if (!fs.existsSync(abs) || !fs.statSync(abs).isFile()) { missing.push({ missing: rel, from }); return; }
    if (!/\.(mjs|js)$/.test(rel)) return;
    const src = fs.readFileSync(abs, 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '');
    for (const m of src.matchAll(IMPORT_RE)) {
      const target = path.posix.normalize(path.posix.join(path.posix.dirname(rel), m[2]));
      if (target.startsWith('../')) { missing.push({ missing: target, from: rel }); continue; }
      visit(target, rel);
    }
  };
  for (const e of entries) visit(e, '(entry point)');
  return missing;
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
