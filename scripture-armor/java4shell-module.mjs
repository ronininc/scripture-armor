// Scripture Armor — Java4Shell (CVE-2026-114938) DETECTION module (toolkit gate item).
//
// Scope, per armor-toolkit-gate-java4shell-2026-11-18.md:
//   - DETECTION ONLY. Fingerprint the Java stack, flag runtimes in the affected ranges, and run a
//     NON-DESTRUCTIVE exposure check inside engagement authorization. Output to the Part 6 standard
//     (extracted proof + concrete fix).
//   - The exploit chain is NOT here: Calif withheld the per-product chains; the public PoC reproduces
//     the out-of-bounds write / JVM crash, not code execution. This module never sends the OOB-write
//     payload and never claims RCE. It reports: affected runtime present / patch or workaround owed.
//
// Verified facts baked in (not the reel's compression):
//   Heap OOB write (62-63 bytes) in HotSpot's AVX-512 VBMI Base64 decoder intrinsic; a malformed
//   pre-auth Base64 value triggers it. Reachable only when ALL hold: an unpatched affected JDK; an
//   x86-64 CPU with AVX-512 VBMI; the service decodes attacker-controlled Base64 before auth.
//   ARM64, standard Java 8/11, and OpenJ9 are NOT affected.

import http from 'node:http';
import https from 'node:https';

// Fixed builds shipped 2026-11-17; a runtime at or above its line's fixed build is patched.
export const FIXED_BUILDS = Object.freeze({ 17: '17.0.21.1', 21: '21.0.13.1', 25: '25.0.5.1', 27: '27.0.1.1' });
// Workaround where patching must wait.
export const WORKAROUND = '-XX:-UseBASE64Intrinsics';

// Products Calif demonstrated pre-auth RCE on (default configs), plus the post-auth set, with the
// header/body signatures Armor can fingerprint non-invasively.
const JAVA_PRODUCTS = [
  { name: 'Keycloak', preAuth: true, sig: [/keycloak/i, /KC_RESTART/, /\/realms\//] },
  { name: 'Atlassian Jira', preAuth: true, sig: [/atlassian/i, /jira/i, /atlassian\.xsrf\.token/i] },
  { name: 'Atlassian Confluence', preAuth: true, sig: [/confluence/i, /x-confluence-request-time/i] },
  { name: 'JFrog Artifactory', preAuth: true, sig: [/artifactory/i, /x-jfrog-version/i] },
  { name: 'Jenkins', preAuth: true, sig: [/jenkins/i, /x-jenkins/i, /x-hudson/i] },
  { name: 'PingFederate', preAuth: true, sig: [/pingfederate/i, /pf-/i] },
  { name: 'Apache Kafka (UI/REST)', preAuth: false, sig: [/kafka/i] },
  { name: 'Apache Solr', preAuth: false, sig: [/solr/i] },
  { name: 'Elasticsearch', preAuth: false, sig: [/elasticsearch/i, /x-elastic-product/i] },
  { name: 'Gerrit', preAuth: false, sig: [/gerrit/i] },
  { name: 'Spinnaker', preAuth: false, sig: [/spinnaker/i] },
  { name: 'Generic Java servlet (Tomcat/Jetty)', preAuth: false, sig: [/jsessionid/i, /apache-coyote/i, /jetty/i, /tomcat/i] },
];

// Parse a JDK version string (e.g. "17.0.6", "21.0.13.1", "1.8.0_402") into {feature, full}.
export function parseJavaVersion(raw) {
  if (!raw) return null;
  const s = String(raw).trim();
  // Legacy 1.8 form -> feature 8 (anchored: only when the string STARTS "1.", so "11.0.x"/"21.0.x" are not misread).
  const legacy = s.match(/^1\.(\d+)(?:\.\d+)?(?:_(\d+))?/);
  if (legacy) return { feature: Number(legacy[1]), full: s, parts: [1, Number(legacy[1])] };
  const m = s.match(/(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?/);
  if (!m) return null;
  const parts = m.slice(1).filter((x) => x !== undefined).map(Number);
  return { feature: parts[0], full: s, parts };
}

// Compare two dotted version part arrays. Returns -1/0/1.
function cmpParts(a, b) {
  const n = Math.max(a.length, b.length);
  for (let i = 0; i < n; i++) { const x = a[i] || 0, y = b[i] || 0; if (x < y) return -1; if (x > y) return 1; }
  return 0;
}

// Is a parsed JDK version in an affected (unpatched) range?
export function isAffectedJavaVersion(parsed) {
  if (!parsed) return { affected: null, reason: 'no version exposed' };
  const f = parsed.feature;
  // Oracle Java SE 8 Enterprise Performance Pack backports the intrinsic; stock Java 8/11/OpenJ9 are not affected.
  if (f === 8) return { affected: 'conditional', reason: 'Java 8: affected ONLY on Oracle Java SE 8 Enterprise Performance Pack (the EPP backports the AVX-512 Base64 intrinsic); stock Java 8 is not affected.' };
  if (f === 11) return { affected: false, reason: 'Java 11 is not affected.' };
  const fixed = FIXED_BUILDS[f];
  if (!fixed) {
    // Features 17/21/25/27 are the named lines; a 17 below 17.0.6 predates the intrinsic.
    if (f === 17 && cmpParts(parsed.parts, [17, 0, 6]) < 0) return { affected: false, reason: 'OpenJDK 17 below 17.0.6 predates the vulnerable intrinsic.' };
    if ([9, 10, 12, 13, 14, 15, 16, 18, 19, 20, 22, 23, 24, 26].includes(f)) return { affected: 'unknown', reason: 'Feature ' + f + ' is outside the named affected lines (17.0.6+/21/25/27); verify against the advisory.' };
    return { affected: 'unknown', reason: 'Unrecognized feature release ' + f + '; verify against the advisory.' };
  }
  const fixedParts = parseJavaVersion(fixed).parts;
  if (f === 17 && cmpParts(parsed.parts, [17, 0, 6]) < 0) return { affected: false, reason: 'OpenJDK 17 below 17.0.6 predates the vulnerable intrinsic.' };
  const affected = cmpParts(parsed.parts, fixedParts) < 0;
  return affected
    ? { affected: true, reason: 'JDK ' + parsed.full + ' is below the fixed build ' + fixed + ' for the ' + f + ' line.' }
    : { affected: false, reason: 'JDK ' + parsed.full + ' is at or above the fixed build ' + fixed + '.' };
}

// Pull any Java/JDK version evidence out of headers + a body snippet.
function extractVersionEvidence(headers, body) {
  const hay = Object.entries(headers).map(([k, v]) => k + ': ' + v).join('\n') + '\n' + (body || '');
  const patterns = [
    /(?:OpenJDK|Java(?:\/| ))\s*([0-9][0-9._]+)/i,
    /jdk[-_ ]?([0-9][0-9._]+)/i,
    /jre[-_ ]?([0-9][0-9._]+)/i,
    /java_version["'=: ]+([0-9][0-9._]+)/i,
  ];
  for (const re of patterns) { const m = hay.match(re); if (m) return { raw: m[1], where: m[0] }; }
  return null;
}

// Fingerprint the Java service from a captured response (headers + body snippet).
export function fingerprintJava(headers, body) {
  const hay = Object.entries(headers || {}).map(([k, v]) => k + ': ' + v).join('\n') + '\n' + (body || '');
  const looksJava = /jsessionid/i.test(hay) || /apache-coyote|tomcat|jetty|java/i.test(hay);
  let product = null;
  for (const p of JAVA_PRODUCTS) { if (p.sig.some((re) => re.test(hay))) { product = p; break; } }
  const version = extractVersionEvidence(headers || {}, body || '');
  return { isJava: Boolean(product) || looksJava, product, version };
}

// Fetch headers + a bounded body snippet from the target (non-destructive GET).
function fetchSurface(url) {
  return new Promise((resolve) => {
    let u; try { u = new URL(url); } catch { return resolve(null); }
    const lib = u.protocol === 'https:' ? https : http;
    const req = lib.request({ hostname: u.hostname, port: u.port || (u.protocol === 'https:' ? 443 : 80), path: u.pathname || '/', method: 'GET', timeout: 6000 }, (res) => {
      let body = ''; res.on('data', (d) => { if (body.length < 8192) body += d.toString('utf8'); });
      res.on('end', () => { const map = {}; for (const k of Object.keys(res.headers)) map[k.toLowerCase()] = String(res.headers[k]); resolve({ status: res.statusCode, map, body }); });
    });
    req.on('timeout', () => { req.destroy(); resolve(null); });
    req.on('error', () => resolve(null));
    req.end();
  });
}

// This module is DETECTION-ONLY: it fingerprints the Java stack and grades the
// runtime against the advisory ranges. It executes NO extraction chain, so its
// output is a SURFACE (unproven surface), never a finding. Active proof for
// CVE-2026-114938 would be a controlled heap-OOB-write (JVM crash) — reachable
// ONLY on an x86-64 AVX-512 VBMI CPU, so it cannot be triggered on ARM64, and
// it is a crash, not a JNDI/Log4Shell callback. Until a crash-proof runs on an
// affected-CPU twin, every output here is SURFACE.
export const PROOF_CLASS_OF_MODULE = 'DETECTION-ONLY';
export const ACTIVE_PROOF_NOTE = 'Active proof = controlled heap OOB-write (JVM crash) requiring x86-64 AVX-512 VBMI; not a JNDI callback and not triggerable on ARM64. Version-range output is SURFACE, never a finding.';

// Build a finding object. outcome is always SURFACE here (detection-only); the
// legacy `label` is kept for back-compat with the existing renderer.
function finding(id, severity, label, proof, fix) { return { id, severity, cat: 'exposure', outcome: 'SURFACE', label, proof, fix }; }

// Assess one target non-destructively. Returns { findings: [...], note }.
export async function assessJava4Shell(url, surface) {
  const s = surface || await fetchSurface(url);
  if (!s) return { findings: [], note: 'target unreachable; no Java fingerprint taken' };
  const fp = fingerprintJava(s.map, s.body);
  const findings = [];
  if (!fp.isJava) return { findings: [], note: 'no Java service fingerprinted on this surface' };

  const svc = fp.product ? fp.product.name : 'Java servlet (unidentified product)';
  const preAuth = fp.product ? fp.product.preAuth : false;
  if (fp.version) {
    const parsed = parseJavaVersion(fp.version.raw);
    const verdict = isAffectedJavaVersion(parsed);
    if (verdict.affected === true) {
      const fixed = FIXED_BUILDS[parsed.feature];
      findings.push(finding(
        'java4shell:affected-runtime:' + (fp.product ? fp.product.name.toLowerCase().replace(/[^a-z0-9]+/g, '-') : 'java'),
        preAuth ? 'high' : 'medium', 'confirmed',
        'Extracted from the live response: ' + svc + ' exposing JDK ' + parsed.full + ' (' + fp.version.where + '). ' + verdict.reason + (preAuth ? ' This product decodes attacker-controlled Base64 pre-auth in default configs (Calif demo set).' : ' Post-auth exposure in Calif\'s set.') + ' NOTE: triggering also requires an x86-64 AVX-512 VBMI CPU; ARM64 origins are not reachable. Detection only — no exploit attempted.',
        'Patch to the fixed build ' + (fixed || 'for this line') + ' or later (shipped 2026-11-17). If patching must wait, start the JVM with ' + WORKAROUND + ' to disable the vulnerable intrinsic.'));
    } else if (verdict.affected === 'conditional') {
      findings.push(finding('java4shell:java8-epp-check', 'medium', 'unproven',
        'Extracted: ' + svc + ' on Java 8 (' + parsed.full + '). ' + verdict.reason,
        'Confirm whether this is the Oracle Java SE 8 Enterprise Performance Pack. If so, patch to the fixed EPP build or set ' + WORKAROUND + '; stock Java 8 needs no action.'));
    } else if (verdict.affected === false) {
      findings.push(finding('java4shell:runtime-patched', 'info', 'confirmed',
        'Extracted: ' + svc + ' on JDK ' + parsed.full + '. ' + verdict.reason, 'No action for CVE-2026-114938 on this runtime.'));
    } else {
      findings.push(finding('java4shell:runtime-verify', 'info', 'unproven',
        'Extracted: ' + svc + ' on JDK ' + parsed.full + '. ' + verdict.reason,
        'Verify the exact build against the advisory; if below the fixed build, patch or set ' + WORKAROUND + '.'));
    }
  } else {
    // Java service detected, version not exposed -> flag for manual confirmation (unproven).
    findings.push(finding('java4shell:affected-candidate:' + (fp.product ? fp.product.name.toLowerCase().replace(/[^a-z0-9]+/g, '-') : 'java'),
      preAuth ? 'medium' : 'low', 'unproven',
      svc + ' fingerprinted but no JDK version exposed on this surface' + (preAuth ? ' (a product in Calif\'s pre-auth set)' : '') + '. Cannot confirm the runtime is affected without a version artifact; detection only, no exploit attempted.',
      'Determine the JDK build (ops inventory or an authenticated check). If it is below the fixed build for its line (' + Object.values(FIXED_BUILDS).join(' / ') + '), patch or set ' + WORKAROUND + '.'));
  }
  return { findings, note: svc + ' assessed (' + findings.length + ' finding(s))' };
}

// Self-test for the lab verification record: exercises the version-range logic against the published
// advisory ranges (no AVX-512 VBMI seat required). Returns { pass, total, cases }.
export function java4shellSelfTest() {
  const cases = [
    ['17.0.6', true], ['17.0.20', true], ['17.0.21.1', false], ['17.0.22', false], ['17.0.5', false],
    ['21', true], ['21.0.13', true], ['21.0.13.1', false], ['21.0.14', false],
    ['25.0.5', true], ['25.0.5.1', false], ['27.0.1', true], ['27.0.1.1', false],
    ['11.0.22', false], ['1.8.0_402', 'conditional'],
  ];
  const out = cases.map(([v, want]) => {
    const got = isAffectedJavaVersion(parseJavaVersion(v)).affected;
    return { version: v, want, got, ok: got === want };
  });
  const pass = out.filter((c) => c.ok).length;
  return { pass, total: out.length, cases: out };
}
