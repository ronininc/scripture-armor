// lb-container-fallback.mjs — MANAGED ISOLATED LINUX FALLBACK — NOT NATIVE (2026-11-17).
//
// Owner decision: Little Brother is Scripture Armor's own native runtime; Docker was a test environment, never a
// product dependency. This module exists only for tools that have no native build on the host — the Linux arm64 tools
// recorded in littlebrother/fallback/images.json (from the images already on the build Mac; Armor never pulls). It is:
//   * EXPLICIT OPT-IN per run (optIn === true) — never selected automatically, never required, never a default;
//   * restricted to tools listed in images.json with linuxOnly:true;
//   * pinned: the image is referenced by content id (sha256:<64 hex>) or name@sha256 digest — never a tag;
//   * isolated: --network none, read-only rootfs, all capabilities dropped, no-new-privileges, non-root user, pids and
//     memory capped, a noexec-free tmpfs only for /tmp, no host mounts;
//   * labelled 'MANAGED ISOLATED LINUX FALLBACK — NOT NATIVE' in every plan.
// NETWORK: no scoped-egress mechanism exists for the container yet, so the ONLY plan this module will build is a
// FIXTURE run (the target is a fixture on the container's own loopback, started inside the same container). A real
// assessment target is refused with 'container-egress-scoping-not-implemented' — never run with open networking.
// Evidence that the tools execute under exactly these flags: littlebrother/fallback/probe-*.sh (outputs in the
// release-readiness proofs). Entitlement and scope are checked by the caller (lb-engine/lb-host) as for native tools.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkTargetInScope } from './lb-scope.mjs';

export const LB_CONTAINER_FALLBACK_LABEL = 'MANAGED ISOLATED LINUX FALLBACK — NOT NATIVE';
const HERE = path.dirname(fileURLToPath(import.meta.url));
const REF = /^(?:[a-z0-9][a-z0-9._/-]{0,200}@)?sha256:[a-f0-9]{64}$/;
const RUNTIMES = Object.freeze(['docker', 'podman']);
export const LB_CONTAINER_ISOLATION = Object.freeze(['--network', 'none', '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
  '--user', '65534:65534', '--pids-limit', '512', '--memory', '1g', '--tmpfs', '/tmp:rw,nosuid,size=256m', '--label', 'scripture-armor.lb-fallback=not-native']);

/** The fallback image manifest (tools, versions, licences, execution evidence). */
export function loadFallbackImages(file = path.join(HERE, 'littlebrother', 'fallback', 'images.json')) {
  const d = JSON.parse(fs.readFileSync(file, 'utf8'));
  if (d.schema !== 'scripture-armor.lb-fallback-images/1' || !d.images || !Array.isArray(d.tools)) throw new Error('lb fallback: images.json has an unknown schema');
  return d;
}

/**
 * planContainerFallback({ optIn, tool, images, runtime, scope, target, fixture, toolArgs })
 *   → { ok:true, label, native:false, runtime, argv, image } | { ok:false, label, reason }
 * `tool` is a tool name from images.json. `fixture:true` declares the target is a fixture on the container loopback
 * (the only network-free plan possible). `scope` must be a VERIFIED scope body (lb-scope.mjs) for non-fixture targets.
 */
export function planContainerFallback({ optIn, tool, images = null, runtime = 'docker', scope = null, target, fixture = false, toolArgs = [], entry = null } = {}) {
  const no = (reason) => ({ ok: false, label: LB_CONTAINER_FALLBACK_LABEL, reason });
  if (optIn !== true) return no('the container fallback is opt-in only: optIn:true was not given');
  let man; try { man = images ?? loadFallbackImages(); } catch (e) { return no(e.message); }
  const t = man.tools.find((x) => x.name === tool);
  if (!t || t.linuxOnly !== true) return no(`${tool ?? 'tool'} is not a Linux-only fallback tool in images.json; native adapters are used for it`);
  const img = man.images[t.image];
  if (!img || !REF.test(img.ref ?? '')) return no(`the image for ${t.name} must be pinned by content id or digest`);
  if (!RUNTIMES.includes(runtime)) return no(`unsupported container runtime ${runtime}`);
  if (!Array.isArray(toolArgs) || toolArgs.some((a) => typeof a !== 'string' || a.length > 500)) return no('tool arguments must be short strings');
  if (fixture !== true) {
    // a real target would need the container's egress limited to the approved scope; that does not exist yet
    if (scope) { const c = checkTargetInScope(scope, target); if (!c.ok) return no(c.reason); }
    return no('container-egress-scoping-not-implemented: the Linux fallback runs with --network none, so it can only run against a fixture inside the container; a real target is refused rather than run with open networking');
  }
  if (!/^http:\/\/127\.0\.0\.1:\d{2,5}(\/.*)?$/.test(String(target ?? ''))) return no('a fixture target must be http://127.0.0.1:<port> inside the container');
  const argv = ['run', '--rm', '--pull=never', ...LB_CONTAINER_ISOLATION, ...(entry ? ['--entrypoint', entry] : []), img.ref, t.command, ...toolArgs, target];
  return { ok: true, label: LB_CONTAINER_FALLBACK_LABEL, native: false, runtime, argv, image: { name: img.name, ref: img.ref, arch: img.arch }, tool: { name: t.name, version: t.version ?? null, licenceClass: t.licenceClass } };
}
