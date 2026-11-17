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
// NETWORK (2026-11-17, lb-exec-boundary.mjs): two modes.
//   * FIXTURE (planContainerFallback fixture:true): --network none; the target is a fixture on the container's own
//     loopback, started inside the same container. Unchanged.
//   * BOUNDED real target (runContainerFallback): the tool container joins the network namespace of an Armor GATE
//     container that installed a default-DROP IPv4+IPv6 egress allowlist (scope IP:port only, no DNS, no Docker DNS)
//     and then dropped to uid 65534 with no capabilities; the tool itself never holds a capability (--cap-drop ALL,
//     --user 65534, no-new-privileges, read-only rootfs, pids/memory caps, no host mounts). Scope hostnames are pinned
//     in the gate's /etc/hosts. Allowed ONLY when boundaryProven('container-linux') is true — derived from the
//     machine-written real-packet proof (littlebrother/boundary/attestations/container-linux.json, bound to the boundary's
//     source bytes) — AND the install's entitlement verifies AND the device-signed scope verifies and covers the target.
//     Otherwise refused ('container-egress-scoping-not-proven', entitlement-*, scope-refused). Never open networking.
// Evidence that the tools execute under exactly these flags: littlebrother/fallback/probe-*.sh (outputs in the
// release-readiness proofs) and test/lb-boundary-container.proof.mjs.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkTargetInScope, isLoopbackAddress, resolveTargetInScope, verifyScope } from './lb-scope.mjs';
import { checkLbEntitlement, publicEntitlementView } from './lb-entitlement.mjs';
import { boundaryProven, newBoundaryRunId, runContainerBounded, runtimeExec } from './lb-exec-boundary.mjs';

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
const containerBoundary = (restrict) => { const p = boundaryProven('container-linux'); const extra = restrict ? restrict() : true; return extra === true ? p : { proven: false, kind: 'container-linux', reason: `restricted: ${extra}` }; };

export function planContainerFallback({ optIn, tool, images = null, runtime = 'docker', scope = null, target, fixture = false, toolArgs = [], entry = null, restrictBoundary = null } = {}) {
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
    // a real target runs only inside the PROVEN container egress boundary, and only through runContainerFallback
    if (!scope) return no('a real target needs a verified, device-signed scope record');
    const c = checkTargetInScope(scope, target); if (!c.ok) return no(c.reason);
    if (isLoopbackAddress(c.host)) return no('a loopback target means the container\'s own loopback: use fixture:true');
    const proof = containerBoundary(restrictBoundary);
    if (!proof.proven) return no(`container-egress-scoping-not-proven: ${proof.reason}; a real target is refused rather than run with open networking`);
    const gate = man.images['kali-bench'];
    if (!gate || !REF.test(gate.ref ?? '')) return no('the boundary gate image (kali-bench, with iptables-restore + setpriv) is not pinned');
    return { ok: true, mode: 'bounded', label: LB_CONTAINER_FALLBACK_LABEL, native: false, runtime, boundary: { kind: 'container-linux', proven: true, reason: proof.reason, evidence: proof.evidence },
      gateImage: { name: gate.name, ref: gate.ref }, image: { name: img.name, ref: img.ref, arch: img.arch }, tool: { name: t.name, command: t.command, version: t.version ?? null, licenceClass: t.licenceClass }, toolArgs: [...toolArgs], target };
  }
  if (!/^http:\/\/127\.0\.0\.1:\d{2,5}(\/.*)?$/.test(String(target ?? ''))) return no('a fixture target must be http://127.0.0.1:<port> inside the container');
  const argv = ['run', '--rm', '--pull=never', ...LB_CONTAINER_ISOLATION, ...(entry ? ['--entrypoint', entry] : []), img.ref, t.command, ...toolArgs, target];
  return { ok: true, label: LB_CONTAINER_FALLBACK_LABEL, native: false, runtime, argv, image: { name: img.name, ref: img.ref, arch: img.arch }, tool: { name: t.name, version: t.version ?? null, licenceClass: t.licenceClass } };
}

/**
 * runContainerFallback — the ONLY way a real target reaches a Linux fallback tool.
 * Order (all fail closed, nothing starts until 1-5 pass): 1 opt-in + images.json tool; 2 entitlement (signed receipt,
 * this install); 3 device-signed scope verified for this install, unexpired, covering the target; 4 boundaryProven
 * ('container-linux'); 5 the target resolved NOW and every answer inside scope (pinned: the tool never resolves it);
 * then a per-run bridge network (labelled, removed afterwards; `network` may name an existing one), the gate, the
 * tool (killed at scope expiry), cleanup.
 * → { ok, label, native:false, stage?, reason?, entitlement?, scope?, boundary?, pin?, gate?, tool? }
 */
export async function runContainerFallback({ optIn, tool, profileDir, scope: envelope, target, toolArgs = [], images = null, runtime = 'docker', exec = runtimeExec, lookup, now = () => Date.now(), network = null, restrictBoundary = null, timeoutMs = 600_000 } = {}) {
  const no = (stage, reason, extra = {}) => ({ ok: false, label: LB_CONTAINER_FALLBACK_LABEL, native: false, stage, reason, ...extra });
  if (optIn !== true) return no('opt-in', 'the container fallback is opt-in only: optIn:true was not given');
  const ent = checkLbEntitlement({ profileDir, now: now() });
  if (!ent.allowed) return no('entitlement', `entitlement-${ent.state}: ${ent.notice ?? ent.reason ?? ''}`, { entitlement: publicEntitlementView(ent) });
  const sv = verifyScope(envelope, { profileDir, now: now() });
  if (!sv.ok) return no('scope', `scope-refused: ${sv.reason}`);
  const plan = planContainerFallback({ optIn, tool, images, runtime, scope: sv.scope, target, toolArgs, restrictBoundary });
  if (!plan.ok) return no(/container-egress-scoping-not-proven/.test(plan.reason) ? 'boundary' : 'plan', plan.reason);
  const pin = await resolveTargetInScope(sv.scope, target, { now: now(), lookup });
  if (!pin.ok) return no('scope', pin.reason);
  const runId = newBoundaryRunId();
  const net = network ?? `lbnet-${runId}`;
  if (!network) { const c = await exec(runtime, ['network', 'create', '--label', 'scripture-armor.lb-fallback=not-native', '--label', `scripture-armor.lb-boundary-run=${runId}`, net], { timeoutMs: 60_000 }); if (c.code !== 0) return no('network', `could not create the per-run network: ${c.stderr.slice(0, 200)}`); }
  try {
    const r = await runContainerBounded({ exec, runtime, runId, network: net, gateImage: plan.gateImage.ref, toolImage: plan.image.ref, pins: [{ address: pin.address, port: pin.port }],
      hostPins: pin.literal ? {} : { [pin.host]: pin.address }, toolEntrypoint: plan.tool.command, toolArgs: [...plan.toolArgs, target], deadlineMs: sv.scope.expiresAt * 1000, now, timeoutMs,
      labels: { 'scripture-armor.lb-fallback': 'not-native' } });
    const base = { label: LB_CONTAINER_FALLBACK_LABEL, native: false, boundary: plan.boundary, scope: { scopeId: sv.scope.scopeId, expiresAt: sv.scope.expiresAt }, pin: { address: pin.address, port: pin.port, host: pin.host }, image: plan.image, gateImage: plan.gateImage, tool: plan.tool };
    if (!r.ok) return { ok: false, ...base, stage: r.stage, reason: r.reason, gateLog: r.gateLog };
    return { ok: true, ...base, gateLog: r.gateLog, exitCode: r.tool.code, stdout: r.tool.stdout, stderr: r.tool.stderr, killedAtExpiry: r.tool.killedAtExpiry };
  } finally { if (!network) await exec(runtime, ['network', 'rm', net], { timeoutMs: 60_000 }); }
}
