// lb-container-fallback.mjs — MANAGED ISOLATED LINUX FALLBACK — NOT NATIVE (2026-11-17).
//
// Owner decision: Little Brother is Scripture Armor's own native runtime; Docker was a test environment, never a
// product dependency. This module exists only for tools the catalog marks linuxOnly:true, on hosts where no native
// build can exist. It is:
//   * EXPLICIT OPT-IN per run (optIn === true) — never selected automatically, never required, never a default;
//   * restricted to catalog tools with linuxOnly:true (none today, so nothing is eligible);
//   * pinned: the image must be referenced by sha256 digest (no tags, no pulls by name);
//   * isolated: read-only rootfs, all capabilities dropped, no-new-privileges, non-root user, pids/memory capped,
//     no host mounts, a single target argument already approved by lb-scope.mjs;
//   * labelled 'MANAGED ISOLATED LINUX FALLBACK — NOT NATIVE' in every plan it returns.
// It builds the invocation and checks policy; it does NOT start a container runtime, pull an image or prove that any
// tool works. No test ran a container. Before it can be used, someone must decide which runtime is allowed (the
// managed Linux VM / container runtime), how the image is built and signed, and how its network is limited to the
// approved scope (the runtime's network policy, not this module, would have to enforce that).
import { checkTargetInScope } from './lb-scope.mjs';

export const LB_CONTAINER_FALLBACK_LABEL = 'MANAGED ISOLATED LINUX FALLBACK — NOT NATIVE';
const DIGEST = /^[a-z0-9][a-z0-9._/-]{0,200}@sha256:[a-f0-9]{64}$/;
const RUNTIMES = Object.freeze(['docker', 'podman']);

/**
 * planContainerFallback({ optIn, catalogTool, image, runtime, scope, target, toolArgs }) → { ok, label, runtime, argv } | { ok:false, reason }
 * `scope` must be a VERIFIED scope body (lb-scope.mjs verifyScope(...).scope); entitlement is checked by the caller
 * (lb-engine/lb-host) exactly as for native tools.
 */
export function planContainerFallback({ optIn, catalogTool, image, runtime = 'docker', scope, target, toolArgs = [] } = {}) {
  const no = (reason) => ({ ok: false, label: LB_CONTAINER_FALLBACK_LABEL, reason });
  if (optIn !== true) return no('the container fallback is opt-in only: optIn:true was not given');
  if (!catalogTool || catalogTool.linuxOnly !== true) return no(`${catalogTool?.name ?? 'tool'} is not marked linuxOnly; native adapters are used for it`);
  if (!RUNTIMES.includes(runtime)) return no(`unsupported container runtime ${runtime}`);
  if (!DIGEST.test(image ?? '')) return no('the image must be pinned by sha256 digest (name@sha256:…)');
  const c = checkTargetInScope(scope, target);
  if (!c.ok) return no(c.reason);
  if (!Array.isArray(toolArgs) || toolArgs.some((a) => typeof a !== 'string' || a.length > 500)) return no('tool arguments must be short strings');
  const argv = ['run', '--rm', '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--user', '65534:65534',
    '--pids-limit', '256', '--memory', '512m', '--tmpfs', '/tmp:rw,noexec,nosuid,size=64m', '--label', 'scripture-armor.lb-fallback=not-native',
    image, catalogTool.name, ...toolArgs, target];
  return { ok: true, label: LB_CONTAINER_FALLBACK_LABEL, native: false, runtime, argv, tested: false };
}
