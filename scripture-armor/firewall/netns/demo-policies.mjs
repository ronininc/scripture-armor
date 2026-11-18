// TEST / STAGING / NOT PRODUCTION — the demo's owner egress allowlist, shared by exfil-demo.mjs (Linux, real packets in
// a container) and test/staging/pf-parse-check.mjs (macOS pf anchor, parse-only). Never packaged (firewall/netns/ is
// excluded by build-standalone).
export const DEMO_SINK_PORT = 8080;
export const DEMO_ALLOWED = Object.freeze({ v4: '198.51.100.10/32', v6: 'fd00:beef::10/128' });

/** Owner-edit revision 2 of the bundled baseline: outbound default-deny; only the approved sink (+ on-link NDP) is allowed out. */
export function demoAllowlist(base) {
  return { ...base, source: 'owner-edit', policy: { ...base.policy, revision: 2,
    description: 'TEST/STAGING demo: owner egress allowlist. Outbound default-deny; only the approved CRM sink is reachable.',
    defaults: { ...base.policy.defaults, outbound: 'block' },
    rules: [...base.policy.rules,
      { id: 'out-allow-crm4', direction: 'outbound', action: 'allow', protocol: 'tcp', remote: DEMO_ALLOWED.v4, remotePort: DEMO_SINK_PORT, comment: 'TEST: approved CRM sink' },
      { id: 'out-allow-crm6', direction: 'outbound', action: 'allow', protocol: 'tcp', remote: DEMO_ALLOWED.v6, remotePort: DEMO_SINK_PORT, comment: 'TEST: approved CRM sink (IPv6)' },
      ...[133, 135, 136].map((t) => ({ id: `out-ndp-${t}`, direction: 'outbound', action: 'allow', protocol: 'icmpv6', icmpType: t, comment: 'IPv6 neighbour discovery must work under default-deny' }))] } };
}
