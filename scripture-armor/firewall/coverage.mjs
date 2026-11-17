// Device-wide traffic coverage model: per direction, per traffic class, per platform.
// Pure data + evaluation. Nothing here intercepts, probes or changes networking.
//
// The outbound adapter ids/platforms are REUSED from Dot's foundation
// (foundation/firewall-core.mjs `adapters`, all enforcement:'unimplemented').
// Inbound declarations are NEW in this branch and are equally unimplemented.
import { adapters as foundationAdapters } from './foundation/firewall-core.mjs';

export const DIRECTIONS = Object.freeze(['inbound', 'outbound']);
export const TRAFFIC_CLASSES = Object.freeze([
  'ipv4-tcp', 'ipv4-udp', 'ipv6-tcp', 'ipv6-udp', 'icmp', 'dns', 'quic',
  'loopback', 'vpn', 'forwarded', 'containers-vms', 'raw-ip',
]);
export const PLATFORMS = Object.freeze(['darwin', 'win32', 'linux', 'android', 'ios']);

// Design-time declaration per class:
//  candidate     - an adapter design exists that should cover it; still needs native code,
//                  attachment and a passing probe before it can count as verified.
//  unimplemented - the OS offers a mechanism but Armor has no adapter for it yet.
//  excluded      - the OS does not provide it to this adapter type, or it is out of scope.
//                  Always shown to the user; never counted as covered.
const C = (reason) => ({ declared: 'candidate', reason });
const U = (reason) => ({ declared: 'unimplemented', reason });
const X = (reason) => ({ declared: 'excluded', reason });

const DECLARATIONS = {
  darwin: {
    adapterId: 'macos-networkextension',
    mechanism: 'NEFilterDataProvider socket-flow filter in a signed system extension (Dot scaffold: typechecked, never built/loaded)',
    outbound: {
      'ipv4-tcp': C('NEFilterSocketFlow outbound verdicts (scaffold only)'),
      'ipv4-udp': C('NEFilterSocketFlow outbound verdicts (scaffold only)'),
      'ipv6-tcp': C('NEFilterSocketFlow outbound verdicts (scaffold only)'),
      'ipv6-udp': C('NEFilterSocketFlow outbound verdicts (scaffold only)'),
      dns: C('seen as UDP/TCP 53 socket flows; no DNS-name identity, encrypted DNS (DoH/DoT) only as opaque flows'),
      quic: C('seen as UDP 443 flows only; no content inspection'),
      icmp: U('needs NEFilterPacketProvider; Dot scaffold sets filterPackets=false'),
      'raw-ip': U('needs NEFilterPacketProvider; not present'),
      loopback: U('NEFilterSettings default action applies to non-loopback only; loopback needs explicit filter rules, not written (RELOAD-BOOTSTRAP-RESULT.md)'),
      vpn: U('interaction with other VPN / packet-tunnel providers not assessed'),
      forwarded: X('Internet Sharing / bridged / routed traffic is not a local socket flow'),
      'containers-vms': X('VM/container traffic is attributed to the host virtualization process at best; per-guest coverage not provided'),
    },
    inbound: Object.fromEntries([
      ['ipv4-tcp', U('NEFilterDataProvider can receive inbound flows, but Dot provider returns .allow() for every non-outbound flow (FilterDataProvider.swift:42)')],
      ['ipv6-tcp', U('same as ipv4-tcp inbound: not implemented')],
      ['ipv4-udp', U('inbound UDP flow handling not implemented')],
      ['ipv6-udp', U('inbound UDP flow handling not implemented')],
      ['dns', U('inbound DNS (local resolver/mDNS listeners) not implemented')],
      ['quic', U('inbound QUIC listeners not implemented')],
      ['icmp', U('needs packet filter provider')],
      ['raw-ip', U('needs packet filter provider')],
      ['loopback', U('loopback needs explicit NE filter rules; not written')],
      ['vpn', U('not assessed')],
      ['forwarded', X('not a local socket flow')],
      ['containers-vms', X('not provided per guest')],
    ]),
    osNotes: [
      'macOS Application Firewall (socketfilterfw) is an OS-owned inbound control; Armor does not read or change it.',
      'Requires Apple Developer team provisioning, signed+notarized system extension and user approval in System Settings.',
    ],
  },
  win32: {
    adapterId: 'windows-wfp',
    mechanism: 'Windows Filtering Platform ALE filters from a signed privileged service (candidate plan compiler only, no service/binary)',
    outbound: {
      'ipv4-tcp': C('FWPM_LAYER_ALE_AUTH_CONNECT_V4 (plan compiler only)'),
      'ipv4-udp': C('FWPM_LAYER_ALE_AUTH_CONNECT_V4 (plan compiler only)'),
      'ipv6-tcp': C('FWPM_LAYER_ALE_AUTH_CONNECT_V6 (plan compiler only)'),
      'ipv6-udp': C('FWPM_LAYER_ALE_AUTH_CONNECT_V6 (plan compiler only)'),
      icmp: C('ALE connect layers with ICMP protocol condition (plan compiler only)'),
      dns: C('as UDP/TCP 53 connections; no DNS-name identity'),
      quic: C('as UDP 443 connections; no content inspection'),
      loopback: U('WFP sees loopback (FWP_CONDITION_FLAG_IS_LOOPBACK); no rules written'),
      'raw-ip': U('raw sockets need additional layers; not designed'),
      vpn: U('coexistence with VPN clients and their callouts not assessed'),
      forwarded: U('IPFORWARD layers not designed'),
      'containers-vms': X('WSL2/Hyper-V vSwitch guest traffic does not traverse host ALE as host-app flows'),
    },
    inbound: {
      'ipv4-tcp': U('FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4 (+ ALE_AUTH_LISTEN) not implemented'),
      'ipv4-udp': U('FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4 not implemented'),
      'ipv6-tcp': U('FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6 not implemented'),
      'ipv6-udp': U('FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6 not implemented'),
      icmp: U('inbound ICMP filters not implemented'),
      dns: U('not implemented'),
      quic: U('not implemented'),
      loopback: U('not implemented'),
      'raw-ip': U('not designed'),
      vpn: U('not assessed'),
      forwarded: U('IPFORWARD layers not designed'),
      'containers-vms': X('guest traffic not provided as host inbound ALE flows'),
    },
    osNotes: [
      'Windows Defender Firewall coexists via WFP arbitration; Armor must never set hard-permit or remove other providers.',
      'Requires a signed service (and a signed driver only if callouts are added), admin consent, Windows test hosts.',
    ],
  },
  linux: {
    adapterId: 'linux-netfilter',
    mechanism: 'Dedicated nftables inet table (candidate batch compiler only; nft never executed)',
    outbound: {
      'ipv4-tcp': C('inet output hook, host network namespace'),
      'ipv4-udp': C('inet output hook, host network namespace'),
      'ipv6-tcp': C('inet output hook, host network namespace'),
      'ipv6-udp': C('inet output hook, host network namespace'),
      icmp: C('meta l4proto { icmp, ipv6-icmp }'),
      dns: C('as UDP/TCP 53; no DNS-name identity'),
      quic: C('as UDP 443; no content inspection'),
      loopback: U('lo traffic traverses output; no explicit rules written/tested'),
      'raw-ip': U('not designed'),
      vpn: U('tunnel interfaces not assessed'),
      forwarded: U('forward hook chain not implemented'),
      'containers-vms': X('other network namespaces (containers) are not covered by host output chain'),
    },
    inbound: {
      'ipv4-tcp': U('inet input hook chain not implemented'),
      'ipv4-udp': U('inet input hook chain not implemented'),
      'ipv6-tcp': U('inet input hook chain not implemented'),
      'ipv6-udp': U('inet input hook chain not implemented'),
      icmp: U('not implemented'),
      dns: U('not implemented'),
      quic: U('not implemented'),
      loopback: U('not implemented'),
      'raw-ip': U('not designed'),
      vpn: U('not assessed'),
      forwarded: U('forward hook chain not implemented'),
      'containers-vms': X('other network namespaces not covered'),
    },
    osNotes: ['Requires root/CAP_NET_ADMIN; must never flush other firewall tables (ufw/firewalld/docker).'],
  },
  android: {
    adapterId: 'android-vpnservice',
    mechanism: 'VpnService TUN interface (not implemented)',
    outbound: {
      'ipv4-tcp': U('VpnService TUN not implemented'), 'ipv4-udp': U('VpnService TUN not implemented'),
      'ipv6-tcp': U('VpnService TUN not implemented'), 'ipv6-udp': U('VpnService TUN not implemented'),
      icmp: U('not implemented'), dns: U('not implemented'), quic: U('not implemented'),
      loopback: X('loopback never routed through VpnService'),
      'raw-ip': X('not available to a user-space VpnService'),
      vpn: X('only one VPN per user/profile; enabling Armor displaces another VPN'),
      forwarded: X('tethering/hotspot traffic not routed through VpnService'),
      'containers-vms': X('work profiles / other users are separate VPN scopes'),
    },
    inbound: Object.fromEntries(TRAFFIC_CLASSES.map((k) => [k, X('VpnService is not an inbound host firewall; unsolicited inbound filtering is not provided to apps')])),
    osNotes: ['Requires per-user VPN consent; not equivalent to kernel hooks.'],
  },
  ios: {
    adapterId: 'ios-networkextension',
    mechanism: 'NEFilterDataProvider content filter (supervised/managed devices only) - not implemented',
    outbound: {
      ...Object.fromEntries(TRAFFIC_CLASSES.map((k) => [k, X('system-wide content filtering requires supervised (MDM) devices; consumer devices cannot get all-app coverage (TN3134)')])),
    },
    inbound: Object.fromEntries(TRAFFIC_CLASSES.map((k) => [k, X('no inbound host-firewall capability for third-party apps on iOS')])),
    osNotes: ['Packet tunnel is not a permitted blanket firewall workaround (TN3120). URL filter is not an all-protocol firewall.'],
  },
};

function freezeDeep(o) { Object.values(o).forEach((v) => v && typeof v === 'object' && freezeDeep(v)); return Object.freeze(o); }

// Validate completeness: every platform declares every class in both directions.
for (const platform of PLATFORMS) {
  const d = DECLARATIONS[platform];
  const foundation = foundationAdapters.find((a) => a.platform === platform);
  if (!foundation || foundation.id !== d.adapterId || foundation.enforcement !== 'unimplemented') throw Error(`adapter declaration drift for ${platform}`);
  for (const dir of DIRECTIONS) for (const cls of TRAFFIC_CLASSES) {
    if (!d[dir][cls] || !['candidate', 'unimplemented', 'excluded'].includes(d[dir][cls].declared)) throw Error(`missing ${platform}/${dir}/${cls}`);
  }
}
freezeDeep(DECLARATIONS);

/** Registry entry for one platform: Dot's outbound declaration + this branch's inbound/coverage declarations. */
export function adapterRegistry(platform) {
  const d = DECLARATIONS[platform];
  if (!d) return Object.freeze({ platform, supported: false, reason: 'no adapter design for this platform' });
  const foundation = foundationAdapters.find((a) => a.platform === platform);
  return Object.freeze({
    platform, supported: true, adapterId: d.adapterId, mechanism: d.mechanism,
    implementation: Object.freeze({ outbound: foundation.enforcement, inbound: 'unimplemented' }),
    foundationDeclaration: foundation, declarations: Object.freeze({ inbound: d.inbound, outbound: d.outbound }), osNotes: d.osNotes,
  });
}

/**
 * Merge design-time declarations with runtime evidence.
 * attachment: {attached, kind:'native'|'simulation', directions:[...]} or null
 * probes: {inbound:{cls:'pass'|'fail'}, outbound:{...}} or null
 * declarationsOverride: ONLY for simulation tests (marks the report simulated).
 */
export function coverageReport({ platform, attachment = null, probes = null, declarationsOverride = null }) {
  const reg = adapterRegistry(platform);
  const decl = declarationsOverride || reg.declarations;
  if (!decl) return Object.freeze({ platform, supported: false, directions: {}, simulated: false });
  const simulated = Boolean(declarationsOverride) || attachment?.kind !== 'native';
  const directions = {};
  for (const dir of DIRECTIONS) {
    const attachedDir = Boolean(attachment?.attached && attachment.directions?.includes(dir));
    const classes = {};
    let required = 0, verified = 0;
    for (const cls of TRAFFIC_CLASSES) {
      const { declared, reason } = decl[dir][cls];
      const probe = probes?.[dir]?.[cls];
      let status;
      if (declared === 'excluded') status = 'excluded';
      else if (declared === 'unimplemented') status = 'unimplemented';
      else if (!attachedDir) status = 'not-attached';
      else if (probe === 'pass') status = 'verified';
      else if (probe === 'fail') status = 'failed';
      else status = 'unverified';
      if (declared === 'candidate') { required += 1; if (status === 'verified') verified += 1; }
      classes[cls] = Object.freeze({ declared, status, reason });
    }
    // Complete only if every class the OS provides is covered: an 'unimplemented' class
    // (OS has a mechanism, Armor does not) blocks completeness. Only OS 'excluded' classes may remain.
    const unimplementedCount = TRAFFIC_CLASSES.filter((c) => classes[c].status === 'unimplemented').length;
    const complete = required > 0 && verified === required && unimplementedCount === 0;
    directions[dir] = Object.freeze({
      attached: attachedDir, required, verified, complete,
      excluded: Object.freeze(TRAFFIC_CLASSES.filter((c) => classes[c].status === 'excluded')),
      unimplemented: Object.freeze(TRAFFIC_CLASSES.filter((c) => classes[c].status === 'unimplemented')),
      failed: Object.freeze(TRAFFIC_CLASSES.filter((c) => classes[c].status === 'failed')),
      unverified: Object.freeze(TRAFFIC_CLASSES.filter((c) => ['unverified', 'not-attached'].includes(classes[c].status))),
      classes: Object.freeze(classes),
    });
  }
  return Object.freeze({ platform, supported: true, adapterId: reg.adapterId, simulated, directions: Object.freeze(directions) });
}

/** Candidate classes the probe runner must exercise for a direction. */
export function requiredProbeClasses(platform, declarationsOverride = null) {
  const decl = declarationsOverride || DECLARATIONS[platform];
  if (!decl) return { inbound: [], outbound: [] };
  return Object.fromEntries(DIRECTIONS.map((d) => [d, TRAFFIC_CLASSES.filter((c) => decl[d][c].declared === 'candidate')]));
}
