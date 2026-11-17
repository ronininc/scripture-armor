// Windows / Android / iOS: compile-from-policy PLANS or declarations only.
// NOT IMPLEMENTED, NOT TESTED on any device. Nothing here runs a command or claims coverage.
import { isEffective } from '../policy-v2.mjs';

const NUM = { tcp: 6, udp: 17, icmp: 1, icmpv6: 58 };

/**
 * Windows Filtering Platform plan for a future privileged service (own provider + sublayer,
 * one FwpmTransaction per update, never hard-permit, never removes other providers' filters).
 *  - outbound connections: FWPM_LAYER_ALE_AUTH_CONNECT_V4/V6
 *  - inbound (unsolicited) : FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4/V6 (+ ALE_AUTH_LISTEN)
 *  - blocklist for ALL IP protocols incl. non-socket/raw traffic: FWPM_LAYER_OUTBOUND_IPPACKET_V4/V6
 *    and FWPM_LAYER_INBOUND_IPPACKET_V4/V6
 * Replies to allowed outbound flows are authorized by ALE flow state, so the inbound default
 * block at RECV_ACCEPT only affects unsolicited traffic.
 */
export function compileWfpPlan(eff) {
  if (!isEffective(eff)) throw Error('effective policy required');
  const { policy, feed } = eff;
  const filters = [];
  for (const family of [4, 6]) {
    const L = (n) => `FWPM_LAYER_${n}_V${family}`;
    for (const c of feed.entries.filter((e) => e.family === family)) {
      if (policy.blocklist.directions.includes('outbound')) filters.push({ layer: L('OUTBOUND_IPPACKET'), id: 'blocklist', action: 'FWP_ACTION_BLOCK', weight: 'max', conditions: [{ field: 'FWPM_CONDITION_IP_REMOTE_ADDRESS', subnet: c.cidr }] });
      if (policy.blocklist.directions.includes('inbound')) filters.push({ layer: L('INBOUND_IPPACKET'), id: 'blocklist', action: 'FWP_ACTION_BLOCK', weight: 'max', conditions: [{ field: 'FWPM_CONDITION_IP_REMOTE_ADDRESS', subnet: c.cidr }] });
    }
    for (const r of policy.rules) {
      if (r.family && r.family !== family) continue;
      const layer = r.direction === 'outbound' ? L('ALE_AUTH_CONNECT') : L('ALE_AUTH_RECV_ACCEPT');
      const conditions = [];
      if (r.remoteCidr) conditions.push({ field: 'FWPM_CONDITION_IP_REMOTE_ADDRESS', subnet: r.remoteCidr.cidr });
      if (r.protoNumber !== null) conditions.push({ field: 'FWPM_CONDITION_IP_PROTOCOL', value: r.protoNumber });
      if (r.remotePort !== undefined) conditions.push({ field: 'FWPM_CONDITION_IP_REMOTE_PORT', value: r.remotePort });
      if (r.localPort !== undefined) conditions.push({ field: 'FWPM_CONDITION_IP_LOCAL_PORT', value: r.localPort });
      if (r.icmpType !== undefined) conditions.push({ field: 'FWPM_CONDITION_ICMP_TYPE', value: r.icmpType, note: 'ICMP type is carried in the local-port condition at ALE layers' });
      filters.push({ layer, id: r.id, action: r.action === 'block' ? 'FWP_ACTION_BLOCK' : 'FWP_ACTION_PERMIT', weight: r.action === 'block' ? 'high' : 'mid', conditions });
    }
    if (policy.loopback === 'allow') for (const n of ['ALE_AUTH_CONNECT', 'ALE_AUTH_RECV_ACCEPT']) filters.push({ layer: L(n), id: 'loopback', action: 'FWP_ACTION_PERMIT', weight: 'mid', conditions: [{ field: 'FWPM_CONDITION_FLAGS', flag: 'FWP_CONDITION_FLAG_IS_LOOPBACK' }] });
    filters.push({ layer: L('ALE_AUTH_CONNECT'), id: 'default-outbound', action: policy.defaults.outbound === 'block' ? 'FWP_ACTION_BLOCK' : 'FWP_ACTION_PERMIT', weight: 'low', conditions: [] });
    filters.push({ layer: L('ALE_AUTH_RECV_ACCEPT'), id: 'default-inbound', action: policy.defaults.inbound === 'block' ? 'FWP_ACTION_BLOCK' : 'FWP_ACTION_PERMIT', weight: 'low', conditions: [] });
  }
  return Object.freeze({ backend: 'wfp-plan/v2', revisionTag: eff.revisionTag, filters, status: 'not implemented / not tested', active: false, coverageVerified: false });
}

/**
 * Android VpnService plan: routes 0.0.0.0/0 and ::/0 into a TUN, drops packets to blocklisted
 * destinations, forwards the rest (requires a user-space network stack). Declaration only.
 */
export function androidVpnPlan(eff) {
  if (!isEffective(eff)) throw Error('effective policy required');
  return Object.freeze({
    backend: 'android-vpnservice-plan/v1', revisionTag: eff.revisionTag, status: 'not implemented / not tested',
    builder: { addresses: ['10.111.0.1/32', 'fd11:1::1/128'], routes: ['0.0.0.0/0', '::/0'], dropDestinations: eff.feed.entries.map((c) => c.cidr), allowBypass: false, blocking: true },
    inbound: 'not provided: VpnService is not an inbound host firewall',
    bypass: [
      'apps excluded via addDisallowedApplication / not in addAllowedApplication',
      'another VPN app takes over (only one VPN per user/profile); always-on/lockdown settings decide who wins',
      'local network / LAN traffic when routes exclude it, tethering/hotspot traffic',
      'some system, carrier (IMS/VoLTE) and DNS traffic depending on OEM/Android version',
      'IPv6 traffic if the ::/0 route is not installed',
      'sockets an app protects with VpnService.protect()',
      'work profiles / other users have separate VPN scopes',
    ],
  });
}

/** iOS: declaration only. No consumer-device system-wide firewall is possible. */
export const IOS_DECLARATION = Object.freeze({
  backend: 'ios-declaration/v1', status: 'not implemented / not tested',
  facts: [
    'System-wide NEFilterDataProvider content filters require supervised (MDM) devices (TN3134); unsupervised consumer devices cannot get all-app coverage.',
    'NEPacketTunnelProvider is per-VPN: it cannot coexist with another active VPN, and Apple limits it to genuine VPN use (TN3120).',
    'No inbound host-firewall capability exists for third-party apps.',
    'Filter providers see flows (TCP/UDP), not ICMP or other IP protocols.',
  ],
});

export const PROTOCOL_NUMBERS = NUM;
