// macOS packet-level adapter: compiles the shared v2 policy to a pf anchor
// `com.ronininc.scripture-armor` (quick rules, both directions, all interfaces, all IP protocols).
//
// Plan (NOT executed here): a privileged helper, installed only after explicit user/admin
// approval, loads this anchor (pfctl -a com.ronininc.scripture-armor -f <file>), references it
// from the main ruleset, and enables pf with a reference token (pfctl -E). pf gives packet
// coverage (ICMP, other IP protocols, inbound) but has NO per-app identity. Dot's Network
// Extension FilterDataProvider (foundation/native-macos) supplies per-app attribution for TCP/UDP
// flows only; it does not see ICMP or other IP protocols. The two are complementary.
//
// pf semantics used: `quick` = first match wins inside the anchor. Allow rules are `pass ... keep
// state`, so replies are matched by the state table before any rule. Because a quick pass in
// the anchor ends evaluation, the anchor is meant to be referenced AFTER the system's own
// (com.apple) anchors; a VPN client's own quick rules evaluated earlier take precedence (same
// class of conflict as the Linux bench's vpn-conflict probe).
import { isEffective } from '../policy-v2.mjs';

export const ANCHOR = 'com.ronininc.scripture-armor';

function proto(r) {
  if (r.protocol === undefined || r.protocol === 'any') return '';
  if (r.protocol === 'icmpv6') return 'proto ipv6-icmp';
  return `proto ${r.protocol}`;
}
const port = (p) => (Number.isInteger(p) ? `${p}` : `${p[0]}:${p[1]}`);

function ruleText(r, action, eff) {
  const af = r.family === 4 ? 'inet' : r.family === 6 ? 'inet6' : '';
  const dir = r.direction === 'inbound' ? 'in' : 'out';
  const remote = r.remoteCidr ? r.remoteCidr.cidr : 'any';
  const rp = r.remotePort !== undefined ? ` port ${port(r.remotePort)}` : '';
  const lp = r.localPort !== undefined ? ` port ${port(r.localPort)}` : '';
  const ft = dir === 'in' ? `from ${remote}${rp} to any${lp}` : `from any${lp} to ${remote}${rp}`;
  const icmp = r.icmpType !== undefined ? (r.protocol === 'icmpv6' ? ` icmp6-type ${r.icmpType}` : ` icmp-type ${r.icmpType}`) : '';
  const head = action === 'block' ? (dir === 'out' ? 'block return out quick' : 'block drop in quick') : `pass ${dir} quick`;
  const parts = [head, af, proto(r), ft + icmp, action === 'allow' ? 'keep state' : ''].filter(Boolean);
  return `${parts.join(' ')} # armor:${r.id}`;
}

export function compilePfAnchor(eff) {
  if (!isEffective(eff)) throw Error('effective (validated) policy required');
  const { policy, feed } = eff;
  const v4 = feed.entries.filter((c) => c.family === 4).map((c) => c.cidr);
  const v6 = feed.entries.filter((c) => c.family === 6).map((c) => c.cidr);
  const L = [`# ${ANCHOR} - generated from ${policy.policyId} revision ${policy.revision}, feed ${feed.feedId} r${feed.revision} (${eff.revisionTag})`,
    '# All interfaces, all IP protocols, IPv4 + IPv6. No payload inspection, no TLS interception.'];
  L.push(`table <armor_block4> const { ${v4.join(', ') || '192.0.2.255/32'} }`);
  L.push(`table <armor_block6> const { ${v6.join(', ') || '2001:db8:ffff::/128'} }`);
  const bl = policy.blocklist.directions;
  // 1. blocklist (all protocols)
  if (bl.includes('outbound')) { L.push('block return out quick inet from any to <armor_block4> # armor:blocklist'); L.push('block return out quick inet6 from any to <armor_block6> # armor:blocklist'); }
  if (bl.includes('inbound')) { L.push('block drop in quick inet from <armor_block4> to any # armor:blocklist'); L.push('block drop in quick inet6 from <armor_block6> to any # armor:blocklist'); }
  // 2. explicit blocks
  for (const r of policy.rules.filter((x) => x.action === 'block')) L.push(ruleText(r, 'block', eff));
  // 3. loopback
  if (policy.loopback === 'allow') L.push('pass quick on lo0 all no state # armor:loopback');
  // 4. replies: pf state table (keep state on every pass rule) - no rule needed.
  // 5. explicit allows (NDP rules: pf cannot match hop limit; restrict to link-local/multicast scope instead)
  for (const r of policy.rules.filter((x) => x.action === 'allow')) {
    let t = ruleText(r, 'allow', eff);
    // pf cannot match hop limit 255. RS/RA are link-local by spec, so scope them; NS/NA may use
    // global sources, so they stay unscoped (on-link spoofing risk documented in BASELINE-POLICY.md).
    if (r.hopLimit !== undefined && [133, 134].includes(r.icmpType)) t = t.replace('from any to any', 'from { fe80::/10, :: } to { fe80::/10, ff02::/16 }');
    L.push(t);
  }
  // 6. defaults
  L.push(policy.defaults.outbound === 'allow' ? 'pass out quick all keep state # armor:default-outbound' : 'block return out quick all # armor:default-outbound');
  L.push(policy.defaults.inbound === 'block' ? 'block drop in quick all # armor:default-inbound' : 'pass in quick all keep state # armor:default-inbound');
  return Object.freeze({ anchor: ANCHOR, revisionTag: eff.revisionTag, text: L.join('\n') + '\n', active: false, coverageVerified: false });
}

/** Exact privileged steps a helper would run after explicit approval (NOT run here). */
export function pfLoadPlan(file) {
  return Object.freeze([
    `pfctl -nvf ${file}                                   # parse-only validation (may need root to open /dev/pf)`,
    `pfctl -a ${ANCHOR} -f ${file}                        # load the anchor (root; approval needed)`,
    `# main ruleset must reference: anchor "${ANCHOR}"  (helper loads /etc/pf.conf + this line via pfctl -f; never edits other anchors)`,
    'pfctl -E                                             # enable pf with a reference token (root; approval needed)',
    `pfctl -a ${ANCHOR} -sr                               # verify loaded rules`,
    `pfctl -a ${ANCHOR} -F all ; pfctl -X <token>         # uninstall: flush only Armor's anchor, release the token`,
  ]);
}
