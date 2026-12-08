// Firewall policy schema v2: direction-aware, CIDR + protocol predicates, signed blocklist feed.
// Extends Dot's v1 contract (foundation/firewall-core.mjs): strict unknown-field rejection,
// deny-overrides-allow, no executable expressions, no DNS names, no payload inspection.
//
// One shared policy. Every native adapter (Linux netfilter, macOS pf, Windows WFP plan,
// Android/iOS declarations) compiles THIS object; the reference evaluator `decide()` below is
// the oracle that the real-packet probes are compared against.
//
// Precedence (identical in the evaluator and every compiler; documented in BASELINE-POLICY.md):
//   0. forwarded traffic when defaults.forward === 'unmanaged'           -> not decided by Armor
//   1. blocklist feed entries (for the directions the policy lists)      -> block
//   2. explicit block rules                                              -> block
//   3. loopback (if policy.loopback === 'allow')                         -> allow
//   5. established/related replies (if stateful.allowEstablishedRelated) -> allow
//   6. explicit allow rules                                              -> allow
//   7. direction default (inbound/outbound/forward)
import { isIP } from 'node:net';

export const POLICY_SCHEMA = 'scripture-armor.firewall-policy/2';
export const FEED_SCHEMA = 'scripture-armor.blocklist-feed/1';
export const DIRECTIONS = Object.freeze(['inbound', 'outbound']);
const NAMED_PROTOCOLS = Object.freeze({ tcp: 6, udp: 17, icmp: 1, icmpv6: 58 });
const ID = /^[A-Za-z0-9._:-]{1,64}$/;
const exact = (o, allowed, required = []) => o && typeof o === 'object' && !Array.isArray(o)
  && Object.keys(o).every((k) => allowed.includes(k)) && required.every((k) => k in o);
const fail = (msg) => { throw Error(`invalid policy: ${msg}`); };

// ---------- addresses / CIDR ----------
function v6ToBig(addr) {
  let [head, tail] = addr.split('::');
  const parts = (s) => (s ? s.split(':') : []);
  let h = parts(head), t = tail === undefined ? [] : parts(tail);
  const expandV4 = (arr) => {
    const last = arr[arr.length - 1];
    if (last && last.includes('.')) { const b = last.split('.').map(Number); arr.splice(-1, 1, ((b[0] << 8) | b[1]).toString(16), ((b[2] << 8) | b[3]).toString(16)); }
    return arr;
  };
  h = expandV4(h); t = expandV4(t);
  const groups = tail === undefined ? h : [...h, ...Array(8 - h.length - t.length).fill('0'), ...t];
  return groups.reduce((acc, g) => (acc << 16n) | BigInt(parseInt(g, 16)), 0n);
}
function bigToV6(n) {
  const g = []; for (let i = 7; i >= 0; i -= 1) g.push(Number((n >> BigInt(i * 16)) & 0xffffn).toString(16));
  // RFC 5952: compress the longest run (>=2) of zero groups.
  let best = -1, bestLen = 0;
  for (let i = 0; i < 8;) { if (g[i] === '0') { let j = i; while (j < 8 && g[j] === '0') j += 1; if (j - i > bestLen && j - i >= 2) { best = i; bestLen = j - i; } i = j; } else i += 1; }
  if (best < 0) return g.join(':');
  return `${g.slice(0, best).join(':')}::${g.slice(best + bestLen).join(':')}`;
}
const v4ToBig = (a) => a.split('.').reduce((acc, o) => (acc << 8n) | BigInt(Number(o)), 0n);
const bigToV4 = (n) => [24, 16, 8, 0].map((s) => Number((n >> BigInt(s)) & 0xffn)).join('.');

export function addrToBig(addr) { const f = isIP(addr); if (!f) throw Error('not an IP address'); return { family: f, value: f === 4 ? v4ToBig(addr) : v6ToBig(addr) }; }

/** Parse + canonicalize "addr/len" (host bits must be zero). Returns {cidr, family, network, prefix}. */
export function parseCidr(text) {
  if (typeof text !== 'string' || text.length > 64) fail('cidr');
  const [addr, len, extra] = text.split('/');
  if (extra !== undefined || !/^\d{1,3}$/.test(len || '')) fail(`cidr ${text}`);
  const family = isIP(addr); if (!family) fail(`cidr ${text}`);
  const bits = family === 4 ? 32 : 128, prefix = Number(len);
  if (prefix > bits) fail(`cidr ${text}`);
  const value = family === 4 ? v4ToBig(addr) : v6ToBig(addr);
  const mask = prefix === 0 ? 0n : ((1n << BigInt(bits)) - 1n) ^ ((1n << BigInt(bits - prefix)) - 1n);
  if ((value & mask) !== value) fail(`cidr ${text} has host bits set`);
  const cidr = `${family === 4 ? bigToV4(value) : bigToV6(value)}/${prefix}`;
  return Object.freeze({ cidr, family, network: value, prefix, mask });
}
export function cidrContains(c, addr) { const a = addrToBig(addr); return a.family === c.family && (a.value & c.mask) === c.network; }
function overlaps(a, b) { if (a.family !== b.family) return false; const m = a.prefix < b.prefix ? a.mask : b.mask; return (a.network & m) === (b.network & m); }
const LOOPBACK = [parseCidr('127.0.0.0/8'), parseCidr('::1/128')];

// ---------- validation ----------
function validPort(p) {
  if (Number.isInteger(p)) return p >= 1 && p <= 65535;
  return Array.isArray(p) && p.length === 2 && p.every((x) => Number.isInteger(x) && x >= 1 && x <= 65535) && p[0] < p[1];
}
function protocolNumber(p) {
  if (p === undefined || p === 'any') return null;
  if (typeof p === 'string' && p in NAMED_PROTOCOLS) return NAMED_PROTOCOLS[p];
  if (Number.isInteger(p) && p >= 0 && p <= 255 && !Object.values(NAMED_PROTOCOLS).includes(p)) return p;
  return fail(`protocol ${p} (use tcp/udp/icmp/icmpv6/any or another IP protocol number 0-255)`);
}

const RULE_KEYS = ['id', 'direction', 'action', 'family', 'protocol', 'remote', 'remotePort', 'localPort', 'icmpType', 'hopLimit', 'comment'];
function validateRule(r, seen) {
  if (!exact(r, RULE_KEYS, ['id', 'direction', 'action'])) fail('rule fields');
  if (!ID.test(r.id) || seen.has(r.id)) fail(`rule id ${r.id}`); seen.add(r.id);
  if (!DIRECTIONS.includes(r.direction)) fail(`rule ${r.id} direction`);
  if (!['allow', 'block'].includes(r.action)) fail(`rule ${r.id} action`);
  if (r.family !== undefined && ![4, 6].includes(r.family)) fail(`rule ${r.id} family`);
  const proto = protocolNumber(r.protocol);
  let family = r.family;
  if (r.protocol === 'icmp') { if (family === 6) fail(`rule ${r.id}: icmp is IPv4`); family = 4; }
  if (r.protocol === 'icmpv6') { if (family === 4) fail(`rule ${r.id}: icmpv6 is IPv6`); family = 6; }
  let remote = null;
  if (r.remote !== undefined) { remote = parseCidr(r.remote); if (remote.cidr !== r.remote) fail(`rule ${r.id}: remote must be canonical (${remote.cidr})`); if (family && family !== remote.family) fail(`rule ${r.id}: family/remote mismatch`); family = remote.family; }
  for (const k of ['remotePort', 'localPort']) if (r[k] !== undefined && (!validPort(r[k]) || !['tcp', 'udp'].includes(r.protocol))) fail(`rule ${r.id} ${k}`);
  if (r.icmpType !== undefined && (!Number.isInteger(r.icmpType) || r.icmpType < 0 || r.icmpType > 255 || !['icmp', 'icmpv6'].includes(r.protocol))) fail(`rule ${r.id} icmpType`);
  if (r.hopLimit !== undefined && (r.hopLimit !== 255 || family !== 6)) fail(`rule ${r.id} hopLimit (only 255 on IPv6, for NDP)`);
  if (r.comment !== undefined && (typeof r.comment !== 'string' || r.comment.length > 200 || /[\n\r"`$\\]/.test(r.comment))) fail(`rule ${r.id} comment`);
  return Object.freeze({ ...r, family: family ?? null, protoNumber: proto, remoteCidr: remote });
}

const POLICY_KEYS = ['schema', 'policyId', 'revision', 'description', 'inspection', 'scope', 'defaults', 'stateful', 'loopback', 'blocklist', 'rules'];
const compiled = new WeakSet();

/** Strictly validate a v2 policy. Returns a frozen normalized policy. Throws on anything unknown. */
export function validatePolicy(input) {
  if (!exact(input, POLICY_KEYS, POLICY_KEYS.filter((k) => k !== 'description'))) fail('top-level fields');
  if (input.schema !== POLICY_SCHEMA) fail('schema');
  if (!ID.test(input.policyId)) fail('policyId');
  if (!Number.isSafeInteger(input.revision) || input.revision < 1) fail('revision');
  if (input.description !== undefined && (typeof input.description !== 'string' || input.description.length > 2000)) fail('description');
  if (input.inspection !== 'none') fail('inspection must be "none" (no TLS interception, no payload capture)');
  if (!exact(input.scope, ['families', 'interfaces', 'protocols'], ['families', 'interfaces', 'protocols'])
    || JSON.stringify(input.scope.families) !== '[4,6]' || input.scope.interfaces !== 'all' || input.scope.protocols !== 'all') fail('scope must be {families:[4,6], interfaces:"all", protocols:"all"}');
  if (!exact(input.defaults, ['inbound', 'outbound', 'forward'], ['inbound', 'outbound', 'forward'])
    || !['allow', 'block'].includes(input.defaults.inbound) || !['allow', 'block'].includes(input.defaults.outbound) || !['unmanaged', 'blocklist'].includes(input.defaults.forward)) fail('defaults');
  if (input.defaults.forward === 'blocklist' && !input.blocklist?.directions?.includes?.('forward')) fail('defaults.forward "blocklist" requires "forward" in blocklist.directions');
  if (!exact(input.stateful, ['allowEstablishedRelated'], ['allowEstablishedRelated']) || typeof input.stateful.allowEstablishedRelated !== 'boolean') fail('stateful');
  if (!['allow', 'policy'].includes(input.loopback)) fail('loopback must be "allow" or "policy"');
  const b = input.blocklist;
  if (!exact(b, ['feedId', 'minimumFeedRevision', 'directions'], ['feedId', 'minimumFeedRevision', 'directions']) || !ID.test(b.feedId)
    || !Number.isSafeInteger(b.minimumFeedRevision) || b.minimumFeedRevision < 1
    || !Array.isArray(b.directions) || !b.directions.every((d) => ['inbound', 'outbound', 'forward'].includes(d)) || new Set(b.directions).size !== b.directions.length) fail('blocklist');
  if (!Array.isArray(input.rules) || input.rules.length > 4096) fail('rules');
  const seen = new Set();
  const rules = Object.freeze(input.rules.map((r) => validateRule(r, seen)));
  return Object.freeze({ ...input, scope: Object.freeze({ ...input.scope, families: Object.freeze([4, 6]) }), defaults: Object.freeze({ ...input.defaults }),
    stateful: Object.freeze({ ...input.stateful }), blocklist: Object.freeze({ ...b, directions: Object.freeze([...b.directions]) }), rules });
}

/** Validate a blocklist feed. Refuses entries that would cut loopback or the whole address space. */
export function validateFeed(input) {
  if (!exact(input, ['schema', 'feedId', 'revision', 'label', 'entries'], ['schema', 'feedId', 'revision', 'label', 'entries'])) fail('feed fields');
  if (input.schema !== FEED_SCHEMA || !ID.test(input.feedId) || !Number.isSafeInteger(input.revision) || input.revision < 1) fail('feed header');
  if (typeof input.label !== 'string' || input.label.length > 300) fail('feed label');
  if (!Array.isArray(input.entries) || input.entries.length > 100000) fail('feed entries');
  const seen = new Set();
  const entries = input.entries.map((e) => {
    if (!exact(e, ['cidr', 'reason'], ['cidr', 'reason']) || typeof e.reason !== 'string' || e.reason.length > 200) fail('feed entry');
    const c = parseCidr(e.cidr);
    if (c.cidr !== e.cidr) fail(`feed entry ${e.cidr} not canonical (${c.cidr})`);
    if (c.prefix < (c.family === 4 ? 8 : 16)) fail(`feed entry ${e.cidr} too broad (self-lockout guard)`);
    if (LOOPBACK.some((l) => overlaps(l, c))) fail(`feed entry ${e.cidr} overlaps loopback`);
    if (seen.has(c.cidr)) fail(`feed entry ${e.cidr} duplicated`); seen.add(c.cidr);
    return c;
  });
  return Object.freeze({ feedId: input.feedId, revision: input.revision, label: input.label, entries: Object.freeze(entries) });
}

/** Policy + its feed = the effective, enforceable policy. */
export function effectivePolicy(policyInput, feedInput) {
  const policy = validatePolicy(policyInput);
  const feed = validateFeed(feedInput);
  if (feed.feedId !== policy.blocklist.feedId) fail('feed id does not match policy');
  if (feed.revision < policy.blocklist.minimumFeedRevision) fail('feed revision older than policy minimum');
  const eff = Object.freeze({ policy, feed, revisionTag: `p${policy.revision}.f${feed.revision}` });
  compiled.add(eff);
  return eff;
}
export const isEffective = (eff) => compiled.has(eff);

// ---------- reference evaluator (the oracle for probes; never in a packet hot path) ----------
function portMatch(spec, port) { if (spec === undefined) return true; if (!Number.isInteger(port)) return false; return Number.isInteger(spec) ? spec === port : port >= spec[0] && port <= spec[1]; }
function ruleMatches(r, pkt) {
  if (r.direction !== pkt.direction) return false;
  if (r.family && r.family !== pkt.family) return false;
  if (r.protoNumber !== null && r.protoNumber !== pkt.protocol) return false;
  if (r.remoteCidr && !cidrContains(r.remoteCidr, pkt.remote)) return false;
  if (!portMatch(r.remotePort, pkt.remotePort) || !portMatch(r.localPort, pkt.localPort)) return false;
  if (r.icmpType !== undefined && r.icmpType !== pkt.icmpType) return false;
  if (r.hopLimit !== undefined && pkt.hopLimit !== r.hopLimit) return false;
  return true;
}

/**
 * pkt: { direction:'inbound'|'outbound'|'forward', family:4|6, protocol:<IP protocol number>,
 *        remote:<addr> (inbound/outbound), src/dst (forward), remotePort?, localPort?, icmpType?,
 *        hopLimit?, loopback?:bool, ctState:'new'|'established'|'related' }
 */
export function decide(eff, pkt) {
  if (!compiled.has(eff)) throw Error('effective policy required');
  const { policy, feed } = eff;
  const addrs = pkt.direction === 'forward' ? [pkt.src, pkt.dst] : [pkt.remote];
  // defaults.forward 'unmanaged' = Armor installs no forward filtering at all (documented gap).
  if (pkt.direction === 'forward' && policy.defaults.forward === 'unmanaged') return { action: 'unmanaged', reason: 'forward-unmanaged' };
  if (policy.blocklist.directions.includes(pkt.direction)) {
    const hit = feed.entries.find((c) => addrs.some((a) => a && isIP(a) === c.family && cidrContains(c, a)));
    if (hit) return { action: 'block', reason: 'blocklist', match: hit.cidr };
  }
  if (pkt.direction === 'forward') return { action: 'allow', reason: 'forward-blocklist-only' };
  const block = policy.rules.find((r) => r.action === 'block' && ruleMatches(r, pkt));
  if (block) return { action: 'block', reason: 'rule', ruleId: block.id };
  if (pkt.loopback && policy.loopback === 'allow') return { action: 'allow', reason: 'loopback' };
  if (policy.stateful.allowEstablishedRelated && ['established', 'related'].includes(pkt.ctState)) return { action: 'allow', reason: 'established' };
  const allow = policy.rules.find((r) => r.action === 'allow' && ruleMatches(r, pkt));
  if (allow) return { action: 'allow', reason: 'rule', ruleId: allow.id };
  return { action: policy.defaults[pkt.direction], reason: 'default' };
}

export const PROTOCOL_NUMBERS = NAMED_PROTOCOLS;
