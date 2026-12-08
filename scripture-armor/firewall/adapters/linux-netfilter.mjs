// Linux adapter: compiles the shared v2 policy to iptables-restore / ip6tables-restore input and
// applies it ATOMICALLY in dedicated chains (ARMOR-IN / ARMOR-OUT / ARMOR-FWD) of the filter table.
//
// Ownership rules:
//  - Never `-F`/`-X` a chain Armor does not own; never touch the built-in chain policies.
//  - Armor rules only DROP/REJECT or RETURN. Armor never ACCEPTs, so it can only add
//    restrictions on top of whatever firewall the host already has (ufw, firewalld, docker...).
//  - Each family is one `iptables-restore --noflush` transaction: the kernel sees either the old
//    or the new ruleset for that family, never a partial one. The two families are two
//    transactions, so a journal + recovery step closes the window between them.
//
// Every command goes through an injected `exec` (tests: fake; container harness: real
// `ip netns exec <ns> ...`). This module never runs anything on import.
import crypto from 'node:crypto';
import { isEffective } from '../policy-v2.mjs';

export const CHAINS = Object.freeze({ inbound: 'ARMOR-IN', outbound: 'ARMOR-OUT', forward: 'ARMOR-FWD' });
export const HOOKS = Object.freeze({ INPUT: 'ARMOR-IN', OUTPUT: 'ARMOR-OUT', FORWARD: 'ARMOR-FWD' });
const TOOLS = { 4: { save: 'iptables-save', restore: 'iptables-restore' }, 6: { save: 'ip6tables-save', restore: 'ip6tables-restore' } };

function portSpec(p) { return Number.isInteger(p) ? String(p) : `${p[0]}:${p[1]}`; }
function protoArg(r, family) {
  if (r.protocol === undefined || r.protocol === 'any') return [];
  if (r.protocol === 'icmpv6') return ['-p', 'ipv6-icmp'];
  if (r.protocol === 'icmp') return ['-p', 'icmp'];
  return ['-p', String(r.protocol)];
}

function ruleArgs(r, family) {
  const a = [...protoArg(r, family)];
  const inbound = r.direction === 'inbound';
  if (r.remoteCidr) a.push(inbound ? '-s' : '-d', r.remoteCidr.cidr);
  if (r.remotePort !== undefined || r.localPort !== undefined) {
    a.push('-m', r.protocol);
    if (r.remotePort !== undefined) a.push(inbound ? '--sport' : '--dport', portSpec(r.remotePort));
    if (r.localPort !== undefined) a.push(inbound ? '--dport' : '--sport', portSpec(r.localPort));
  }
  if (r.icmpType !== undefined) a.push(...(family === 4 ? ['-m', 'icmp', '--icmp-type', String(r.icmpType)] : ['-m', 'icmp6', '--icmpv6-type', String(r.icmpType)]));
  if (r.hopLimit !== undefined) a.push('-m', 'hl', '--hl-eq', '255');
  return a;
}

const reject = (family) => ['-j', 'REJECT', '--reject-with', family === 4 ? 'icmp-admin-prohibited' : 'icmp6-adm-prohibited'];
const comment = (text) => ['-m', 'comment', '--comment', `"${text}"`];

/** Pure compile of the rules for one family (no hook lines, no marker). */
function familyRules(eff, family) {
  const { policy, feed } = eff;
  const out = [];
  const add = (chain, args) => out.push(['-A', chain, ...args].join(' '));
  const feedEntries = feed.entries.filter((c) => c.family === family);
  const rules = policy.rules.filter((r) => !r.family || r.family === family);
  for (const dir of ['inbound', 'outbound']) {
    const chain = CHAINS[dir];
    const deny = dir === 'inbound' ? ['-j', 'DROP'] : reject(family);
    // 1. blocklist
    if (policy.blocklist.directions.includes(dir)) for (const c of feedEntries) add(chain, [dir === 'inbound' ? '-s' : '-d', c.cidr, ...comment(`armor:blocklist:${feed.feedId}:${feed.revision}`), ...deny]);
    // 2. explicit blocks
    for (const r of rules.filter((x) => x.direction === dir && x.action === 'block')) add(chain, [...ruleArgs(r, family), ...comment(`armor:${r.id}`), ...deny]);
    // 3. loopback
    if (policy.loopback === 'allow') add(chain, [dir === 'inbound' ? '-i' : '-o', 'lo', ...comment('armor:loopback'), '-j', 'RETURN']);
    // 4. replies
    if (policy.stateful.allowEstablishedRelated) add(chain, ['-m', 'conntrack', '--ctstate', 'ESTABLISHED,RELATED', ...comment('armor:established'), '-j', 'RETURN']);
    // 5. explicit allows (RETURN: Armor never ACCEPTs; the host's own rules still apply)
    for (const r of rules.filter((x) => x.direction === dir && x.action === 'allow')) add(chain, [...ruleArgs(r, family), ...comment(`armor:${r.id}`), '-j', 'RETURN']);
    // 6. default
    add(chain, [...comment(`armor:default-${dir}`), ...(policy.defaults[dir] === 'block' ? deny : ['-j', 'RETURN'])]);
  }
  // Forward (routed / container / VM bridge traffic through this host): blocklist only, opt-in.
  if (policy.defaults.forward === 'blocklist' && policy.blocklist.directions.includes('forward')) {
    for (const c of feedEntries) {
      add(CHAINS.forward, ['-s', c.cidr, ...comment('armor:blocklist-fwd-src'), '-j', 'DROP']);
      add(CHAINS.forward, ['-d', c.cidr, ...comment('armor:blocklist-fwd-dst'), '-j', 'DROP']);
    }
  }
  add(CHAINS.forward, [...comment(policy.defaults.forward === 'blocklist' ? 'armor:forward-blocklist-only' : 'armor:forward-unmanaged'), '-j', 'RETURN']);
  return out;
}

/**
 * Compile to restore payloads. `hooksPresent` = {4:{INPUT:bool,...},6:{...}} from the live ruleset;
 * missing hooks are inserted at position 1 inside the SAME transaction.
 */
export function compileLinux(eff, { hooksPresent = { 4: {}, 6: {} } } = {}) {
  if (!isEffective(eff)) throw Error('effective (validated) policy required');
  const result = { revisionTag: eff.revisionTag, families: {} };
  for (const family of [4, 6]) {
    const body = familyRules(eff, family);
    const hash = crypto.createHash('sha256').update(body.join('\n')).digest('hex').slice(0, 16);
    const marker = `armor:meta:${eff.revisionTag}:${hash}`;
    const lines = ['*filter', ...Object.values(CHAINS).map((c) => `:${c} - [0:0]`)];
    for (const [hook, chain] of Object.entries(HOOKS)) if (!hooksPresent[family]?.[hook]) lines.push(`-I ${hook} 1 -j ${chain}`);
    for (const chain of Object.values(CHAINS)) lines.push(`-A ${chain} ${comment(marker).join(' ')}`);
    lines.push(...body, 'COMMIT', '');
    result.families[family] = { text: lines.join('\n'), marker, ruleCount: body.length };
  }
  return Object.freeze(result);
}

/** Parse `iptables-save -t filter` output into what Armor owns + hook positions. */
export function inspectSave(saveText) {
  const lines = saveText.split('\n');
  const rulesBy = {};
  for (const l of lines) { const m = /^-A (\S+) (.*)$/.exec(l); if (m) (rulesBy[m[1]] ||= []).push(m[2]); }
  const hooks = {};
  for (const [hook, chain] of Object.entries(HOOKS)) {
    const list = rulesBy[hook] || [];
    const idx = list.findIndex((r) => r === `-j ${chain}`);
    const count = list.filter((r) => r === `-j ${chain}`).length;
    hooks[hook] = idx < 0 ? 'absent' : idx === 0 ? (count === 1 ? 'first' : 'duplicated') : 'present-not-first';
  }
  const markers = {};
  for (const chain of Object.values(CHAINS)) {
    const m = (rulesBy[chain] || [])[0]?.match(/--comment "?(armor:meta:[^" ]+)"?/);
    markers[chain] = m ? m[1] : null;
  }
  const chainsDeclared = Object.values(CHAINS).filter((c) => lines.includes(`:${c} - [0:0]`) || lines.some((l) => l.startsWith(`:${c} `)));
  return { hooks, markers, chainsDeclared, armorRules: Object.fromEntries(Object.values(CHAINS).map((c) => [c, rulesBy[c] || []])), foreign: Object.fromEntries(Object.keys(HOOKS).map((h) => [h, (rulesBy[h] || []).filter((r) => !Object.values(HOOKS).some((c) => r === `-j ${c}`))])) };
}

/**
 * Runtime adapter. exec(cmd, args, {input}) -> {status, stdout, stderr}.
 * journal: {read(), write(obj), clear()} - persisted apply journal (crash recovery).
 * faults: test-only hook, e.g. {afterFamily(family)} to simulate a crash between transactions.
 */
export function createLinuxNetfilterAdapter({ exec, journal, faults = {} }) {
  const save = (family) => { const r = exec(TOOLS[family].save, ['-t', 'filter']); if (r.status !== 0) throw Error(`${TOOLS[family].save} failed: ${r.stderr}`); return r.stdout; };
  const restore = (family, text) => exec(TOOLS[family].restore, ['--noflush'], { input: text });
  const live = () => ({ 4: inspectSave(save(4)), 6: inspectSave(save(6)) });

  function applyCompiled(eff) {
    const now = live();
    const hooksPresent = Object.fromEntries([4, 6].map((f) => [f, Object.fromEntries(Object.entries(now[f].hooks).map(([h, s]) => [h, s !== 'absent']))]));
    return compileLinux(eff, { hooksPresent });
  }

  /** Atomic per family; on a failure in the second family the first is rolled back to `previous`. */
  function apply(eff, { previous = null } = {}) {
    const compiled = applyCompiled(eff);
    journal?.write({ phase: 'begin', target: eff.revisionTag, previous: previous?.revisionTag || null });
    const done = [];
    for (const family of [4, 6]) {
      const r = restore(family, compiled.families[family].text);
      if (r.status !== 0) {
        // This family's transaction did not commit: its old ruleset is intact.
        for (const f of done) {
          if (previous) restore(f, applyCompiled(previous).families[f].text);
          else removeFamily(f);
        }
        journal?.clear();
        const err = Error(`${TOOLS[family].restore} refused the ruleset (exit ${r.status}): ${String(r.stderr).slice(0, 300)}`);
        err.code = 'apply-failed'; err.family = family; throw err;
      }
      done.push(family);
      journal?.write({ phase: `family-${family}-committed`, target: eff.revisionTag, previous: previous?.revisionTag || null });
      faults.afterFamily?.(family);
    }
    journal?.write({ phase: 'committed', target: eff.revisionTag, previous: previous?.revisionTag || null });
    return verify(eff);
  }

  /** Is the kernel enforcing exactly `eff` in both families, with hooks first? */
  function verify(eff) {
    const expected = compileLinux(eff);
    const now = live();
    const issues = [];
    for (const family of [4, 6]) {
      for (const chain of Object.values(CHAINS)) if (now[family].markers[chain] !== expected.families[family].marker) issues.push(`ipv${family}:${chain}:revision-mismatch`);
      for (const [hook, s] of Object.entries(now[family].hooks)) if (s !== 'first') issues.push(`ipv${family}:${hook}:hook-${s}`);
    }
    return Object.freeze({ healthy: issues.length === 0, revisionTag: eff.revisionTag, issues, hooks: { 4: now[4].hooks, 6: now[6].hooks }, markers: { 4: now[4].markers, 6: now[6].markers } });
  }

  function removeFamily(family) {
    const now = inspectSave(save(family));
    const lines = ['*filter'];
    for (const [hook, chain] of Object.entries(HOOKS)) if (now.hooks[hook] !== 'absent') lines.push(`-D ${hook} -j ${chain}`);
    for (const chain of Object.values(CHAINS)) if (now.chainsDeclared.includes(chain)) lines.push(`-F ${chain}`);
    for (const chain of Object.values(CHAINS)) if (now.chainsDeclared.includes(chain)) lines.push(`-X ${chain}`);
    lines.push('COMMIT', '');
    const r = restore(family, lines.join('\n'));
    if (r.status !== 0) throw Error(`remove failed: ${r.stderr}`);
  }

  return Object.freeze({
    id: 'linux-netfilter-iptables', apply, verify, live,
    /** Uninstall path: removes only Armor's hooks and chains. */
    remove() { removeFamily(4); removeFamily(6); journal?.clear(); },
    /** After a crash: returns the interrupted journal entry (or null) so the runtime can restore LKG. */
    pendingJournal: () => { const j = journal?.read(); return j && j.phase !== 'committed' ? j : null; },
  });
}
