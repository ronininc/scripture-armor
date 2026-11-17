// Isolated prototype. Pure decisions only: does NOT intercept or change networking.
import { isIP } from 'node:net';
const compiledPolicies = new WeakSet();
const PROTOCOLS = ['tcp', 'udp', 'icmp', 'other'];
const KEYS = ['id', 'action', 'protocol', 'family', 'address', 'port', 'appId'];
const exactKeys = (o, keys) => o && typeof o === 'object' && !Array.isArray(o) && Object.keys(o).every(k => keys.includes(k));
const id = v => typeof v === 'string' && /^[a-zA-Z0-9._:-]{1,128}$/.test(v);

export function compilePolicy(input) {
  if (!exactKeys(input, ['version', 'revision', 'defaultAction', 'rules']) || input.version !== 1 || !Number.isSafeInteger(input.revision) || input.revision < 1 || !['allow','block'].includes(input.defaultAction) || !Array.isArray(input.rules) || input.rules.length > 4096) throw Error('invalid policy');
  const seen = new Set();
  const rules = input.rules.map(r => {
    if (!exactKeys(r, KEYS) || !id(r.id) || seen.has(r.id) || !['allow','block'].includes(r.action)) throw Error('invalid rule');
    seen.add(r.id);
    if (r.protocol !== undefined && !PROTOCOLS.includes(r.protocol)) throw Error('invalid protocol');
    if (r.family !== undefined && ![4,6].includes(r.family)) throw Error('invalid family');
    if (r.address !== undefined && (!isIP(r.address) || (r.family && isIP(r.address) !== r.family))) throw Error('invalid address');
    if (r.port !== undefined && (!Number.isInteger(r.port) || r.port < 1 || r.port > 65535 || !['tcp','udp'].includes(r.protocol))) throw Error('invalid port');
    if (r.appId !== undefined && !id(r.appId)) throw Error('invalid app');
    return Object.freeze({...r});
  });
  const policy=Object.freeze({...input, rules:Object.freeze(rules)});
  compiledPolicies.add(policy); return policy;
}

// Flow identity must come from a privileged OS provider, never a web request/header.
// Address inputs must be OS-canonical: hostname/DNS matching is intentionally unsupported.
export function decideFlow(policy, f) {
  if (!compiledPolicies.has(policy)) throw Error('policy must be compiled');
  if (!exactKeys(f, ['direction','protocol','family','address','port','appId']) || f.direction !== 'outbound' || !PROTOCOLS.includes(f.protocol) || ![4,6].includes(f.family) || isIP(f.address) !== f.family || (['tcp','udp'].includes(f.protocol) && (!Number.isInteger(f.port) || f.port<1 || f.port>65535)) || (f.appId !== undefined && !id(f.appId))) return {action:'block',reason:'invalid-flow'};
  const matches = policy.rules.filter(r => ['protocol','family','address','port','appId'].every(k => r[k] === undefined || r[k] === f[k]));
  const rule = matches.find(r=>r.action==='block') || matches.find(r=>r.action==='allow');
  return Object.freeze({action:rule?.action || policy.defaultAction, reason:rule ? 'rule' : 'default', ruleId:rule?.id || null, revision:policy.revision});
}

// Refresh is dependency-injected from Armor's existing verifyArmorEntitlement() (signed receipts only).
// No new product/charge; no local marker or caller-supplied `paid=true` shortcut.
export function createMembershipGate({verify, wallNow=()=>Date.now(), monotonicNow=()=>performance.now(), maxOfflineMs=24*60*60*1000}) {
  if (typeof verify!=='function' || !Number.isFinite(maxOfflineMs) || maxOfflineMs<=0 || maxOfflineMs>24*60*60*1000) throw Error('invalid membership gate');
  let deadline=0, termEnd=0, issued=0, lastWall=0, lastMono=0, revoked=false;
  const status=()=>{
    const wall=wallNow(), mono=monotonicNow();
    if (wall<lastWall || mono<lastMono) { deadline=0; return 'clock-invalid'; }
    lastWall=wall; lastMono=mono;
    if(revoked) return 'revoked';
    return deadline>mono && wall>=issued && wall<termEnd ? 'current' : 'refresh-required';
  };
  return Object.freeze({
    async refresh(credentials, options) {
      // Network failures preserve only the previously bounded in-memory lease.
      const receipt=await verify(credentials,options);
      const wall=wallNow(), mono=monotonicNow();
      // Only the shape verifyArmorEntitlement() returns AFTER firewall/trust.mjs verifyReceipt() accepted a signed,
      // install-bound receipt (2026-11-17). The unsigned ronin.armor-entitlement/v1 answer is no longer accepted.
      if(receipt?.schema!=='scripture-armor.verified-entitlement/1' || receipt.verified!==true || receipt.state!=='valid' || receipt.product!=='scripture-armor' || !Number.isInteger(receipt.term?.startsAt) || !Number.isInteger(receipt.term?.endsAt) || !Number.isInteger(receipt.verifiedAt) || Math.abs(receipt.verifiedAt*1000-wall)>300000 || receipt.term.startsAt*1000>wall || receipt.term.endsAt*1000<=wall) throw Error('invalid entitlement');
      issued=receipt.term.startsAt*1000; termEnd=receipt.term.endsAt*1000;
      deadline=mono+Math.min(maxOfflineMs, termEnd-wall); lastWall=wall; lastMono=mono; revoked=false;
      return status();
    },
    revoke(){revoked=true;deadline=0;}, status
  });
}

// Adapter discovery is configuration, NOT downloaded executable plug-ins.
export function validateAdapter(a) {
  if (!exactKeys(a,['version','id','platform','scope','enforcement','protocols','families','coverageVerified']) || a.version!==1 || !id(a.id) || !['darwin','win32','linux','android','ios'].includes(a.platform) || !['application','device'].includes(a.scope) || !['unimplemented','simulation','native'].includes(a.enforcement) || !Array.isArray(a.protocols) || !a.protocols.every(p=>PROTOCOLS.includes(p)) || !Array.isArray(a.families) || !a.families.every(v=>[4,6].includes(v)) || typeof a.coverageVerified!=='boolean') throw Error('invalid adapter');
  return Object.freeze({...a, protocols:Object.freeze([...a.protocols]), families:Object.freeze([...a.families])});
}

export function activationStatus({adapter, membership, osApproved=false, ownerEnabled=false, healthy=false, installed=false}) {
  const reasons=[];
  if(adapter.enforcement!=='native') reasons.push('native-provider-not-implemented');
  if(adapter.scope!=='device' || !adapter.coverageVerified || !PROTOCOLS.every(p=>adapter.protocols.includes(p)) || ![4,6].every(f=>adapter.families.includes(f))) reasons.push('device-coverage-unverified');
  if(membership!=='current') reasons.push('membership-not-current');
  if(!installed) reasons.push('not-installed');
  if(!osApproved || !ownerEnabled) reasons.push('approval-required');
  if(!healthy) reasons.push('provider-unhealthy');
  return Object.freeze({state:reasons.length?'not-protected':'ready',reasons:Object.freeze(reasons),wholeDeviceProtected:false});
  // Even readiness does not prove live attachment. OS attestation/flow probes required.
}

export const adapters=Object.freeze([
  ['macos-networkextension','darwin'],['windows-wfp','win32'],['linux-netfilter','linux'],['android-vpnservice','android'],['ios-networkextension','ios']
].map(([id,platform])=>validateAdapter({version:1,id,platform,scope:'device',enforcement:'unimplemented',protocols:[],families:[],coverageVerified:false})));
