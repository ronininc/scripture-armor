// Full web test — findings compiler. Pure function, no I/O.
//
// The native probe (ScriptureArmorApp.swift) loads a public page in a
// sealed browser cell — non-persistent store, every request watched,
// sensitive permissions denied, local-network destinations blocked —
// and emits one run record (schema scripture-armor.web-probe/1):
//
//   { schema:'scripture-armor.web-probe/1', url, finalUrl, durationMs,
//     requests:[{url,type,initiator,blocked,blockReason,status}],
//     events:[{kind,url,detail,initiator}],
//     coverage:{timedOut,requestCapHit} }
//
// This module compiles that record into findings at the house standard:
// a finding is PROVEN (basis 'observed' — the behavior was watched as
// it ran) or SHIELDED (basis 'shielded' — the page attempted it and a
// named control in the cell stopped it). Nothing here grades a pattern
// in page text; the static lane already does that. A page that merely
// loads its own code and talks to its own host produces no findings.
const SEVERITY_ORDER = { critical: 0, high: 1, moderate: 2, low: 3, info: 4 };
const MAX_FINDINGS = 100;

function hostOf(value) {
  try { return new URL(value).hostname.toLowerCase(); } catch { return null; }
}
function isThirdParty(url, pageHost) {
  const host = hostOf(url);
  return Boolean(host && pageHost && host !== pageHost);
}

export function compileWebTestFindings(probe, options = {}) {
  // options.sourceScripts: absolute URLs of scripts present in the page's
  // own source (parser-loaded). The probe's watcher sees every script node
  // the parser inserts as well as every runtime insertion, and cannot tell
  // them apart; the caller can, because it holds the source. An injected
  // event whose URL is one of the page's own source scripts is the parser
  // loading the page as written — not an injection — and is not reported.
  const sourceScripts = new Set(Array.isArray(options.sourceScripts) ? options.sourceScripts : []);
  if (!probe || typeof probe !== 'object' || probe.schema !== 'scripture-armor.web-probe/1'
    || typeof probe.url !== 'string' || !Array.isArray(probe.requests) || !Array.isArray(probe.events)) {
    throw Error('Invalid web probe record.');
  }
  const pageHost = hostOf(probe.url);
  const findings = [];
  const push = (finding) => { if (findings.length < MAX_FINDINGS) findings.push(finding); };

  // SHIELDED: requests the cell's guard stopped before they left.
  for (const request of probe.requests) {
    if (!request || request.blocked !== true || typeof request.url !== 'string') continue;
    if (request.blockReason === 'local-network') {
      push({ rule: 'web-local-network-attempt', severity: 'critical', title: 'Page tried to reach the local network', basis: 'shielded',
        location: request.url,
        detail: 'The page tried to load a destination on the local or private network. The probe cell’s address guard blocked the request before it left the cell, so nothing on the network was reached. A public page has no ordinary reason to call into the visitor’s own network.' });
    } else {
      push({ rule: 'web-request-blocked', severity: 'moderate', title: 'Page request blocked by the test cell', basis: 'shielded',
        location: request.url,
        detail: `The probe cell blocked this request (${request.blockReason || 'policy'}). The attempt is recorded; the destination was never contacted.` });
    }
  }

  // The secondary-script census: every script the page pulled in from
  // somewhere else. Presence is a fact, not an accusation — this is
  // the list of doors the page opened to other people’s code.
  const scripts = probe.requests.filter((r) => r && r.type === 'script' && typeof r.url === 'string');
  const thirdPartyScripts = scripts.filter((r) => isThirdParty(r.url, pageHost));
  const scriptsByHost = {};
  for (const r of thirdPartyScripts) {
    const host = hostOf(r.url);
    if (!scriptsByHost[host]) scriptsByHost[host] = [];
    if (!scriptsByHost[host].includes(r.url)) scriptsByHost[host].push(r.url);
  }
  const thirdPartyHosts = Object.keys(scriptsByHost).sort();
  if (thirdPartyScripts.length) {
    push({ rule: 'web-third-party-scripts', severity: 'info', title: 'Page loads scripts from other hosts', basis: 'observed',
      location: probe.url,
      detail: `The page loaded ${thirdPartyScripts.length} script${thirdPartyScripts.length === 1 ? '' : 's'} from ${thirdPartyHosts.length} other host${thirdPartyHosts.length === 1 ? '' : 's'}: ${thirdPartyHosts.join(', ')}. Each one runs with the page’s full privileges. The complete list is in the run summary.` });
  }

  // PROVEN: behavior watched while the page ran.
  for (const event of probe.events) {
    if (!event || typeof event.kind !== 'string') continue;
    const where = typeof event.url === 'string' ? event.url : probe.url;
    const actor = typeof event.initiator === 'string' && event.initiator ? ` The call came from ${event.initiator}.` : '';
    if (event.kind === 'data-send' && isThirdParty(where, pageHost)) {
      push({ rule: 'web-data-sent-offsite', severity: 'high', title: 'Page sent data to another host', basis: 'observed',
        location: where, detail: `While the page ran, it sent data to ${hostOf(where)}, a different host than the page itself.${actor} The run record holds the destination and the kind of send; the sealed cell does not keep the sent contents.` });
    } else if (event.kind === 'websocket' && isThirdParty(where, pageHost)) {
      push({ rule: 'web-websocket-offsite', severity: 'moderate', title: 'Page opened a live connection to another host', basis: 'observed',
        location: where, detail: `The page opened a WebSocket to ${hostOf(where)} — a standing two-way connection to a third party while the page is open.${actor}` });
    } else if (event.kind === 'form-submit' && isThirdParty(where, pageHost)) {
      push({ rule: 'web-form-sends-offsite', severity: 'critical', title: 'A form on the page sends to another host', basis: 'observed',
        location: where, detail: `A form on this page submits to ${hostOf(where)}, not to the page’s own host. Anything typed into that form — names, passwords, card numbers — goes to the other host.${actor}` });
    } else if (event.kind === 'script-injected' && !sourceScripts.has(where)) {
      const injectedThirdParty = isThirdParty(where, pageHost);
      push({ rule: 'web-script-injected-at-runtime', severity: injectedThirdParty ? 'high' : 'moderate', title: 'A running script loaded another script', basis: 'observed',
        location: where, detail: `After the page loaded, code already running on it created and inserted a new script${injectedThirdParty ? ` from ${hostOf(where)}, a third-party host` : ''}.${actor} Runtime injection is how loaders fetch a second stage that a read of the original page never sees.` });
    } else if (event.kind === 'download') {
      push({ rule: 'web-download-triggered', severity: 'high', title: 'Page started a download on its own', basis: 'observed',
        location: where, detail: `The page triggered a file download without a click.${actor} The cell recorded the attempt and kept no copy of the file.` });
    } else if (event.kind === 'permission') {
      push({ rule: 'web-permission-requested', severity: 'moderate', title: 'Page asked for a sensitive permission', basis: 'observed',
        location: probe.url, detail: `The page asked for ${typeof event.detail === 'string' && event.detail ? event.detail : 'a sensitive permission'}. The test cell denied the request; the ask itself is the recorded behavior.${actor}` });
    } else if (event.kind === 'redirect' && isThirdParty(where, pageHost)) {
      push({ rule: 'web-script-redirect-offsite', severity: 'moderate', title: 'Page code redirected to another host', basis: 'observed',
        location: where, detail: `Code on the page navigated the browser to ${hostOf(where)} without a click on a link.${actor}` });
    } else if (event.kind === 'eval') {
      push({ rule: 'web-code-built-at-runtime', severity: 'moderate', title: 'Page built and ran code from text', basis: 'observed',
        location: probe.url, detail: `While the page ran, its code assembled new code from text and executed it (eval or an equivalent constructor).${actor} Code built at runtime is not present in the page a static read inspects.` });
    }
  }

  // One entry per rule + location; repeats raise the count.
  const deduped = [];
  const seen = new Map();
  for (const finding of findings) {
    const key = finding.rule + '\n' + finding.location;
    if (seen.has(key)) { seen.get(key).occurrences = (seen.get(key).occurrences || 1) + 1; continue; }
    seen.set(key, finding); deduped.push(finding);
  }
  deduped.sort((a, b) => (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9));

  const summary = {
    requestsTotal: probe.requests.length,
    scriptsTotal: scripts.length,
    thirdPartyHosts,
    scriptsByHost,
    blockedCount: probe.requests.filter((r) => r && r.blocked === true).length,
    eventsTotal: probe.events.length,
    durationMs: Number.isFinite(probe.durationMs) ? probe.durationMs : null,
    coverage: {
      timedOut: probe.coverage?.timedOut === true,
      requestCapHit: probe.coverage?.requestCapHit === true,
      truncated: findings.length >= MAX_FINDINGS,
    },
  };
  return { findings: deduped, summary };
}

// The combined danger level for a full web test. Both lanes contribute
// through their FINDINGS only. The static lane's own headline risk
// carries a floor for "read, not executed" — that floor must not
// survive into a report where the page WAS executed and watched, or a
// clean page reports MODERATE danger over zero findings (2026-11-23).
export function mergeDangerLevel(webFindings, staticFindings) {
  const order = { low: 0, unknown: 1, moderate: 2, high: 3, critical: 4 };
  const of = (list) => (list || []).some(f => f.severity === 'critical') ? 'critical'
    : (list || []).some(f => f.severity === 'high') ? 'high'
    : (list || []).some(f => f.severity === 'moderate') ? 'moderate' : 'low';
  const w = of(webFindings), s = of(staticFindings);
  return (order[w] ?? 0) >= (order[s] ?? 0) ? w : s;
}
