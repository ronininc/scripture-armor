// Bug bounty support: read a program's rules, and turn scan findings into one
// report per bug that follows them.
//
// Built around Intigriti's published rules: findings must be ones the
// researcher tested and understands, AI help must be disclosed, and unverified
// reports can be closed or cost the account. So a report is a locked draft
// until a person records how they reproduced it. Armor never submits.
//   https://kb.intigriti.com/en/articles/5247238-community-code-of-conduct
//   https://kb.intigriti.com/en/articles/5379086-how-to-write-and-submit-a-good-report

import { CLASS_INFO } from './tools/ronin/tool-flaws/index.mjs';

// Standalone per-finding files for platforms that pay one bug at a time.
export { collectFindings, emitFindingReports, writeFindingReports } from './finding-reports.mjs';

// class: [title, CWE, CVSS 3.1, how someone gets in, usually rejected on its own?]
const INFO = {
  'sql-injection': ['SQL injection', 'CWE-89', 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 'A request value becomes part of a database command. By changing that value, someone could make the database return or change records it should not.'],
  'command-injection': ['Command injection', 'CWE-78', 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 'A request value becomes part of a system command. By adding to that value, someone could run their own command on the server.'],
  'code-execution': ['Code execution', 'CWE-94', 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 'A request value is run as program code, so whoever controls it decides what the server does.'],
  'template-injection': ['Server-side template injection', 'CWE-1336', 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 'A request value is used as a page template. Template features could be used to read server data or run code.'],
  deserialization: ['Unsafe deserialization', 'CWE-502', 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 'The server rebuilds objects from data it receives. Specially made data could run code while it is rebuilt.'],
  'path-traversal': ['Path traversal', 'CWE-22', 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N', 'A request value picks a file. By climbing out of the intended folder, someone could reach other files on the server.'],
  ssrf: ['Server-side request forgery', 'CWE-918', 'AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:L/A:N', 'A request value picks an address the server connects to. Someone could point it at systems only the server can reach.'],
  xxe: ['XML external entity injection', 'CWE-611', 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N', 'The XML reader follows references inside a document. A crafted document could make it return server files.'],
  xss: ['Cross-site scripting', 'CWE-79', 'AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N', 'A value is shown as page code. A visitor who opens a prepared link or page could have script run in their session.'],
  'nosql-injection': ['NoSQL injection', 'CWE-943', 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N', 'A request value goes into a database filter unchanged. Sending an object instead of text could match records it should not.'],
  'mass-assignment': ['Mass assignment', 'CWE-915', 'AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:H/A:N', 'All fields in a request are saved. Someone could include a field the page never offered, such as a role.'],
  'prototype-pollution': ['Prototype pollution', 'CWE-1321', 'AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:L', 'Request keys are merged into a shared object. A special key could change defaults for the whole application.'],
  'access-check': ['Missing access check (IDOR)', 'CWE-639', 'AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N', 'A record is fetched by its id and nothing checks who asks. Someone could use another person’s id.'],
  'hardcoded-secret': ['Exposed credential', 'CWE-798', 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N', 'A password or key is readable in the code. Anyone who can read it could use it.'],
  jwt: ['Login token not verified', 'CWE-347', 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N', 'Tokens are accepted without a proper signature check, so someone could write their own.'],
  cors: ['Permissive cross-origin access', 'CWE-942', 'AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N', 'Any website may read replies as the signed-in visitor. A page the visitor opens could read their data.'],
  'open-redirect': ['Open redirect', 'CWE-601', 'AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N', 'A link on the real site can forward visitors anywhere, which makes a fake page look trusted.', true],
  'weak-random': ['Predictable security token', 'CWE-338', 'AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N', 'Secret codes come from a predictable source, so someone could guess the next one.'],
  'use-after-free': ['Use after free', 'CWE-416', 'AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H', 'Memory is used after release. Someone who controls what replaces it may steer the program.'],
  'memory-safety': ['Memory corruption', 'CWE-120', 'AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H', 'Data is copied without a size limit. Longer data than expected overwrites nearby memory.'],
  'format-string': ['Format string flaw', 'CWE-134', 'AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H', 'Outside text is used as a format, which can read or change memory.'],
  'tls-off': ['Certificate check disabled', 'CWE-295', 'AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N', 'The connection accepts any certificate, so someone on the network path could read or change it.', true],
  'ci-config': ['Build pipeline takes untrusted input', 'CWE-829', 'AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N', 'A stranger’s pull request or issue can influence the build and what it has access to.'],
  'cloud-config': ['Exposed cloud resource', 'CWE-284', 'AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N', 'The resource can be reached from anywhere.', true],
};
const THEORY = new Set(['quantum-crypto', 'old-tls', 'weak-hash', 'weak-cipher', 'static-iv', 'timing-compare', 'cookie', 'unpinned-dependency', 'container-config', 'k8s-config', 'server-config', 'debug-on', 'csrf-off', 'regex-injection', 'hidden-error', 'exposed-listener', 'file-permissions', 'privilege-config']);
const own = ({ title, cwe, cvss: vector, how }) => [title, cwe, vector, how];
const info = (cls) => INFO[cls] || (CLASS_INFO[cls] && own(CLASS_INFO[cls])) || [cls.replace(/-/g, ' ').replace(/^./, (c) => c.toUpperCase()), 'CWE-693', 'AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N', 'See the location below.'];

// Words a program uses to exclude something -> our class names.
const EXCLUDE = [
  [/open redirect/i, 'open-redirect'], [/self[- ]?xss/i, 'self-xss'], [/\bcors\b/i, 'cors'], [/cookie/i, 'cookie'], [/csrf/i, 'csrf-off'], [/(?:tls|ssl|cipher)/i, 'old-tls'],
  [/(?:outdated|vulnerable|known).{0,30}(?:librar|dependenc|component|package)/i, 'unpinned-dependency'], [/(?:credential|secret|api key|token).{0,30}(?:leak|expos|disclos)/i, 'hardcoded-secret'], [/prototype pollution/i, 'prototype-pollution'], [/theoretical/i, 'theoretical'],
];

// A ban in the same sentence as the tools counts, unless that sentence only
// bans going over a speed limit ("must not exceed 5 requests per second").
const bansAutomation = (line) => line.split(/(?<=[.;!?])\s+/).some((s) => /automat|scanner|scanning tool/i.test(s)
  && /\b(?:no|not|never|prohibit\w*|forbid\w*|disallow\w*|refrain|don.t)\b/i.test(s)
  && !/\b(?:exceed\w*|more than|over|above|faster than|beyond)\b[^.;]*\d/i.test(s));

export function readProgram(text, { name = 'Program', url = null } = {}) {
  const p = { name, url, inScope: [], outOfScope: [], excluded: [], maxPerSecond: null, userAgent: null, headers: {}, automation: 'unknown', unsure: [], confirmed: false };
  let part = null;
  for (const raw of String(text).slice(0, 500000).split(/\r?\n/)) {
    const line = raw.trim(); if (!line) continue;
    if (line.length < 80 && /out[- ]of[- ]scope|not (?:in scope|eligible)|exclusions|ineligible/i.test(line)) part = 'out';
    else if (line.length < 80 && /\bin[- ]scope\b|^(?:assets|domains|scope)\b/i.test(line)) part = 'in';
    else if (line.length < 60 && /^(?:rules|severity|bount|faq|rewards|about|description|legal|safe harbo)/i.test(line)) part = null;
    const rate = /(\d+(?:\.\d+)?)\s*(?:requests?|req|calls)\s*(?:per|\/|a|an|each)\s*(second|sec|s|minute|min|m|hour)\b/i.exec(line);
    if (rate) { const v = Number(rate[1]) / (/^m/i.test(rate[2]) ? 60 : /^h/i.test(rate[2]) ? 3600 : 1); p.maxPerSecond = p.maxPerSecond == null ? v : Math.min(v, p.maxPerSecond); }
    if (/automat|scanner|scanning tool/i.test(line)) {
      if (bansAutomation(line)) p.automation = 'forbidden';
      else if (p.automation !== 'forbidden') p.automation = rate ? 'limited' : 'allowed';
    }
    const ua = /user[- ]agent\s*(?:string|header)?\s*(?:to|as|of|is|:|=)\s*[`"']?([^\s`"'][^`"'\n]{2,150})/i.exec(line); if (ua) p.userAgent = ua[1].trim();
    const h = /\b(X-[A-Za-z][A-Za-z-]{2,40})\s*:\s*[`"']?([^\s`"',]{1,100})/.exec(line); if (h) p.headers[h[1]] = h[2];
    if (!part) continue;
    const assets = [...line.matchAll(/(?:https?:\/\/)?((?:\*\.)?(?:[a-z0-9-]+\.)+[a-z]{2,24})(\/[^\s,;)]*)?/gi)].map((m) => { const host = m[1].toLowerCase(); const at = (m[2] || '').replace(/[?#].*$/, '').replace(/[/*.]+$/, '').replace(/\.git$/, ''); return at ? host + at : host; });
    for (const a of assets) { const list = part === 'in' ? p.inScope : p.outOfScope; if (!list.includes(a)) list.push(a); }
    if (part === 'out') for (const [re, cls] of EXCLUDE) if (re.test(line) && !p.excluded.includes(cls)) p.excluded.push(cls);
  }
  if (!p.inScope.length) p.unsure.push('No in-scope address was recognised. Add them by hand.');
  if (p.automation === 'unknown') p.unsure.push('The page does not clearly say whether automated tools are allowed. Check before scanning a live site.');
  if (p.maxPerSecond == null) p.unsure.push('No speed limit was found. Armor will use one request per second.');
  return p;
}

// The owner has compared the rules with the program page (a button, not text).
export const confirmProgram = (program) => ({ ...program, confirmed: true, confirmedAt: new Date().toISOString() });

// A rule may name a whole host, a wildcard, or one path ("github.com/acme/shop").
// A path rule covers that path and what is under it, never the rest of the host.
function covers(rule, host, pathname) {
  const slash = rule.indexOf('/'), r = slash < 0 ? rule : rule.slice(0, slash), under = slash < 0 ? '' : rule.slice(slash);
  if (!(r.startsWith('*.') ? host.endsWith(r.slice(1)) && host.length > r.length - 1 : host === r)) return false;
  const p = pathname.toLowerCase(), u = under.toLowerCase();
  return !u || p === u || p.startsWith(u + '/');
}
export function urlAllowed(program, input) {
  let u; try { u = new URL(String(input)); } catch { return false; }
  if (u.protocol !== 'https:' || /%2f|%5c|%2e|\\/i.test(u.pathname)) return false; // hidden slashes or dots could leave the path
  const h = u.hostname.toLowerCase().replace(/\.$/, '');
  return program.inScope.some((r) => covers(r, h, u.pathname)) && !program.outOfScope.some((r) => covers(r, h, u.pathname));
}
export const hostAllowed = (program, host) => /^[a-z0-9.-]+$/i.test(String(host)) && urlAllowed(program, `https://${host}/`);
const assetAllowed = (program, asset) => {
  const a = String(asset || '').trim().replace(/^https?:\/\//i, '');
  return a !== '' && !/\s/.test(a) && urlAllowed(program, `https://${a}`);
};

export function cvss(vector) {
  const v = Object.fromEntries(vector.split('/').map((x) => x.split(':'))), changed = v.S === 'C', cia = { H: 0.56, L: 0.22, N: 0 };
  const iss = 1 - (1 - cia[v.C]) * (1 - cia[v.I]) * (1 - cia[v.A]);
  const impact = changed ? 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 : 6.42 * iss;
  const exploit = 8.22 * { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }[v.AV] * { L: 0.77, H: 0.44 }[v.AC] * { N: 0.85, L: changed ? 0.68 : 0.62, H: changed ? 0.5 : 0.27 }[v.PR] * { N: 0.85, R: 0.62 }[v.UI];
  if (impact <= 0) return 0;
  const n = Math.round(Math.min(changed ? 1.08 * (impact + exploit) : impact + exploit, 10) * 100000);
  return n % 10000 === 0 ? n / 100000 : (Math.floor(n / 10000) + 1) / 10;
}
const band = (n) => (n >= 9 ? 'Critical' : n >= 7 ? 'High' : n >= 4 ? 'Medium' : n > 0 ? 'Low' : 'None');

export function buildReports(scan, program, { username = null } = {}) {
  const groups = new Map();
  for (const f of scan.findings) {
    const at = f.sink || f, key = `${f.cls}|${at.file}|${at.line}`; // same broken line = same bug
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(f);
  }
  return [...groups.values()].map((list) => {
    const f = list[0], [title, cwe, vector, how, alone] = info(f.cls), blocked = [], warnings = [];
    if (!program.confirmed) blocked.push('You have not confirmed this program’s rules yet.');
    if (program.excluded.includes(f.cls)) blocked.push('This program lists this type of finding as not eligible.');
    if (THEORY.has(f.cls)) blocked.push('Usually rejected as theoretical unless it is part of a bigger, proven problem.');
    if (alone) warnings.push('Often rejected on its own. Show a real effect on users or data.');
    if (f.confidence === 'low') warnings.push('This is only a hint. Expect it to be wrong until you have checked it.');
    return { id: f.id, cls: f.cls, title: `${title}: ${f.file.split('/').pop()}`, type: title, cwe, vector, score: cvss(vector), how, detail: f.detail, fix: f.fix || 'Validate the value and use the safe form of this call.', locations: [...new Set(list.flatMap((x) => [`${x.file}:${x.line}`, ...(x.sink ? [`${x.sink.file}:${x.sink.line}`] : [])]))], foundBy: [...new Set(list.flatMap((x) => x.foundBy || []))], program: program.name, username, confidence: f.confidence, blocked, warnings, status: blocked.length ? 'blocked' : 'needs-proof', proof: null };
  });
}

// Unlock a report. Every item is something only a person can supply.
export function confirmReport(report, proof, program) {
  if (report.blocked.length) throw new Error(`The program’s rules block this report: ${report.blocked[0]}`);
  const words = (s) => String(s || '').trim();
  if (proof.reproduced !== true) throw new Error('Reproduce the bug yourself first, using only your own test accounts.');
  if (proof.understood !== true) throw new Error('You must understand the bug well enough to answer questions about it.');
  if (!assetAllowed(program, proof.asset)) throw new Error('That asset is not in the program’s scope.');
  const steps = (proof.steps || []).map(words).filter((s) => s.length > 5);
  if (steps.length < 2) throw new Error('Write the steps you took, at least two.');
  if (words(proof.observed).length < 30) throw new Error('Describe what you saw that proves the bug.');
  if (words(proof.impact).length < 15) throw new Error('Describe what someone could really do with it.');
  const vector = proof.vector || report.vector;
  return { ...report, status: 'ready', vector, score: cvss(vector), proof: { asset: words(proof.asset), endpoint: words(proof.endpoint), steps, observed: words(proof.observed), impact: words(proof.impact), testIp: words(proof.testIp) || null } };
}

export function renderReport(r) {
  const p = r.proof, todo = (s) => `_To do: ${s}_`;
  return [
    ...(r.status === 'ready' ? [] : [`> **DRAFT — do not submit.** ${r.blocked[0] || 'Nobody has confirmed this bug yet.'}`, ...r.warnings.map((w) => `> ${w}`), '']),
    `# ${r.title}`, '',
    '## Asset', p?.asset || todo('the in-scope asset'), '',
    '## Endpoint', p?.endpoint || todo('the exact address or component'), '',
    '## Type', `${r.type} (${r.cwe})`, '',
    '## Severity', `${band(r.score)} ${r.score.toFixed(1)}, CVSS:3.1/${r.vector}${p ? '' : ' (starting suggestion, adjust to what you prove)'}`, '',
    '## Where the flaw is', ...r.locations.map((l) => `- \`${l}\``), '', r.detail, '',
    '## How someone could get in', r.how, '',
    '## Proof of concept', ...(p ? [...p.steps.map((s, i) => `${i + 1}. ${s}`), '', `**Result:** ${p.observed}`] : [todo('your own steps and what you saw')]), '',
    '## Impact', p?.impact || todo('what someone could really do'), '',
    '## Recommended fix', r.fix, '',
    ...(p?.testIp ? ['## Testing IP address', p.testIp, ''] : []),
    '## Use of AI', `Scripture Armor, an automated code reader, pointed out this location and drafted parts of this text with AI help.${p ? ' I reproduced the issue, checked the details and wrote the proof myself.' : ''}`, '',
  ].join('\n');
}
