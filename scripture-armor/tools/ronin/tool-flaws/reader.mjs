// The reader every named tool shares. Each tool brings its own checks; this file
// applies them to text and returns findings. It opens nothing, starts nothing
// and has no network: like the code reader, it is handed text.
//
// A check says what a flaw looks like and what makes the same thing safe:
//   cls, severity, detail, fix   what is reported; confidence 'high' when nothing else can explain it
//   in: ['yaml'] or ['*']        kinds of file (see kindOf); prose and logs only when named here or by `file`
//   file: /re/                   which paths
//   re: /re/                     the statement it starts on: one line, plus the lines that finish it
//   need, not: /re/              must also match, must not match, the same statement
//   near: { before, after, has, lacks }   lines around it
//   block: { has, lacks }        what is inside the block it opens: braces, indentation, [section], tag, switch interface
//   fileHas, fileLacks: /re/     the rest of the file, without comments
import { langOf } from '../code-flaws/code-flaws.mjs';

const EXT = {
  html: 'html', htm: 'html', vue: 'html', svelte: 'html', ejs: 'html', xhtml: 'html', cshtml: 'html', jsp: 'html',
  ps1: 'ps', psm1: 'ps', psd1: 'ps', sol: 'sol', vy: 'py', sql: 'sql', ddl: 'sql', psql: 'sql', pls: 'sql', reg: 'reg', inf: 'reg', bat: 'bat', cmd: 'bat', vbs: 'vbs', vba: 'vbs', bas: 'vbs',
  xml: 'xml', config: 'xml', plist: 'xml', csproj: 'xml', vbproj: 'xml', props: 'xml', targets: 'xml', nuspec: 'xml', xaml: 'xml', launch: 'xml', urdf: 'xml', mobileconfig: 'xml', entitlements: 'xml', admx: 'xml', resx: 'xml', wsdl: 'xml', xsd: 'xml', storyboard: 'xml', manifest: 'xml',
  graphql: 'graphql', gql: 'graphql', graphqls: 'graphql', ino: 'c', pde: 'c', dts: 'c', dtsi: 'c', gradle: 'java', kts: 'java', bicep: 'tf', tfvars: 'tf', dart: 'dart', proto: 'proto', lua: 'lua', pl: 'pl', pm: 'pl', r: 'r', nix: 'nix', mk: 'make', st: 'st', scl: 'st',
  abap: 'abap', cbl: 'cobol', cob: 'cobol', cpy: 'cobol', jcl: 'jcl', rexx: 'rexx', rex: 'rexx', ios: 'netconf', nxos: 'netconf', cisco: 'netconf', service: 'conf', socket: 'conf', timer: 'conf', network: 'conf', cnf: 'conf', rules: 'conf', repo: 'conf', desktop: 'conf', ovpn: 'conf', rdp: 'conf', options: 'conf',
  md: 'doc', markdown: 'doc', rst: 'doc', adoc: 'doc', txt: 'doc', csv: 'data', tsv: 'data', log: 'data', lock: 'data', map: 'data', svg: 'data',
};
const NAMES = [
  [/(?:^|\/)named\.conf[^/]*$|(?:^|\/)(?:bind|named)\/[^/]*\.(?:conf|options|local|zones)[^/]*$/, 'bind'], [/(?:^|\/)jenkinsfile[^/]*$/, 'java'], [/(?:^|\/)(?:vagrantfile|podfile|fastfile|rakefile|appfile)$/, 'rb'], [/(?:^|\/)(?:gnu)?makefile$|(?:^|\/)cmakelists\.txt$/, 'make'],
  [/(?:^|\/)(?:exports|sudoers|crontab|fstab|hosts\.equiv|\.rhosts|\.htaccess|\.npmrc|\.yarnrc|\.pypirc|\.netrc|\.gitconfig|caddyfile|torrc|config\.txt|kconfig|defconfig|sdkconfig[^/]*|\.config|authorized_keys|known_hosts|robots\.txt|lighttpd\.conf)$|(?:^|\/)\.ssh\/config$|_defconfig$|(?:^|\/)\.git\/config$|(?:^|\/)(?:sudoers|cron|sysctl|pam|modprobe|sshd_config|ssh_config)\.d\/[^/]+$/, 'conf'],
  [/(?:^|\/)\.(?:bashrc|bash_profile|zshrc|zprofile|profile|envrc)$|(?:^|\/)(?:rc\.local|entrypoint)$/, 'sh'],
];
// Switches and routers save their settings under any name.
const SWITCH = [/^hostname \S+/im, /^interface (?:\w*ethernet|vlan|loopback|port-channel|tunnel|gi|fa|te)\s*\d/im, /^router (?:bgp|ospf|eigrp|rip)\b/im, /^line (?:vty|con|console|aux) \d/im, /^(?:enable (?:secret|password)|snmp-server|spanning-tree|vtp|ip http server|aaa new-model)\b/im];

export function kindOf(name, text = '') {
  const file = String(name).replace(/\\/g, '/').toLowerCase(), known = NAMES.find(([re]) => re.test(file));
  if (known) return known[1];
  const lang = langOf(file), kind = lang === 'pyreq' || lang === 'docker' ? lang : EXT[file.split('/').pop().split('.').pop()] ?? lang;
  if (['conf', 'doc', 'data', 'text'].includes(kind) && SWITCH.filter((re) => re.test(text.slice(0, 40000))).length > 1) return 'netconf';
  return kind;
}

// ---------------------------------------------------------------- comments
const slash = { line: ['//'], block: [['/*', '*/']], quotes: '"\'`' }, hash = { line: ['#'], quotes: '"\'' };
const STYLE = {
  js: slash, java: slash, c: slash, cs: slash, go: slash, rs: slash, swift: slash, sol: slash, dart: slash, proto: slash,
  php: { ...slash, line: ['//', '#'] }, tf: { ...slash, line: ['//', '#'], quotes: '"' }, bind: { ...slash, line: ['//', '#'], quotes: '"' }, st: { line: ['//'], block: [['(*', '*)']], quotes: "'" },
  py: { ...hash, block: [['"""', '"""'], ["'''", "'''"]] }, rb: hash, sh: hash, yaml: hash, docker: hash, pyreq: hash, graphql: { ...hash, block: [['"""', '"""']] }, pl: hash, r: hash, make: hash, nix: hash,
  conf: { line: ['#'], start: [';'], quotes: '"' }, ps: { line: ['#'], block: [['<#', '#>']], quotes: '"\'', escape: '`' },
  sql: { line: ['--'], block: [['/*', '*/']], quotes: "'" }, lua: { line: ['--'], block: [['--[[', ']]']], quotes: '"\'' }, xml: { block: [['<!--', '-->']] }, html: { block: [['<!--', '-->'], ['/*', '*/']], line: ['//'] },
  bat: { start: ['rem ', '::'] }, reg: { start: [';'] }, vbs: { start: ["'", 'rem '] }, netconf: { start: ['!'] }, jcl: { start: ['//*'] }, abap: { start: ['*'] }, cobol: { start: ['*'] },
};
// Blank comments, keeping every line where it was.
function blank(text, kind) {
  const style = STYLE[kind]; if (!style) return text;
  const { line = [], start = [], block = [], quotes = '', escape = '\\' } = style;
  let out = '', from = 0, quote = '', fresh = true; // fresh: only blanks so far on this line
  const drop = (at, end) => { out += text.slice(from, at); for (let i = at; i < end; i++) if (text[i] === '\n') out += '\n'; from = end; };
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === '\n') { fresh = true; if (quote !== '`' || kind !== 'js') quote = ''; continue; }
    if (quote) { if (c === escape) i++; else if (c === quote) quote = ''; continue; }
    const wasFresh = fresh; if (c !== ' ' && c !== '\t' && c !== '\r') fresh = false;
    // In Python and GraphQL a text on a line of its own is a description.
    const b = block.find(([open]) => text.startsWith(open, i) && (!/^['"]/.test(open) || wasFresh));
    if (b) { let end = text.indexOf(b[1], i + b[0].length); end = end < 0 ? text.length : end + b[1].length; drop(i, end); i = end - 1; continue; }
    const before = text[i - 1];
    if ((wasFresh && start.some((s) => text.slice(i, i + s.length).toLowerCase() === s)) || line.some((s) => text.startsWith(s, i) && (s === '//' ? before !== ':' && before !== '\\' && (kind !== 'html' || wasFresh || /\s/.test(before)) : i === 0 || /[\s;{}(),]/.test(before)))) {
      let end = text.indexOf('\n', i); if (end < 0) end = text.length; drop(i, end); i = end - 1; continue;
    }
    if (quotes.includes(c)) quote = c;
  }
  return out + text.slice(from);
}

// -------------------------------------------------------------- statements
const MAX_TEXT = 4000, LONG = 40;
const MORE = { sh: /\\\s*$/, docker: /\\\s*$/, make: /\\\s*$/, conf: /\\\s*$/, netconf: null, ps: /(?:`|\||,)\s*$/, bat: /\^\s*$/, vbs: /_\s*$/, abap: /[^.]\s*$/ };
const OPENS_BODY = /(?:=>|\)|\bdo|\bthen)\s*\{\s*$|:\s*$/;
const SQL_VERB = /^\s*(?:create|alter|grant|revoke|insert|update|delete|select|exec(?:ute)?|merge|drop|set|deny|begin|with)\b/i;

// Walks the brackets of one more line. Outermost ( [ and @{ keep a statement open.
function walk(stack, s) {
  let q = '';
  for (let i = 0; i < s.length && i < MAX_TEXT; i++) {
    const c = s[i];
    if (q) { if (c === '\\') i++; else if (c === q) q = ''; } else if (c === '"' || c === "'" || c === '`') q = c;
    else if (c === '(' || c === '[' || c === '{') stack.push(c === '{' && s[i - 1] !== '@' ? '{' : '(');
    else if (c === ')' || c === ']' || c === '}') stack.pop();
  }
  return stack.includes('(');
}
function statementsOf(lines, kind, window) {
  const tags = kind === 'xml' || kind === 'html', more = MORE[kind];
  return lines.map((first, i) => {
    let text = first.slice(0, MAX_TEXT), j = i;
    if (first.trim() && first.length <= MAX_TEXT) {
      const stack = [], sql = kind === 'sql' && SQL_VERB.test(first);
      let open = kind !== 'xml' && walk(stack, first);
      while (j + 1 < lines.length && text.length < MAX_TEXT) {
        const lt = tags ? text.lastIndexOf('<') : -1, tag = lt >= 0 && lt > text.lastIndexOf('>') && /[\w!?]/.test(text[lt + 1] || '');
        if (!((more?.test(lines[j]) || tag || (sql && !/;\s*$/.test(lines[j]))) && j - i < LONG) && !(open && j - i < window && !OPENS_BODY.test(lines[j]))) break;
        j++; text += '\n' + lines[j].slice(0, MAX_TEXT); if (open) open = walk(stack, lines[j]);
      }
    }
    return { at: i, end: j, first, text: text.slice(0, MAX_TEXT) };
  }).filter(({ first }) => first.trim() && first.length <= MAX_TEXT); // nothing starts on an empty or endless line
}

// ------------------------------------------------------------------ blocks
const indent = (s) => s.length - s.trimStart().length;
function blockFrom(view, st, at) {
  const { lines, kind } = view, last = Math.min(lines.length, st.at + 600), take = (end) => lines.slice(st.at, end).join('\n').slice(0, 60000);
  if (kind === 'xml' || kind === 'html') {
    const name = /<([\w:.-]+)/.exec(st.text.slice(at))?.[1]; if (!name) return st.text;
    if (/\/>\s*$/.test(st.text.trimEnd()) && st.text.lastIndexOf('<') <= at) return st.text;
    for (let i = st.at, depth = 0; i < last; i++) { depth += lines[i].split(`<${name}`).length - lines[i].split(`</${name}`).length; if (depth <= 0) return take(i + 1); }
    return take(last);
  }
  if (/^\s*\[\[?[^\]]+\]\]?\s*$/.test(st.first)) { let i = st.at + 1; while (i < last && !/^\s*\[\[?[^\]]+\]\]?\s*$/.test(lines[i])) i++; return take(i); }
  if (kind === 'netconf') { let i = st.at + 1; while (i < last && /^\s+\S/.test(lines[i])) i++; return take(i); }
  let i = st.at, n = 0, seen = false;
  if (/\{/.test(lines[i]) || /^\s*\{/.test(lines[i + 1] || '')) {
    for (; i < last; i++) { for (const c of lines[i].replace(/"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'/g, '')) { if (c === '{') { n++; seen = true; } else if (c === '}') n--; } if (seen && n <= 0) return take(i + 1); }
    return take(last);
  }
  const base = indent(lines[i]), list = /:\s*$/.test(lines[i]); i = Math.max(st.end, i) + 1;
  while (i < last && (!lines[i].trim() || indent(lines[i]) > base || (list && indent(lines[i]) === base && /^\s*-\s/.test(lines[i])))) i++;
  return take(i);
}

// -------------------------------------------------------------------- view
/** One file, read once, for all tools. */
export function fileView(name, text, { window = 8 } = {}) {
  let body = String(text), oneLine = false;
  const kind = kindOf(name, body);
  // Settings saved on one long line are laid out first; everything in them is on line 1.
  if (kind === 'json' && body.length > 200 && body.length < 2_000_000 && !body.trim().includes('\n')) { try { body = JSON.stringify(JSON.parse(body), null, 2); oneLine = true; } catch { /* read as it is */ } }
  const clean = blank(body, kind).replace(/[^\S\n]{17,}/g, ' '.repeat(16)), lines = clean.split(/\r?\n/);
  let made, known;
  return { name: String(name).replace(/\\/g, '/'), kind, lines, clean, lineOf: (i) => (oneLine ? 1 : i + 1), get statements() { return (made ??= statementsOf(lines, kind, window)); }, get words() { return (known ??= [...new Set(clean.toLowerCase().match(/\w{3,}/g))].join('\n')); } };
}

// ------------------------------------------------------------- quick skip
// The words a match cannot do without, read from the pattern itself: one of them
// has to be somewhere in the file, or the check is skipped. Hundreds of checks
// meet every file, and this rules most of them out. Unsure means null: no skip.
export function wordsOf({ source: s }) {
  let i = 0;
  const worth = (list) => (list ? Math.min(...list.map((w) => w.length)) - list.length / 100 : 0);
  const either = () => { const all = []; let sure = true; for (;;) { const one = inOrder(); if (one) all.push(...one); else sure = false; if (s[i] !== '|') return sure ? all : null; i++; } };
  const inOrder = () => {
    let run = '', best = null;
    const offer = (list) => { if (worth(list) > worth(best)) best = list; }, end = () => { if (run.length > 2) offer([run]); run = ''; };
    while (i < s.length && s[i] !== '|' && s[i] !== ')') {
      const c = s[i++]; let letter = '', group = null;
      if (c === '(') {
        const [open] = /^(?:\?(?:<?[=!]|[ims-]*:|<\w+>))?/.exec(s.slice(i, i + 80)); i += open.length;
        group = either(); i++; if (/[=!]$/.test(open)) group = null; // what stands around a match is not part of it
      } else if (c === '[') {
        const from = i; while (s[i] !== ']') i += s[i] === '\\' ? 2 : 1;
        const set = s.slice(from, i++); if (/^[a-z]{2}$/i.test(set) && set[0].toLowerCase() === set[1].toLowerCase()) letter = set[0];
      } else if (c === '\\') i += /^(?:u\{[^}]*\}|u....|x..|c.|[pPk][{<][^}>]*[}>]|\d+|.)/.exec(s.slice(i, i + 80))[0].length;
      else if (/\w/.test(c)) letter = c;
      const times = /^(?:([*?])|\+|\{(\d+)[^}]*\})\??/.exec(s.slice(i, i + 20)); if (times) i += times[0].length;
      const needed = !times || (!times[1] && times[2] !== '0' && !/^0+$/.test(times[2] || '1'));
      if (letter && needed) { run += letter.toLowerCase(); if (times) end(); } else { end(); if (group && needed) offer(group); }
    }
    end(); return best;
  };
  return either();
}
const NEEDS = new WeakMap();
const needs = (c) => { if (!NEEDS.has(c)) NEEDS.set(c, [c.re, c.need, c.fileHas, c.near?.has, c.block?.has].map((r) => r && wordsOf(r)).filter(Boolean)); return NEEDS.get(c); };

const AS = { html: ['html', 'js'], tf: ['tf'] }, QUIET = new Set(['doc', 'data']);
const applies = (c, v) => (c.in ? c.in.some((k) => (k === '*' ? !QUIET.has(v.kind) : (AS[v.kind] || [v.kind]).includes(k))) : true) && (c.file ? c.file.test(v.name) : !!c.in);
const fits = (rule, text) => (!rule.has || rule.has.test(text)) && !rule.lacks?.test(text);
const PER_CHECK = 20;

export function readChecks(checks, view, { skip = true } = {}) {
  const out = [];
  for (const c of checks) {
    if (!applies(c, view) || (skip && !needs(c).every((words) => words.some((w) => view.words.includes(w))))) continue;
    let n = 0;
    for (const st of view.statements) {
      if (n >= PER_CHECK) break;
      const m = c.re.exec(st.text);
      if (!m || m.index > st.first.length || (c.need && !c.need.test(st.text)) || c.not?.test(st.text)) continue;
      if (c.near && !fits(c.near, view.lines.slice(Math.max(0, st.at - (c.near.before ?? 0)), st.end + 1 + (c.near.after ?? 0)).join('\n').slice(0, 60000))) continue;
      if (c.block && !fits(c.block, blockFrom(view, st, m.index))) continue;
      if ((c.fileHas && !c.fileHas.test(view.clean)) || c.fileLacks?.test(view.clean)) break;
      n++;
      out.push({ cls: c.cls, severity: c.severity, confidence: c.confidence || 'medium', line: view.lineOf(st.at), detail: c.detail, fix: c.fix });
    }
  }
  return out;
}
