// What in a file is code, what is only a remark, and what stands in quotes. Every
// kind of file has its own signs for that; they are listed here and read once.
//   clean   the text without remarks; every line stays where it was
//   bare    the same letters, but what stands in quotes is "_": brackets, tags and
//           line ends are looked for here, so a bracket in a text opens nothing
//   texts   where each quoted text is, and where the statement stands that holds it
import { endingOf, innerName, simple } from './kinds.mjs';

// Quotes: e = \ escapes, b = ` escapes, d = doubled, m = may run over lines, i = holds code, w = not after a letter (don't), v = only where a value starts.
const quotes = (s) => Object.fromEntries(s.split(' ').map((q) => [q[0], q.slice(1)]));
// Where a line remark may start: anywhere, at a word, only first on its line, only in the first column.
const any = (...m) => m.map((s) => [s, 'any']), word = (...m) => m.map((s) => [s, 'word']), first = (...m) => m.map((s) => [s, 'first']), edge = (...m) => m.map((s) => [s, 'edge']);
const STAR = [['/*', '*/']], INNER = [['/*', '*/', true]];
const slash = { line: any('//'), block: STAR, quotes: quotes(`"e 'ew`) }, hash = { line: any('#'), quotes: quotes(`"e 'ew`) };
const sh = { line: word('#'), quotes: quotes(`"emi 'm`), code: ['$(', ')'], skip: '\\', here: /<<-?[ \t]*(?:'([^'\n]+)'|"([^"\n]+)"|\\?([A-Za-z_]\w*))/y, hereNot: '<', note: true };
const STYLE = {
  js: { ...slash, quotes: quotes('"ew \'ew `emi'), code: ['${', '}'], pattern: true },
  java: { ...slash, block: INNER, quotes: quotes(`"ei 'ew`), code: ['${', '}'], long: ['"""', "'''"] }, dart: { ...slash, block: INNER, quotes: quotes(`"ei 'ewi`), code: ['${', '}'], long: ['"""', "'''"] },
  c: { ...slash, special: inC }, cs: { ...slash, long: ['"""'], special: inCs }, go: { ...slash, quotes: quotes(`"e 'ew \`m`) }, rs: { ...slash, block: INNER, quotes: quotes('"em'), special: inRust },
  swift: { ...slash, block: INNER, quotes: quotes('"ei'), code: ['\\(', ')'], long: ['"""'], special: inSwift }, sol: slash, proto: slash, css: { line: [], block: STAR, quotes: quotes(`"e 'ew`) },
  php: { ...slash, line: any('//', '#'), not: /#\[/y, quotes: quotes(`"em 'em \`em`), here: /<<<[ \t]*(?:'(\w+)'|"(\w+)"|([A-Za-z_]\w*))/y, hereEnds: true },
  tf: { ...slash, line: any('//', '#'), quotes: quotes('"ei'), code: ['${', '}'], here: /<<[-~]?(?:'([^'\n]+)'|"([^"\n]+)"|([A-Za-z_]\w*))/y, note: true }, bicep: { ...slash, quotes: quotes("'ei"), code: ['${', '}'], long: ["'''"] },
  bind: { ...slash, line: any('//', '#'), quotes: quotes('"e') }, st: { line: any('//'), block: [['(*', '*)'], ...STAR], quotes: quotes("'w \"") }, json: { ...slash, quotes: quotes('"e') }, json5: slash,
  py: { ...hash, special: inPython, count: true }, rb: { ...hash, not: /#\{/y, quotes: quotes('"emi \'em `emi'), code: ['#{', '}'], pattern: true, special: inRuby, here: /<<[-~]?(?:'([^'\n]+)'|["`]([^"`\n]+)["`]|([A-Z_][A-Z_\d]*\b))/y, hereEnds: true },
  sh, docker: sh, script: { ...sh, quotes: quotes(`"ei '`) }, yaml: { line: word('#'), quotes: quotes(`"emv 'dmv`), special: inYaml }, pyreq: { line: word('#') }, make: { line: word('#', '@#'), quotes: quotes(`"e 'w`), skip: '\\' }, cmake: { ...hash, quotes: quotes('"em'), special: inCmake },
  graphql: { ...hash, special: inGraphql }, r: { ...hash, quotes: quotes(`"em 'em`) }, nix: { line: any('#'), block: STAR, quotes: quotes('"emi'), code: ['${', '}'], special: inNix }, pl: { ...hash, quotes: quotes(`"em 'emw`), pattern: true, special: inPerl, here: /<<~?(?:'([^'\n]+)'|"([^"\n]+)"|([A-Z_]\w*))/y },
  conf: { line: [...word('#'), ...first(';')], quotes: quotes(`"e 'w`) }, ini: { line: word('#', ';'), quotes: quotes(`"e 'w`) }, plain: { line: first('#', ';') }, unit: { line: first('#', ';') }, properties: { line: first('#', '!') }, toml: { line: any('#'), quotes: quotes(`"e 'w`), long: ['"""', "'''"] }, hocon: { ...slash, line: any('//', '#'), quotes: quotes('"e') },
  ps: { line: word('#'), block: [['<#', '#>']], quotes: quotes(`"bdm 'dm`), skip: '`', special: inPowershell }, sql: { line: any('--'), block: INNER, quotes: quotes(`"d \`d`), special: inSql }, lua: { line: any('--'), quotes: quotes(`"e 'ew`), special: inLua },
  bat: { line: first('rem ', 'rem\t', 'rem\n', '@rem ', '@rem\t', '@rem\n', '::'), quotes: quotes('"'), special: inBatch }, reg: { line: first(';'), quotes: quotes('"e') }, inf: { line: any(';'), quotes: quotes('"d') }, vbs: { line: [...any("'"), ...first('rem ', 'rem\t')], quotes: quotes('"d') },
  netconf: { line: first('!') }, jcl: { line: edge('//*'), quotes: quotes("'d") }, abap: { line: [...edge('*'), ...any('"')], quotes: quotes("'d ` |eim"), code: ['{', '}'] }, cobol: { line: [...first('*'), ...any('*>')], quotes: quotes(`"d 'dw`), special: inCobol }, rexx: { line: [], block: INNER, quotes: quotes(`"d 'dw`) },
  semi: { line: first(';'), quotes: quotes('"') }, iss: { line: first(';', '//'), quotes: quotes('"') }, nsi: { line: first(';', '#'), block: STAR, quotes: quotes('"') }, zone: { line: any(';'), quotes: quotes('"e') }, puml: { line: first("'") },
};
const BY_ENDING = {
  ...Object.fromEntries('mof ld jsonnet less scss xcconfig pbxproj'.split(' ').map((e) => [e, 'sol'])), ...Object.fromEntries('vmx pp awk tcl feature'.split(' ').map((e) => [e, 'conf'])), css: 'css', iss: 'iss', nsi: 'nsi', nsh: 'nsi', asm: 'semi', s: 'semi', zone: 'zone', puml: 'puml',
  toml: 'toml', properties: 'properties', bicep: 'bicep', json5: 'json5', inf: 'inf', cmake: 'cmake', vcl: 'hocon', rules: 'plain', desktop: 'plain', 
  ...Object.fromEntries('service socket timer network mount automount path target slice link netdev nspawn container pod kube volume build'.split(' ').map((e) => [e, 'unit'])),
};
// Settings files share endings, so what stands in them decides too.
function styleOf(kind, name, text) {
  const file = innerName(simple(name)), ending = endingOf(file);
  if (kind === 'make') return /cmakelists\.txt$|\.cmake$/.test(file) ? STYLE.cmake : STYLE.make;
  if (kind === 'conf' && !BY_ENDING[ending]) {
    if (/^\s*\{/.test(text) || /(?:^|\/)(?:application|reference)\.conf$/.test(file)) return STYLE.hocon;
    if (/^\s*\[[^\]\n]+\]/m.test(text) && !/^\s*(?:server|http|location|upstream)\b[^\n;]*\{/m.test(text)) return STYLE.ini;
  }
  if (/(?:^|\/)db\.[\w.-]+$/.test(file) && /\bIN\s+SOA\b/.test(text)) return STYLE.zone;
  return STYLE[['text', 'conf', 'tf', 'json', 'reg', 'c'].includes(kind) && BY_ENDING[ending] || kind];
}

const PAIR = { '}': '{', ')': '(', ']': '[', '>': '<' }, FAR = 200000;
const NOTE = /[ \t]*#(?!!|\{|cloud-config\b|(?:include|define|pragma|if|ifdef|ifndef|endif|else)\b)[^\n]*/y; // a remark in a text that is a settings file or a script
const BEFORE_PATTERN = /(?:^|[(,=:[!&|?{};+\-*%~^<>\n]|\b(?:return|typeof|case|in|of|delete|void|throw|new|do|else|instanceof|yield|await|and|or|not|if|unless|when|while|until|split|grep))[ \t]*$/;

class Reader {
  constructor(text, name) { this.t = text; this.name = name; this.drops = []; this.texts = []; this.dead = new Set(); this.deep = 0; this.misses = 0; this.scalars = []; }
  lineEnd(i) { const e = this.t.indexOf('\n', i); return e < 0 ? this.t.length : e; }
  lineStart(i) { return this.t.lastIndexOf('\n', i - 1) + 1; }
  drop(from, to) { if (to > from) this.drops.push(from, to); return to; }
  text(from, to, owner = from) { this.texts.push(from, to, owner); return to; }
  at(re, i) { re.lastIndex = i; return re.exec(this.t); }
  /** The end of a remark that starts here; nothing when it never ends. */
  blockEnd(i, open, close, inner) {
    const { t } = this, far = `last${close}`; this[far] ??= t.lastIndexOf(close); if (this[far] < i + open.length) return 0;
    const plain = t.indexOf(close, i + open.length) + close.length;
    if (!inner || this.dead.has(open)) return plain;
    const again = t.indexOf(open, i + open.length); if (again < 0 || again > plain) return plain;
    for (let p = i + open.length, n = 1; ;) { // a remark in a remark, where the count comes out right
      const c = t.indexOf(close, p), o = t.indexOf(open, p); if (c < 0) { this.dead.add(open); return plain; }
      if (o >= 0 && o < c) { n++; p = o + open.length; } else { p = c + close.length; if (!--n) return p; }
    }
  }
  /** Where the text that opens here closes, or -1. */
  quoted(i, end, L) {
    const { t } = this, q = t[i], f = L.quotes[q], many = f.includes('m') && !this.dead.has(q), esc = f.includes('e') ? '\\' : f.includes('b') ? '`' : '', twice = f.includes('d'), code = f.includes('i') && this.deep < 24 ? L.code : null;
    if (many) end = Math.min(end, i + FAR); else if (this[q] > i) return -1; // looked for in this line before
    const marks = [this.drops.length, this.texts.length];
    let p = i + 1;
    for (; p < end; p++) {
      const c = t[p];
      if (c === q) { if (twice && t[p + 1] === q) { p++; continue; } return p; }
      if (code && c === code[0][0] && t.startsWith(code[0], p)) { const z = this.code(p + code[0].length, many ? end : this.lineEnd(p), L, code[1]); if (z >= 0) { p = z; continue; } }
      if (c === esc) { p++; continue; }
      if (c === '\n' && !many) break;
    }
    if (many && (p >= t.length || p >= i + FAR)) this.dead.add(q); this[q] = many ? this.lineEnd(i) : p;
    this.drops.length = marks[0]; this.texts.length = marks[1]; return -1;
  }
  /** The text after <<NAME: from the next line to the line that is NAME. */
  hereText(from, tag, owner, L) {
    const { t } = this; if (this.misses > 50) return from;
    for (let s = from; s < t.length;) {
      const e = this.lineEnd(s), l = t.slice(s, Math.min(e, s + 300)).trim();
      if (l === tag || (L.hereEnds && l.startsWith(tag) && !/\w/.test(l[tag.length]))) {
        if (L.note) for (let p = from; p < s; p = this.lineEnd(p) + 1) { const m = this.at(NOTE, p); if (m) this.drop(p, p + m[0].length); }
        this.text(from, s, owner); return L.hereEnds ? s + t.slice(s, e).indexOf(tag) + tag.length : e;
      }
      s = e + 1;
    }
    this.misses++; return from;
  }
  /** Reads code from i on; with close, up to where that bracket closes (-1 when it does not). */
  code(i, end, L, close = '') {
    const { t } = this, { hot, line, block, special, here } = L, opener = PAIR[close]; let depth = 0, open = 0, fresh = i === 0 || t[i - 1] === '\n', waiting = null; this.deep++;
    for (; i < end; i++) {
      const k = t.charCodeAt(i); if (k > 127 || !hot[k]) { if (k !== 32 && k !== 9) fresh = false; continue; }
      const c = t[i];
      if (c === '\n') { fresh = true; if (waiting) { let p = i + 1; for (const [tag, at] of waiting) p = this.hereText(p, tag, at, L); waiting = null; i = p > i + 1 ? p - 1 : i; } continue; }
      const was = fresh, before = i ? t[i - 1] : '\n'; fresh = false;
      if (special) { const z = special.call(this, i, was, open, end, L); if (z > i) { i = z - 1; fresh = t[i] === '\n'; continue; } }
      let z = 0;
      for (const [o, e, inner] of block) if (t.startsWith(o, i)) { z = this.blockEnd(i, o, e, inner); if (z) break; }
      if (z) { this.drop(i, z); i = z - 1; fresh = was; continue; }
      if (line.length && this.lineRemark(i, was, before, L)) { let e = this.lineEnd(i); if (L === STYLE.c) while (e < t.length && t[e - 1] === '\\') e = this.lineEnd(e + 1); this.drop(i, Math.min(e, end)); i = e - 1; continue; }
      if (c === L.skip) { if (t[i + 1] !== '\n') i++; continue; }
      if (c === '<' && here && t[i + 1] === '<' && !(L.hereNot && (t[i + 2] === '<' || before === '<'))) { const m = this.at(here, i); if (m) { (waiting ??= []).push([m[1] ?? m[2] ?? m[3], i]); i += m[0].length - 1; continue; } }
      const three = L.long?.find((s) => t.startsWith(s, i));
      if (three) { let e = i + 3; while (e < end && !t.startsWith(three, e)) e += t[e] === '\\' ? 2 : 1; if (e < end) { while (t[e + 3] === three[0]) e++; if (this.shellTexts) for (let p = this.lineEnd(i) + 1; p < e; p = this.lineEnd(p) + 1) { const m = this.at(NOTE, p); if (m) this.drop(p, p + m[0].length); } this.text(i + 3, e, i); i = e + 2; continue; } }
      if (c === '/' && L.pattern && t[i + 1] !== '>' && before !== '<' && BEFORE_PATTERN.test(t.slice(Math.max(this.lineStart(i), i - 40), i) || '\n')) { const e = this.patternEnd(i); if (e) { this.text(i + 1, e, i); i = e; } continue; }
      const f = L.quotes[c];
      if (f !== undefined && (!f.includes('w') || !/\w/.test(before) || /(?:^|\W)(?:[a-zA-Z]{1,2}8?|return|case|typeof|in|of|else|print|echo|and|or|not|new|when|then)$/.test(t.slice(Math.max(0, i - 8), i))) && (!f.includes('v') || was || /(?:[:\-,?]\s+|[[{(,=!]\s*|\s&\S+\s+|\s!\S*\s+)$/.test(t.slice(Math.max(0, i - 60), i)))) {
        const e = this.quoted(i, end, L); if (e >= 0) { this.text(i + 1, e, i); i = e; } continue;
      }
      if (close) { if (c === opener) depth++; else if (c === close && depth-- === 0) { this.deep--; return i; } }
      if (L.count) { if (c === '(' || c === '[' || c === '{') open++; else if (open && (c === ')' || c === ']' || c === '}')) open--; }
    }
    this.deep--; return close ? -1 : end;
  }
  lineRemark(i, fresh, before, L) {
    const { t } = this;
    for (const [m, where] of L.line) {
      if (t[i].toLowerCase() !== m[0] || (m.length > 1 && t.slice(i, i + m.length).toLowerCase() !== m)) continue;
      if (where === 'first' ? !fresh : where === 'edge' ? before !== '\n' : where === 'word' ? !fresh && !/[\s;]/.test(before) && !(L !== STYLE.sh && L !== STYLE.yaml && L !== STYLE.script && /[{}(),|]/.test(before)) : m === '//' ? before === ':' || before === '\\' : m === '#' && (before === '$' || before === '\\' || before === '?')) continue;
      if ((L.not && this.at(L.not, i)) || (m === '#' && fresh && t[i + 1] === '!')) continue; // "#!" names the program that reads what follows
      if (m === '#' && this.kept?.(i)) continue;
      if (m === '//' && this.jsx && !fresh) { const e = this.lineEnd(i); if (/<\/[A-Za-z]?/.test(t.slice(i, e)) && /<[A-Za-z][^<>]*>[^<>{}]*$/.test(t.slice(Math.max(this.lineStart(i), i - 300), i))) continue; } // the text of a page, written in the code
      return true;
    }
    return false;
  }
  /** The / that closes a pattern on the same line, or nothing. */
  patternEnd(i) {
    const { t } = this;
    for (let p = i + 1, set = false; p < t.length && t[p] !== '\n'; p++) { const c = t[p]; if (c === '\\') p++; else if (c === '[') set = true; else if (c === ']') set = false; else if (c === '/' && !set) return p; }
    return 0;
  }
  /** From a sign up to its partner, brackets of the same kind counted. */
  upTo(i, end) {
    const { t } = this, o = t[i], c = { '(': ')', '[': ']', '{': '}', '<': '>' }[o] ?? o;
    for (let p = i + 1, n = 0; p < Math.min(end, i + 4000); p++) { if (t[p] === '\\') p++; else if (t[p] === c && n-- === 0) return p; else if (c !== o && t[p] === o) n++; }
    return -1;
  }
}

// ------------------------------------------------------- what is special where
function inC(i, fresh) {
  const { t } = this;
  if (t[i] === '#') {
    if (!fresh || this.dead.has('#if') || !this.at(/#[ \t]*if[ \t]+(?:0|false)\b/y, i)) return 0;
    let n = 0; // switched off: up to its #endif, or to the part that counts instead
    for (let s = i; s < t.length; s = this.lineEnd(s) + 1) { const m = this.at(/[ \t]*#[ \t]*(if|ifdef|ifndef|elif|else|endif)\b/y, s); if (!m) continue; if (m[1].startsWith('if')) n++; else if (m[1] === 'endif' ? !--n : n === 1) return this.drop(i, s); }
    this.dead.add('#if'); return 0;
  }
  if (t[i] !== 'R' || t[i + 1] !== '"' || /[A-Za-z_\d]/.test(t[i - 1] ?? ' ') && !/(?:^|\W)(?:u8|[uUL])$/.test(t.slice(Math.max(0, i - 3), i))) return 0;
  const m = this.at(/R"([^\s()\\]{0,16})\(/y, i); if (!m) return 0;
  const e = t.indexOf(`)${m[1]}"`, i); if (e < 0) return 0; this.text(i + m[0].length, e, i); return e + m[1].length + 2;
}
inC.on = '#R';
function inCs(i) {
  const m = this.at(/(?:@\$?|\$@)"/y, i); if (!m) return 0;
  const { t } = this; let e = i + m[0].length; while (e < t.length && (t[e] !== '"' || t[e + 1] === '"')) e += t[e] === '"' ? 2 : 1;
  if (e >= t.length) return 0; this.text(i + m[0].length, e, i); return e + 1;
}
inCs.on = '@$';
function inRust(i) {
  const { t } = this;
  if (t[i] === "'") { const m = this.at(/'(?:\\(?:u\{[^}]*\}|x..|.)|[^\\'\n])'/y, i); if (!m) return i + 1; this.text(i + 1, i + m[0].length - 1, i); return i + m[0].length; } // else it names a lifetime
  if (/\w/.test(t[i - 1] ?? ' ') && t[i - 1] !== 'b') return 0;
  const m = this.at(/r(#*)"/y, i); if (!m) return 0; const e = t.indexOf(`"${m[1]}`, i + m[0].length); if (e < 0) return 0; this.text(i + m[0].length, e, i); return e + 1 + m[1].length;
}
inRust.on = "'r";
function inSwift(i) { const m = this.at(/(#+)("""|")/y, i); if (!m) return 0; const e = this.t.indexOf(m[2] + m[1], i + m[0].length); if (e < 0) return 0; this.text(i + m[0].length, e, i); return e + m[0].length; }
inSwift.on = '#';
function inPython(i, fresh, open, end) {
  const { t } = this, c = t[i], glued = /\w/.test(t[i - 1] ?? ' ');
  if (c === "'" || c === '"') { if (glued && !/(?:^|\W)(?:return|in|not|and|or|if|else|is|print|yield|assert|raise)$/.test(t.slice(Math.max(0, i - 8), i))) return i + 1; } else if (glued || !/["']/.test(t.slice(i + 1, i + 3))) return 0;
  const m = this.at(/([rbfu]{0,2})("""|'''|"|')/iy, i); if (!m) return 0;
  const from = i + m[0].length, q = m[2]; if (this[q] > i) return from; // looked for before
  let e = from; const holds = /f/i.test(m[1]);
  while (e < end && !t.startsWith(q, e) && (q.length === 3 || t[e] !== '\n')) { if (holds && t[e] === '{' && t[e + 1] !== '{') { const z = valueIn(t, e, end); if (z > 0) { e = z + 1; continue; } } e += t[e] === '\\' || (holds && t[e] === '{') ? 2 : 1; }
  if (e >= end || !t.startsWith(q, e)) { this[q] = e; return from; }
  // A text on a line of its own is a description. Inside brackets, or after a line that goes on, it is a value.
  if (fresh && !open && !/f/i.test(m[1]) && !/\\\s*\n[ \t]*$/.test(t.slice(Math.max(0, this.lineStart(i) - 4), i)) && (q.length === 3 || /^[ \t]*(?:#[^\n]*)?(?:\n|$)/.test(t.slice(e + 1, e + 200)))) return this.drop(i, e + q.length);
  this.text(from, e, i); return e + q.length;
}
/** The } of a value in an f-string. The value may hold the same quotes. */
function valueIn(t, i, end) { for (let p = i + 1, d = 0; p < end && t[p] !== '\n' && p < i + 2000; p++) { const c = t[p]; if (c === '"' || c === "'") { const z = t.indexOf(c, p + 1), l = t.indexOf('\n', p); if (z < 0 || (l >= 0 && z > l)) return -1; p = z; } else if (c === '{') d++; else if (c === '}' && d-- === 0) return p; } return -1; }
inPython.on = `"'rbfuRBFU`;
function inGraphql(i, fresh, open) { if (!this.t.startsWith('"""', i)) return 0; const e = this.t.indexOf('"""', i + 3); if (e < 0) return 0; if (fresh) return this.drop(i, e + 3); this.text(i + 3, e, i); return e + 3; }
inGraphql.on = '"';
function inRuby(i, fresh, open, end) {
  const { t } = this;
  if (t[i] === '=') { if (!fresh || t[i - 1] === ' ' || !t.startsWith('=begin', i)) return 0; const e = t.indexOf('\n=end', i); return this.drop(i, e < 0 ? t.length : this.lineEnd(e + 1)); }
  if (t[i] === '_') return fresh && this.at(/__END__[ \t]*(?:\n|$)/y, i) ? this.drop(i, t.length) : 0;
  const m = !/[\w)\]}"'`]/.test(t[i - 1] ?? ' ') && this.at(/%([qQwWiIxr]?)([({[<|!/])/y, i); if (!m) return 0;
  const from = i + m[0].length - 1, e = this.upTo(from, end); if (e < 0) return 0; this.text(from + 1, e, i); return e + 1;
}
inRuby.on = '=_%';
function inPerl(i, fresh, open, end) {
  const { t } = this;
  if (t[i] === '=') { if (!fresh || (i && t[i - 1] !== '\n') || !this.at(/=[a-zA-Z]\w*/y, i)) return 0; const e = t.indexOf('\n=cut', i); return this.drop(i, e < 0 ? t.length : this.lineEnd(e + 1)); }
  if (t[i] === '_') return fresh && this.at(/__(?:END|DATA)__[ \t]*(?:\n|$)/y, i) ? this.drop(i, t.length) : 0;
  const m = !/[\w$@%&>{-]/.test(t[i - 1] ?? ' ') && this.at(/(q[qwrx]?|m|s|tr|y)([ \t]*)([^\w\s,;=)>}\]])/y, i); if (!m || (m[2] && m[3] === '#')) return 0;
  const from = i + m[0].length - 1; let e = this.upTo(from, end); if (e < 0) return 0; this.text(from + 1, e, i);
  if (/^(?:s|tr|y)$/.test(m[1])) { let two = e; if (/[({[<]/.test(m[3])) { while (/\s/.test(t[two + 1] ?? '')) two++; two++; } const z = this.upTo(two, end); if (z < 0) return e + 1; this.text(two + 1, z, i); e = z; }
  return e + 1;
}
inPerl.on = '=_qmsty';
function inLua(i) {
  const { t } = this, m = this.at(/(--)?\[(=*)\[/y, i); if (!m) return 0; const e = t.indexOf(`]${m[2]}]`, i); if (e < 0) return 0; const to = e + m[2].length + 2;
  if (m[1]) return this.drop(i, to); if (/[\w)\]]/.test(t[i - 1] ?? ' ')) return 0; this.text(i + m[0].length, e, i); return to;
}
inLua.on = '-[';
function inNix(i) {
  const { t } = this; if (t[i] !== "'" || t[i + 1] !== "'" || /\w/.test(t[i - 1] ?? ' ')) return 0;
  for (let e = i + 2; e < t.length; e++) if (t[e] === "'" && t[e + 1] === "'") { if (/['$\\]/.test(t[e + 2] ?? ' ')) { e += 2; continue; } this.text(i + 2, e, i); return e + 2; } return 0;
}
inNix.on = "'";
function inCmake(i) { const m = this.at(/#\[(=*)\[/y, i); if (!m) return 0; const e = this.t.indexOf(`]${m[1]}]`, i); return e < 0 ? 0 : this.drop(i, e + m[1].length + 2); }
inCmake.on = '#';
function inPowershell(i) { const m = this.at(/@(["'])[ \t]*\n/y, i); if (!m) return 0; const e = this.t.indexOf(`\n${m[1]}@`, i + 2); if (e < 0) return 0; this.text(i + m[0].length, e, i); return e + 3; }
inPowershell.on = '@';
function inSql(i, fresh, open, end) {
  const { t } = this;
  if (t[i] === '/') { const m = this.at(/\/\*(?:!\d*|\+)/y, i); if (!m || (m[0].endsWith('+'))) return 0; const e = t.indexOf('*/', i); if (e < 0) return 0; this.drop(i, i + m[0].length); this.code(i + m[0].length, e, STYLE.sql); this.drop(e, e + 2); return e + 2; } // the server runs what stands in /*! */
  if (t[i] === '#') return fresh && /[\s#*=-]/.test(t[i + 1] ?? ' ') ? this.drop(i, this.lineEnd(i)) : 0; // in MySQL; SQL Server has tables called #name
  if (t[i] !== "'") return fresh && this.at(/rem(?:ark)?[ \t]/iy, i) ? this.drop(i, this.lineEnd(i)) : 0;
  if (this.dead.has("'")) return 0;
  for (let e = i + 1; e < Math.min(end, i + FAR); e++) { if (t[e] === '\\' && t[e + 1] === "'" && !/[\s,;)]/.test(t[e + 2] ?? ' ')) { e++; continue; } if (t[e] === "'") { if (t[e + 1] === "'") { e++; continue; } this.text(i + 1, e, i); return e + 1; } }
  this.dead.add("'"); return 0;
}
inSql.on = "/#'r";
function inBatch(i, fresh) { return this.at(/[&(|][ \t]*rem[ \t]/iy, i) ? this.drop(i + 1, this.lineEnd(i)) : 0; }
inBatch.on = '&(|';
function inCobol(i, fresh) { return i - this.lineStart(i) === 6 && /^[\d ]{6}$/.test(this.t.slice(i - 6, i)) ? this.drop(i, this.lineEnd(i)) : 0; }
inCobol.on = '*/';
// Block text in YAML (| and >) is mostly a script. It is read as one, up to the line that is less deep.
function inYaml(i, fresh) {
  const { t } = this;
  if (t[i] === '{') {
    const m = this.at(/\{\{-?\s*\/\*|\{#/y, i);
    if (m) { const e = t.indexOf(m[0] === '{#' ? '#}' : '}}', i); return e < 0 ? 0 : this.drop(i, e + 2); }
    const o = t.slice(i, i + 2); if (o !== '{{' && o !== '{%') return 0; const e = t.indexOf(o === '{{' ? '}}' : '%}', i); if (e < 0 || e > i + 2000) return 0; this.text(i + 2, e, i); return e + 2;
  }
  if (!this.at(/[|>][+\-\d]{0,2}[ \t]*(?:#[^\n]*)?(?:\n|$)/y, i)) return 0;
  const s = this.lineStart(i), head = t.slice(s, i); if (!/[:\-?]\s+(?:[&!]\S*\s+)*$/.test(head)) return 0;
  const own = /^ */.exec(head)[0].length, from = this.lineEnd(i) + 1; let e = from;
  while (e < t.length) { const z = this.lineEnd(e), l = t.slice(e, Math.min(z, e + 400)); if (l.trim() && /^ */.exec(l)[0].length <= own) break; e = z + 1; }
  this.scalars.push(from, e, t[i] === '>' ? 1 : 2);
  this.code(from, Math.min(e, t.length), STYLE.script); return Math.min(e, t.length);
}
inYaml.on = '{|>';

// Which signs are worth a look, for each kind; everything else is passed over.
for (const L of Object.values(STYLE)) {
  L.block ??= []; L.quotes ??= {}; const hot = L.hot = new Uint8Array(128), on = (s) => { for (const c of s) { const k = c.toLowerCase().charCodeAt(0); hot[k] = 1; hot[c.toUpperCase().charCodeAt(0)] = 1; } };
  on('\n()[]{}'); on(Object.keys(L.quotes).join('')); for (const [m] of [...L.line, ...L.block]) on(m[0]); if (L.skip) on(L.skip); if (L.here) on('<'); if (L.pattern) on('/'); for (const m of L.long ?? []) on(m[0]); if (L.special) on(L.special.on);
}

// ---------------------------------------------------------- pages and markup
const SERVER = { php: 'php', erb: 'rb', cs: 'cs', java: 'java', vbs: 'vbs', js: 'js' };
function readPage(r, i, server, notes) {
  const { t } = r, n = t.length;
  const remark = (open, close, keep) => { if (!t.startsWith(open, i) || (keep && r.at(keep, i))) return false; const e = r.blockEnd(i, open, close); if (!e) return false; r.drop(i, e); i = e; return true; };
  const inside = (at, open, close) => { const e = t.indexOf(close, at), to = e < 0 ? n : e; r.code(at + open, to, STYLE[SERVER[server] ?? 'js']); return Math.min(to + 2, n); };
  while (i < n) {
    const c = t[i];
    if (c !== '<') { if ((c === '@' || c === '{') && notes.some(([o, e]) => remark(o, e))) continue; i++; continue; }
    if (remark('<!--', '-->', /<!--#/y) || remark('<%--', '--%>') || ((server === 'erb' || server === 'js') && remark('<%#', '%>'))) continue;
    if (t.startsWith('<![CDATA[', i)) { const e = t.indexOf(']]>', i); i = e < 0 ? i + 9 : r.text(i + 9, e, i) + 3; continue; }
    if (t[i + 1] === '%') { i = inside(i, 2, '%>'); continue; }
    if (t[i + 1] === '?') { if (server === 'php' && !r.at(/<\?xml\b/iy, i)) { i = inside(i, t.startsWith('<?php', i) ? 5 : 2, '?>'); } else i += 2; continue; }
    const m = r.at(/<\/?([A-Za-z][\w:.-]*)/y, i); if (!m) { i++; continue; }
    // A tag, with its values in quotes. A > in one of them does not end it.
    let p = i + m[0].length, curly = 0; const far = Math.min(n, i + FAR);
    for (; p < far; p++) {
      const d = t[p];
      if (d === '"' || d === "'") { if (/[\w"']/.test(t[p - 1])) continue; let e = p + 1; while (e < far && t[e] !== d) { if (t[e] === '<' && (t[e + 1] === '%' || t[e + 1] === '?')) { const z = t.indexOf(t[e + 1] + '>', e); if (z > 0) { e = z + 2; continue; } } e++; } if (e < far) { r.text(p + 1, e, p); p = e; } }
      else if (d === '<' && (t[p + 1] === '%' || t[p + 1] === '?')) { const z = t.indexOf(t[p + 1] + '>', p); if (z < 0) break; r.text(p + 2, z, p); p = z + 1; }
      else if (d === '{') curly++; else if (d === '}') curly = Math.max(0, curly - 1); else if (d === '>' && !curly && t[p - 1] !== '=') break; else if (d === '<' && !curly) { p--; break; }
    }
    if (p >= far) { i++; continue; }
    i = p + 1; const name = m[1].toLowerCase();
    if (notes.markup || m[0][1] === '/' || t[p - 1] === '/' || (name !== 'script' && name !== 'style')) continue;
    const end = new RegExp(`</${name}\\b`, 'ig'); end.lastIndex = i; const e = end.exec(t)?.index ?? n;
    const hide = r.at(/\s*<!--[^\n]*/y, i); if (hide && name === 'script') { r.drop(i + hide[0].indexOf('<!--'), i + hide[0].length); i += hide[0].length; } // old pages hid a script this way; it runs all the same
    r.code(i, e, name === 'script' ? STYLE.js : /\blang\s*=\s*["']?(?:s[ac]ss|less|stylus)/i.test(t.slice(p - 200 < 0 ? 0 : p - 200, p)) ? STYLE.sol : STYLE.css); i = e;
  }
}
// Remarks of the languages that fill in a page.
const notesOf = (file) => (/\.(?:cshtml|razor)$/.test(file) ? [['@*', '*@']] : /\.(?:hbs|handlebars|mustache)$/.test(file) ? [['{{!--', '--}}'], ['{{!', '}}']] : [['{{--', '--}}'], ['{#', '#}'], ['{% comment %}', '{% endcomment %}']]);

const keepIn = (file, text) => {
  if (/(?:^|\/)(?:sudoers$|sudoers\.d\/)/.test(file)) return /#(?:include(?:dir)?[ \t]+\S|\d+\b)/y;
  if (/(?:^|\/)asterisk\//.test(file) || /^\[[^\]\n]+\]\([^)\n]*\)/m.test(text)) return /#(?:include|exec)[ \t]+\S/y;
  return /# CONFIG_\w+ is not set/y; // how "off" is written in the settings of a kernel
};
export function readText(text, kind, name = '') {
  const r = new Reader(text, name), file = innerName(simple(name)), L = styleOf(kind, name, text);
  if (kind === 'xml') readPage(r, 0, '', Object.assign([], { markup: true }));
  else if (kind === 'html' || (kind === 'php' && (text.includes('<?') || /^\s*</.test(text) || /\.(?:blade\.php|phtml)$/.test(file))) || (kind === 'rb' && /\.erb$/.test(simple(name)))) readPage(r, 0, kind === 'php' ? 'php' : kind === 'rb' || /\.erb$/.test(simple(name)) ? 'erb' : /\.jsp[fx]?$/.test(file) ? 'java' : /\.(?:cshtml|as[cp]x|master|as[amh]x)$/.test(file) ? 'cs' : /\.(?:asp|hta)$/.test(file) ? 'vbs' : 'js', notesOf(file));
  else if (L) {
    r.jsx = kind === 'js' && /\.[jt]sx?$/.test(file); r.shellTexts = /(?:^|\/)jenkinsfile[^/]*$|\.(?:groovy|jenkins)$/.test(file); // steps of a Jenkinsfile are shell scripts in long quotes
    if (kind === 'conf') { const keep = keepIn(file, text); r.kept = (i) => (i === 0 || text[i - 1] === '\n') && !!r.at(keep, i); }
    r.code(/^\ufeff?#(?:!|cloud-config\b)[^\n]*/.exec(text)?.[0].length ?? 0, text.length, L); // the first line may say what the file is; that is no remark
  }
  return build(text, r);
}
// Remarks are taken out and texts are covered in the same letters, so a place in one is the same place in the other.
function build(t, r) {
  const { drops, texts } = r; let clean = '', bare = '', at = 0;
  const cover = []; for (let i = 0; i < texts.length; i += 3) if (texts[i + 1] > texts[i]) cover.push([texts[i], texts[i + 1], texts[i + 2]]); cover.sort((a, b) => a[0] - b[0] || b[1] - a[1]);
  let c = 0, hidden = 0;
  const take = (to) => {
    clean += t.slice(at, to);
    for (let p = at; p < to;) {
      while (c < cover.length && cover[c][0] <= p) hidden = Math.max(hidden, cover[c++][1]);
      const next = Math.min(to, p < hidden ? hidden : c < cover.length ? cover[c][0] : to), piece = t.slice(p, next); bare += p < hidden ? piece.replace(/[^\n]/g, '_') : piece; p = next;
    }
    at = to;
  };
  for (let i = 0; i < drops.length; i += 2) { if (drops[i] < at) { if (drops[i + 1] <= at) continue; } else take(drops[i]); let n = 0; for (let p = t.indexOf('\n', at); p >= 0 && p < drops[i + 1]; p = t.indexOf('\n', p + 1)) n++; clean += '\n'.repeat(n); bare += '\n'.repeat(n); at = drops[i + 1]; }
  take(t.length);
  return { clean, bare, texts: cover, scalars: r.scalars, drops };
}
