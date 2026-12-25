// The reader every named tool shares. Each tool brings its own checks; this file
// applies them to text and returns findings. It opens nothing, starts nothing
// and has no network: like the code reader, it is handed text.
//
// A check says what a flaw looks like and what makes the same thing safe:
//   cls, severity, detail, fix   what is reported; confidence 'high' when nothing else can explain it
//   in: ['yaml'] or ['*']        kinds of file (see kinds.mjs); prose and logs only when named here or by `file`
//   file: /re/                   which paths
//   re: /re/                     the statement it starts on: one line, plus the lines that finish it
//   need, not: /re/              must also match, must not match, the same statement
//   near: { before, after, has, lacks }   lines around it
//   block: { has, lacks }        what is inside the block it opens: braces, indentation, [section], tag, build stage,
//                                switch interface (or the rest of it, from a line inside), the function under a
//                                decorator, the value behind a <key>
//   fileHas, fileLacks: /re/     the rest of the file, without comments
import { kindOf, kindsIn } from './kinds.mjs';
import { readText } from './text.mjs';
export { kindOf };

// -------------------------------------------------------------- statements
const MAX_TEXT = 4000, LONG = 60;
// Of an endless line only the start is read, and only where people write such lines: a script with an encoded command, a setting with a key. Packed web code is left out.
const ENDLESS = new Set(['bat', 'ps', 'sh', 'vbs', 'xml', 'reg', 'conf', 'yaml', 'docker', 'sql', 'text']);
// A line that ends like this goes on; so does one whose next line starts like that.
const slash = /(?<!\\)(?:\\\\)*\\\s*$/, script = /(?:(?<!\\)(?:\\\\)*\\|\|\|?|&&)\s*$/, sign = /(?:[^=!<>]=|=>|[^+]\+|&&|\|\||\?\?|\s\?|[^\s:]\s*:|[^.]\.)\s*$/, plain = /(?:[^=!<>]=|[^+]\+|&&|\|\|)\s*$/;
const lead = /^\s*(?:\?\.|\.{1,2}[\w`]|::\w|&&|\|\||\?\?|[?:]\s|\+\s|->\w)/;
const MORE = {
  js: [sign, lead], java: [sign, lead], cs: [sign, lead], swift: [sign, lead], dart: [sign, lead], sol: [sign, lead], c: [/(?:\\|[^=!<>]=|[^+]\+|&&|\|\||\s\?)\s*$/, lead], go: [/(?:[^=!<>]=|[^+]\+|&&|\|\||[^.]\.)\s*$/], rs: [plain, lead], php: [/(?:[^=!<>]=|=>|[^.]\.|[^+]\+|&&|\|\||\s\?)\s*$/, lead], html: [/(?:[^=!<>]=|=>|[^+]\+|&&|\|\|)\s*$/, lead],
  py: [slash], rb: [/(?:\\|&&|\|\||[^=!<>]=|[^.]\.)\s*$/, /^\s*&?\.\w/], pl: [/(?:[^.]\.|&&|\|\||[^=!<>]=)\s*$/, /^\s*(?:->|\.\s)/], lua: [/(?:\.\.|[^=~<>]=)\s*$/], r: [/(?:\|>|%>%|\+|<-)\s*$/], sh: [script], docker: [slash], make: [slash], conf: [slash], reg: [slash], text: [slash],
  ps: [/(?:`|\||,|[^=]=|\s\+|\s-(?:and|or))\s*$/i, /^\s*\|\s/], bat: [/\^\s*$/], vbs: [/\s_\s*$/], abap: [/[^.\s]\s*$/], jcl: [/,\s*(?:\s[\w ]*)?$/], rexx: [/,\s*$/],
};
const OPENS_BODY = /(?:=>|\)|\bdo|\bthen)\s*\{\s*$/, NEW_OBJECT = /\bnew\s[\w.<>[\], ]*\([^()]*\)\s*\{\s*$/, LABEL = /^\s*(?:case\b|default\s*:)/, WINDOWS_PATH = /[=:]\s*[A-Za-z]:\\\S*\\\s*$/;
const SQL_VERB = /^\s*(?:create|alter|grant|revoke|insert|update|delete|select|exec(?:ute)?|merge|drop|set|deny|begin|with|backup|restore|bulk|copy|call|do|truncate|declare)\b/i;
// What starts the next statement where no semicolon stands between two of them.
const SQL_NEXT = /^\s*(?:go\s*(?:\d+\s*)?$|delimiter\b|\/\s*$|create\b|grant\b|revoke\b|deny\b|insert\s+(?:into|dbo)\b|exec(?:ute)?\b|declare\b|use\b|print\b|truncate\b|commit\b|rollback\b|delete\s+from\b|update\s+(?!set\b)[\w.[\]"`]+\s*(?:set\b|$)|if\b|while\b|backup\b|restore\b|bulk\b|drop\s+(?:table|view|proc|procedure|function|trigger|user|login|role|database|schema|index)\b|alter\s+(?:table|view|proc|procedure|function|trigger|user|login|role|database|schema|server|authorization)\b)/i;
const COBOL_VERB = /^[\d ]{0,6}\s*(?:accept|add|call|close|compute|delete|display|divide|else|end-[\w-]+|evaluate|exec|exit|go|goback|if|initialize|inspect|merge|move|multiply|open|perform|read|release|return|rewrite|search|set|sort|start|stop|string|subtract|unstring|when|write)\b/i;

// Walks the brackets of one more line. Outermost ( [ and @{ keep a statement open.
function walk(stack, s) {
  for (let i = 0; i < s.length && i < MAX_TEXT; i++) {
    const c = s[i];
    if (c === '(' || c === '[' || c === '{') stack.push(c === '{' && s[i - 1] !== '@' ? '{' : '(');
    else if (c === ')' || c === ']' || c === '}') stack.pop();
  }
  return stack.includes('(');
}
/** The line on which the tag that opens last on line i ends, or i. Braces hold code, and => ends nothing. */
function tagEnd(bare, i, kind) {
  const l = bare[i]; let lt = l.lastIndexOf('<'); if (lt < 0 || l.length > MAX_TEXT) return i;
  const open = kind === 'xml' || kind === 'html' ? /<[A-Za-z!?/][^<>]*$/ : /(?:^|[\s(,{>?:&|])<[A-Za-z][\w.:-]*(?:\s[^<>]*)?$/; if (!open.test(l.replace(/=>/g, '=_')) || /[\w)\]]</.test(l.slice(lt - 1, lt + 1))) return i;
  for (let j = i, p = lt, curly = 0; j < bare.length && j - i < LONG; j++, p = 0) for (const s = bare[j]; p < s.length; p++) {
    if (s[p] === '{') curly++; else if (s[p] === '}') curly--; else if (s[p] === '>' && curly <= 0 && s[p - 1] !== '=') return j; else if (s[p] === '<' && curly <= 0 && (j > i || p > lt)) return /<!/.test(l) ? i : Math.max(i, j - 1);
  }
  return i;
}
/** The line on which the last { of line i closes, or -1. */
function bodyEnd(bare, i, n) { for (let k = i, p = bare[i].lastIndexOf('{'), d = 0; k < n; k++, p = 0) for (const s = bare[k]; p < s.length; p++) { if (s[p] === '{') d++; else if (s[p] === '}' && --d === 0) return k; } return -1; }
// Takes the quotes off a line that itself stands in a longer text.
const unquoted = (s) => s.replace(/"(?:[^"\\]|\\.)*"|'[^']*'/g, (m) => '_'.repeat(m.length));
function statementsOf(view, window) {
  const { lines, bare, kind, since, gone, folds, inner } = view, [more, next] = view.backtick ? [/`\s*$/] : MORE[kind] ?? [], n = lines.length;
  return lines.map((first, i) => {
    let text = first.slice(0, MAX_TEXT), j = i, end0 = -1; // end0: where its first part ends, when a body stands in between
    if (first.trim() && first.length <= MAX_TEXT) {
      const inside = i > 0 && since[i - 1] >= 0, look = inside ? (k) => unquoted(lines[k].slice(0, MAX_TEXT)) : (k) => bare[k], stack = [], tag = view.tags ? tagEnd(bare, i, kind) : i;
      const sql = kind === 'sql' && SQL_VERB.test(first), cte = sql && /^\s*with\b/i.test(first), cobol = kind === 'cobol' && COBOL_VERB.test(first), exec = cobol && /\bexec\s/i.test(first), setting = view.ini && /^\s*[\w.-]+\s*=/.test(first);
      let open = kind !== 'xml' && walk(stack, look(i)), passed = 0; // passed: remarks and bodies that do not count
      while (j + 1 < n && text.length < MAX_TEXT) {
        let k = j + 1; while (k < n && gone[k]) k++; // remarks between two parts of a statement
        if (k >= n) break;
        const end = look(j), then = look(k), some = then.trim() !== ''; let on = false;
        if (k - i <= LONG) {
          if (j < tag || since[j] >= i) on = true;
          else if (inside) on = some && script.test(lines[j].slice(-300));
          else if (kind === 'sql') on = sql && !/;\s*$/.test(end) && (stack.includes('(') || (some && (!SQL_NEXT.test(then) || (cte && !/^\s*(?:go|create)\b/i.test(then)) || /(?:,|\b(?:as|on|to|set|for|then)|=)\s*$/i.test(end))));
          else if (cobol) on = some && (exec ? !/\bend-exec\b/i.test(end) : !/\.\s*(?:\d{1,8}\s*)?$/.test(end) && !COBOL_VERB.test(then));
          else if (kind === 'yaml') on = folds[k] === 1 || (folds[k] === 2 && script.test(end));
          else if (kind === 'jcl') on = /^\/\/\s/.test(then) && more.test(end);
          else if (setting) on = some && ((slash.test(end) && !WINDOWS_PATH.test(end)) || indent(then) > indent(first));
          else if (view.toSemicolon) on = some && !/[;{}]\s*$/.test(end);
          else if (more?.test(end)) on = some && !LABEL.test(end) && !(kind === 'conf' && WINDOWS_PATH.test(end));
          else if (inner && !inner[i]) on = some && /,\s*$/.test(end);
          if (!on && next && !inside) on = next.test(then) && !/[;{},]\s*$/.test(end);
        }
        if (!on && !(open && k - i - passed <= window)) break;
        if (!on && OPENS_BODY.test(end) && !NEW_OBJECT.test(end)) { // the body of a function in a call is left out; the call goes on after it
          const e = inside ? -1 : bodyEnd(bare, j, Math.min(n, j + 400)); if (e < 0) break;
          if (end0 < 0) end0 = j; passed += e - j - 1; stack.length = 0; for (let p = i; p < j; p++) walk(stack, look(p)); walk(stack, end.slice(0, end.lastIndexOf('{'))); open = walk(stack, look(e).slice(look(e).indexOf('}') + 1)); text += '\n' + lines[e].slice(0, MAX_TEXT); j = e; if (open) continue; break;
        }
        for (let p = j + 1; p <= k; p++) text += '\n' + lines[p].slice(0, MAX_TEXT);
        passed += k - j - 1; j = k; if (open || sql) open = walk(stack, look(k));
      }
    }
    return { at: i, end: end0 < 0 ? j : end0, last: j, first, text: text.slice(0, MAX_TEXT) };
  }).filter(({ first }) => first.trim() && (ENDLESS.has(kind) || first.length <= MAX_TEXT)); // nothing starts on an empty line
}

// ------------------------------------------------------------------ blocks
// Depth of a line; a tab goes to the next eighth column.
function indent(s) { let n = 0; for (let i = 0; i < s.length; i++) { if (s[i] === ' ') n++; else if (s[i] === '\t') n += 8 - (n % 8); else break; } return n; }
const SECTION = /^\s*\[\[?\s*([^\]]+?)\s*\]\]?(?:\([^)\n]*\))?\s*$/, FAR = 3000;
const RUBY_OPENS = /^\s*(?:def|class|module|if|unless|case|while|until|for|begin)\b|\bdo(?:\s*\|[^|]*\|)?\s*$/;
const EMPTY = /^(?:area|base|br|col|embed|hr|img|input|link|meta|param|source|track|wbr)$/i; // tags that never close
const HEAD_GOES_ON = /^\s*(?:where|throws|extends|implements|requires|noexcept|override)\b/; // between the head of a function and its {
const HEAD = /^(?:interface|router|line|vlan|class-map|policy-map|ip access-list|ipv6 access-list|route-map|crypto|aaa|vrf|control-plane|telemetry|username|snmp-server|ntp|logging|ip|banner|exit|end)\b/i;
const SHELF = new Set(['conf', 'text', 'doc', 'data', 'reg']); // kinds that have [sections]
function blockFrom(view, st, at) {
  const { lines, bare, kind, since } = view, n = Math.min(lines.length, st.at + FAR), take = (end) => lines.slice(st.at, end).join('\n').slice(0, 100000), blank = (i) => !lines[i].trim();
  const cut = (i, p) => (lines.slice(st.at, i).join('\n') + (i > st.at ? '\n' : '') + lines[i].slice(0, p)).slice(0, 100000);
  // A tag, up to the one that closes it.
  if (view.tags || (kind === 'conf' && /^\s*</.test(st.first))) {
    const from = tagAt(view, st, at);
    if (from) {
      const [line, col, name] = from, open = name.replace(/[.\\]/g, '\\$&'), re = new RegExp(`<(/?)${open}(?![\\w:.-])`, kind === 'xml' ? 'g' : 'gi'); let depth = 0, own = -1;
      for (let i = line; i < n; i++) {
        re.lastIndex = i === line ? col : 0;
        for (let m; (m = re.exec(bare[i]));) {
          if (m[1]) { if (--depth <= 0) { if (kind === 'xml' && /^key$/i.test(name)) return take(valueEnd(bare, i, m.index + m[0].length, n)); return take(i + 1); } continue; }
          const [e, shut] = tagClose(bare, i, m.index, n); if (own < 0) own = e; if (!shut && !(kind !== 'xml' && EMPTY.test(name))) depth++; else if (depth <= 0) return take(e + 1);
        }
      }
      return take(n < lines.length ? n : own < 0 ? st.end + 1 : Math.max(own, st.end) + 1); // it never closes: the tag itself
    }
  }
  if (SHELF.has(kind) && SECTION.test(lines[st.at])) {
    const name = SECTION.exec(lines[st.at])[1], toml = /\.toml$/i.test(view.name) || (name.includes('.') && !view.unit); let i = st.at + 1, open = 0;
    for (; i < n; i++) { const m = open <= 0 && SECTION.exec(lines[i]); if (m && !/^[-\d\s,."']+$/.test(m[1]) && !(toml && m[1].startsWith(`${name}.`))) break; for (const c of bare[i]) if (c === '[') open++; else if (c === ']') open--; if (m) open = 0; }
    return take(i);
  }
  if (kind === 'docker' && /^\s*FROM\b/i.test(st.first)) { let i = st.end + 1; while (i < n && !/^\s*FROM\b/i.test(lines[i])) i++; return take(i); }
  if (kind === 'conf' && /^\s*(?:Match|Host)\s+\S/i.test(st.first) && !/[={]/.test(st.first)) { let i = st.at + 1; while (i < n && !/^\s*(?:Match|Host)\s/i.test(lines[i])) i++; return take(i); }
  if (kind === 'netconf') {
    const base = indent(st.first); let i = st.at + 1; while (i < n && blank(i)) i++;
    if (i < n && !base && !indent(lines[i]) && HEAD.test(st.first)) { i = st.at + 1; while (i < n && !blank(i) && !/^(?:interface|router|line|vlan|class-map|policy-map|exit|end)\b/i.test(lines[i])) i++; return take(i); } // typed without indentation
    const own = i < n && indent(lines[i]) > base ? base + 1 : Math.max(base, 1); // a line that opens nothing itself: the rest of the interface it stands in
    while (i < n && (blank(i) || indent(lines[i]) >= own)) i++; return take(i);
  }
  if (kind === 'sql' && /^\s*(?:create|alter)\b[\s\S]*?\b(?:proc|procedure|function|trigger|package|event)\b/i.test(st.text)) {
    const all = lines.slice(st.at, n), text = all.join('\n'), mark = /\$\w*\$/.exec(text.slice(0, 6000)), go = all.findIndex((l, i) => i > 0 && /^\s*(?:go|\/|delimiter\b.*)\s*$/i.test(l));
    const next = all.findIndex((l, i) => i > st.end - st.at && /^(?:create|alter|grant|drop)\b/i.test(l)), stop = Math.min(go < 0 ? all.length : go, next < 0 ? all.length : next);
    if (mark) { const e = text.indexOf(mark[0], mark.index + mark[0].length); if (e > 0) return text.slice(0, e + mark[0].length).slice(0, 100000); }
    return take(st.at + stop);
  }
  if (kind === 'vbs') { const m = /^\s*(?:(?:public|private|friend|shared|protected|static)\s+)*(sub|function|property|class|with|select|if)\b/i.exec(st.first); if (m && !(/^if$/i.test(m[1]) && !/\bthen\s*$/i.test(st.text))) { const e = new RegExp(`^\\s*end\\s+${m[1]}\\b`, 'i'), o = new RegExp(`^\\s*(?:(?:public|private|friend|shared|protected|static)\\s+)*${m[1]}\\b${/^if$/i.test(m[1]) ? '.*\\bthen\\s*$' : ''}`, 'i'); for (let i = st.end + 1, d = 1; i < n; i++) { if (e.test(lines[i])) { if (!--d) return take(i + 1); } else if (o.test(lines[i])) d++; } } }
  // Under a decorator or an annotation stands what it is about.
  if (view.marks && /^\s*(?:@[A-Za-z]|\[[A-Za-z][^\]]*\]\s*$)/.test(st.first) && !/\b(?:def|class|function|fun|void|public|private|interface)\b/.test(bare[st.at])) {
    let i = st.end + 1; while (i < n && (blank(i) || /^\s*(?:@[A-Za-z]|\[[A-Za-z])/.test(lines[i]))) i = Math.max(i, blank(i) ? i : closeOf(bare, i, n)) + 1;
    if (i < n && indent(lines[i]) === indent(st.first)) { const s = { at: i, end: i, first: lines[i], text: lines[i] }; return take(i + blockFrom(view, s, 0).split('\n').length); }
  }
  // Braces and brackets, from the match on: up to where the one that is open at the end of the line closes.
  const deep = kind === 'yaml' ? /[{[]\s*$/.test(bare[st.at]) : true; let i = st.at, d = 0, turn = -1;
  if (deep) {
    for (let p = Math.min(at, bare[i].length); i < n; i++, p = 0) {
      const s = bare[i];
      for (; p < s.length; p++) { const c = s[p]; if (c === '{' || c === '(' || c === '[') d++; else if ((c === '}' || c === ')' || c === ']') && d && !--d && c === '}' && i > st.at && kind !== 'py') return cut(i, p + 1); }
      if (d) continue;
      // Nothing is open. A body may still follow: a { on the next line, or deeper lines.
      turn = i; let k = i + 1; while (k < n && blank(k)) k++;
      if (kind !== 'yaml' && kind !== 'json') {
        if (k < n && HEAD_GOES_ON.test(bare[k])) for (let m = k; m < n && m < k + 12 && !/;\s*$/.test(bare[m]); m++) if (bare[m].includes('{')) { k = m; break; }
        if (k < n && (/^\s*\{(?![{%])/.test(bare[k]) || (HEAD_GOES_ON.test(bare[k]) && bare[k].includes('{')))) { i = k - 1; continue; }
      }
      if (i < st.end) continue;
      break;
    }
    if (d) return take(n);
    if (kind === 'rb' && (RUBY_OPENS.test(bare[st.at]) || RUBY_OPENS.test(bare[st.end])) && !/\bend\b/.test(bare[st.at])) { // up to its "end", or to the other branch
      const base = indent(lines[st.at]), branch = !/^\s*(?:case|def|class|module)\b/.test(lines[st.at]);
      for (let k = Math.max(st.end, turn) + 1; k < n; k++) if (since[k - 1] < 0 && !blank(k) && indent(lines[k]) === base) { if (/^\s*end\b/.test(lines[k])) return take(k + 1); if (branch && /^\s*(?:else|elsif|rescue|ensure|when)\b/.test(lines[k])) return take(k); }
    }
    if (turn > st.end && !/(?::|\bthen|\bdo|=>?|\()\s*$/.test(bare[turn])) return take(turn + 1);
  }
  // By depth. A list may stand at the depth of its name; the next item of the same list is not part of this one. What stands in a text, and the lines of a template, have no depth.
  const base = indent(lines[st.at]), list = /:(?:\s+[&!][\w.\/!-]+)*\s*$/.test(lines[st.at]) && !/^\s*-\s/.test(lines[st.at]), make = kind === 'make', free = (k) => blank(k) || since[k - 1] >= st.at || (view.templates && /^\s*\{[{%]/.test(lines[k])); i = Math.max(st.end, turn, st.at) + 1;
  if (kind === 'sh') while (i < n && /^\s*(?:do|then|\{)\s*$/.test(lines[i])) i++;
  while (i < n && (free(i) || indent(lines[i]) > base || (list && indent(lines[i]) === base && /^\s*-(?:\s|$)/.test(lines[i])) || (make && /^(?:ifn?eq|ifn?def|else|endif)\b/.test(lines[i]) && inRecipe(lines, i, n)))) i++;
  let end = i; while (end > st.at + 1 && blank(end - 1)) end--;
  const text = take(end); if (kind !== 'yaml' || !/<<:/.test(text)) return text;
  return text + [...text.matchAll(/<<:\s*(?:\[\s*)?\*([\w-]+)/g)].map(([, name]) => { const k = lines.findIndex((l) => new RegExp(`&${name}(?![\\w-])`).test(l)); return k < 0 || k === st.at ? '' : '\n' + blockFrom(view, { at: k, end: k, first: lines[k], text: '' }, 0).replace(/<<:/g, ''); }).join(''); // what a name stands for
}
const inRecipe = (lines, i, n) => { for (let k = i + 1; k < n && k < i + 200; k++) if (lines[k].trim() && !/^(?:ifn?eq|ifn?def|else|endif)\b/.test(lines[k])) return /^\t/.test(lines[k]); return false; };
/** Where the brackets that open on line i are closed again. */
function closeOf(bare, i, n) { for (let k = i, d = 0; k < n && k < i + 200; k++) { for (const c of bare[k]) if (c === '(' || c === '[' || c === '{') d++; else if (c === ')' || c === ']' || c === '}') d--; if (d <= 0) return k; } return i; }
/** The tag that the match is on or in: line, column, name. */
function tagAt(view, st, at) {
  const { bare, kind } = view, here = bare[st.at], names = kind === 'xml' || kind === 'conf' ? /<([\w:.-]+)/y : /<([A-Za-z][\w:.-]*)/y, name = (i, p) => { names.lastIndex = p; return names.exec(bare[i])?.[1]; };
  const lead = /^[\s"'(]*/.exec(here.slice(at))[0].length, own = here[at + lead] === '<' && name(st.at, at + lead); if (own) return [st.at, at + lead, own];
  for (let i = st.at, p = at; i >= 0 && i > st.at - 30; i--, p = Infinity) { // inside one that opened before
    const s = p === Infinity ? bare[i] : bare[i].slice(0, p), lt = s.lastIndexOf('<'), gt = s.replace(/=>/g, '=_').lastIndexOf('>'); if (gt > lt) return null; if (lt >= 0) { const t = name(i, lt); return t && !/[\w)\]]/.test(bare[i][lt - 1] ?? ' ') ? [i, lt, t] : null; } if (kind !== 'xml' && kind !== 'html' && i < st.at - 8) return null;
  }
  return null;
}
/** Where a tag ends, and whether it closes itself. */
function tagClose(bare, i, p, n) {
  for (let k = i, q = p, curly = 0; k < n && k < i + 200; k++, q = 0) for (const s = bare[k]; q < s.length; q++) { if (s[q] === '{') curly++; else if (s[q] === '}') curly--; else if (s[q] === '>' && curly <= 0 && s[q - 1] !== '=') return [k, s[q - 1] === '/' || s[q - 1] === '?']; }
  return [i, true];
}
/** In a property list the value is the tag after the key. */
function valueEnd(bare, i, p, n) {
  for (let k = i, q = p; k < n; k++, q = 0) { const m = /<([\w:.-]+)/.exec(bare[k].slice(q)); if (!m) continue; const re = new RegExp(`<(/?)${m[1]}(?![\\w:.-])`, 'g'); let d = 0; for (let x = k, y = q + m.index; x < n; x++, y = 0) { re.lastIndex = y; for (let t; (t = re.exec(bare[x]));) { if (t[1]) { if (!--d) return x + 1; } else if (tagClose(bare, x, t.index, n)[1]) { if (!d) return x + 1; } else d++; } } return n; }
  return i + 1;
}

// -------------------------------------------------------------------- view
const NONE = Object.freeze([]), letters = (w, k) => (w.charCodeAt(k) * 961 + w.charCodeAt(k + 1) * 31 + w.charCodeAt(k + 2)) & 32767;
/** Lines of YAML that go on the value before them (1), or stand in a script (2). */
function foldsOf(lines, scalars, lineAt) {
  const folds = new Uint8Array(lines.length); for (let i = 0; i < scalars.length; i += 3) for (let l = lineAt(scalars[i]), e = lineAt(scalars[i + 1]); l < e; l++) folds[l] = scalars[i + 2];
  for (let i = 0, value = -1; i < lines.length; i++) {
    const l = lines[i]; if (folds[i] || !l.trim()) { if (folds[i]) value = -1; continue; }
    if (value >= 0 && indent(l) > value && !/^\s*(?:\{[{%]|-\s)/.test(l)) { folds[i] = 1; continue; }
    const m = /^(\s*(?:-\s+)*)(?:[^\s:'"{[][^:'"{[]*:\s+(?=[^\s"'[{|>&*!#])|(?=[^\s"'[{|>&*!#-][^:]*$))/.exec(l); value = m ? (/:\s+$/.test(m[0]) || !m[1].includes('-') ? indent(m[1].replace(/-/g, ' ')) : m[1].lastIndexOf('-')) : -1;
  }
  return folds;
}
/** Endless blanks make patterns slow, and nobody writes them: 16 inside a line and 200 before it are what a pattern gets to see. */
export const fewerBlanks = (text) => text.replace(/([^\s])[^\S\n]{17,}/g, (m, c) => c + ' '.repeat(16)).replace(/^[^\S\n]{201,}/gm, ' '.repeat(200));
/** One file, read once, for all tools. */
export function fileView(name, text, { window = 8 } = {}) {
  let body = String(text).replace(/^\ufeff/, ''), oneLine = false; if (body.includes('\r')) body = body.replace(/\r\n?/g, '\n');
  const kind = kindOf(name, body), path = String(name).replace(/\\/g, '/');
  if (kind === 'py' && /\.ipynb$/i.test(path) && /^\s*\{/.test(body)) body = notebook(body);
  // Settings saved on one long line are laid out first; everything in them is on line 1.
  if (kind === 'json' && body.length < 2_000_000 && !body.trim().includes('\n')) { try { body = JSON.stringify(JSON.parse(body), null, 2); oneLine = true; } catch { /* read as it is */ } }
  body = fewerBlanks(body);
  const read = readText(body, kind, path), { clean, bare: covered, texts, scalars } = read, lines = clean.split('\n'), bare = covered.split('\n'), n = lines.length;
  let starts; const lineAt = (p) => { if (!starts) { starts = [0]; for (let i = body.indexOf('\n'); i >= 0; i = body.indexOf('\n', i + 1)) starts.push(i + 1); } let a = 0, b = starts.length; while (a < b) { const m = (a + b) >> 1; if (starts[m] <= p) a = m + 1; else b = m; } return a - 1; };
  const since = new Int32Array(n).fill(-1), gone = new Uint8Array(n);
  for (const [from, to, owner] of texts) if (body.indexOf('\n', owner) < to) for (let a = lineAt(owner), l = a, e = lineAt(to); l < e; l++) since[l] = a;
  if (read.drops.length) { const was = body.split('\n'); for (let i = 0; i < n; i++) if (!lines[i].trim() && was[i].trim()) gone[i] = 1; }
  let made, index, first;
  const linesOf = new Map(), statements = () => (made ??= statementsOf(view, window)), blocks = new Map();
  const view = {
    name: path, kind, as: kindsIn(path, kind), lines, bare, clean, since, gone, lineOf: (i) => (oneLine ? 1 : i + 1), get statements() { return statements(); },
    tags: ['xml', 'html', 'js', 'php'].includes(kind) || /\.(?:erb|razor)$/i.test(path), marks: ['py', 'js', 'java', 'cs', 'php', 'swift', 'dart', 'html'].includes(kind), templates: kind === 'yaml',
    unit: kind === 'conf' && /^\s*\[(?:unit|service|install|socket|timer|container|mount)\]/im.test(clean), ini: kind === 'conf' && /^\s*\[[^\]\n]+\]/m.test(clean), toSemicolon: kind === 'conf' && (/(?:^|[/._-])nginx/i.test(path) || /^\s*(?:server|http|location|upstream|events)\b[^\n;]*\{/m.test(clean)), backtick: kind === 'docker' && /^\s*(?:#[^\n]*\n\s*)*#\s*escape\s*=\s*`/i.test(body.slice(0, 2000)),
    folds: kind === 'yaml' ? foldsOf(lines, scalars, lineAt) : null, inner: kind === 'rb' || (kind === 'java' && /(?:\.gradle|\.groovy|(?:^|\/)jenkinsfile[^/]*)$/i.test(path)) ? innerOf(bare) : null,
    block(st, at) { const key = st.at * 4001 + Math.min(at, 4000); let b = blocks.get(key); if (b === undefined) { b = blockFrom(view, st, at); if (blocks.size < 200) blocks.set(key, b); } return b; },
    /** The lines that hold a word, also as a part of a longer one. */
    linesWith(word) {
      if (!index) {
        const at = new Map(), three = new Uint8Array(32768); // three: which three letters stand together anywhere, to say no quickly
        lines.forEach((l, i) => { for (const w of l.toLowerCase().match(/\w{3,}/g) ?? []) { const seen = at.get(w); if (!seen) { at.set(w, [i]); for (let k = 0; k < w.length - 2; k++) three[letters(w, k)] = 1; } else if (seen[seen.length - 1] !== i) seen.push(i); } });
        index = { at, three, all: '\n' + [...at.keys()].join('\n') + '\n' };
      }
      for (let k = 0; k < word.length - 2; k++) if (!index.three[letters(word, k)]) return NONE;
      let found = linesOf.get(word);
      if (!found) { found = []; for (let p = index.all.indexOf(word); p >= 0; p = index.all.indexOf(word, p)) { const from = index.all.lastIndexOf('\n', p) + 1; p = index.all.indexOf('\n', p); found.push(index.at.get(index.all.slice(from, p))); } linesOf.set(word, found = found.length === 1 ? found[0] : found.flat()); }
      return found;
    },
    /** The statements that these lines are part of, in order. */
    covering(some) {
      if (!first) { first = new Int32Array(lines.length).fill(lines.length); for (const st of statements()) for (let k = st.at; k <= st.last; k++) if (first[k] > st.at) first[k] = st.at; }
      const low = (at) => { let a = 0, b = made.length; while (a < b) { const m = (a + b) >> 1; if (made[m].at < at) a = m + 1; else b = m; } return a; }, picked = new Set();
      for (const l of some) for (let k = low(first[l]); k < made.length && made[k].at <= l; k++) if (made[k].last >= l) picked.add(k);
      return [...picked].sort((a, b) => a - b).map((k) => made[k]);
    },
  };
  return view;
}
/** The code of a notebook, line for line; what is no code becomes an empty line. */
function notebook(text) {
  let code = false, source = false;
  return text.split('\n').map((l) => { if (/^\s*"cell_type":/.test(l)) code = /"code"/.test(l); else if (/^\s*"source":\s*\[\s*$/.test(l)) source = true; else if (source && /^\s*\],?\s*$/.test(l)) source = false; else if (source && code) { const m = /^\s*("(?:[^"\\]|\\.)*"),?\s*$/.exec(l); try { return m ? JSON.parse(m[1]).replace(/\n[\s\S]*$/, '') : ''; } catch { return ''; } } return ''; }).join('\n');
}
/** For each line whether it starts inside a bracket. */
function innerOf(bare) { let d = 0; return bare.map((l) => { const was = d > 0; for (const c of l) if (c === '{' || c === '[' || c === '(') d++; else if ((c === '}' || c === ']' || c === ')') && d) d--; return was; }); }

// ------------------------------------------------------------- quick skip
// Hundreds of checks meet every file. What a match cannot do without is read from
// the pattern itself: a word, { all } of several things, or { any } one of them.
// A check is tried only where the rarest of these is. Unsure means null: try it
// everywhere.
export function wordsOf({ source: s }) {
  let i = 0;
  const either = () => { const any = []; let sure = true; for (;;) { const one = inOrder(); if (one) any.push(one); else sure = false; if (s[i] !== '|') return !sure ? null : any.length > 1 ? { any } : any[0]; i++; } };
  const inOrder = () => {
    let run = ''; const all = [], end = () => { if (run.length > 2) all.push(run); run = ''; };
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
      const times = '*+?{'.includes(s[i] ?? ' ') ? /^(?:([*?])|\+|\{(\d+)[^}]*\})\??/.exec(s.slice(i, i + 20)) : null; if (times) i += times[0].length;
      const needed = !times || (!times[1] && times[2] !== '0' && !/^0+$/.test(times[2] || '1'));
      if (letter && needed) { run += letter.toLowerCase(); if (times) end(); } else { end(); if (group && needed) all.push(group); }
    }
    end(); return all.length > 1 ? { all } : all[0] ?? null;
  };
  return either();
}
// The lines where it can be: for all of several things, where the rarest is.
function linesFor(what, view) {
  if (typeof what === 'string') return view.linesWith(what);
  if (what.any) return what.any.map((w) => linesFor(w, view)).flat();
  let least = null; for (const w of what.all) { const l = linesFor(w, view); if (!l.length) return l; if (!least || l.length < least.length) least = l; } return least;
}
const NEEDS = new WeakMap(), rank = (w) => (typeof w === 'string' ? -w.length : (w.all ?? w.any).length);
function placesFor(c, view) {
  let n = NEEDS.get(c); // the pattern's own words first, long ones before short ones and lists: most checks end there
  if (!n) { const of = (...list) => list.map((r) => r && wordsOf(r)).filter(Boolean).flatMap((w) => w.all ?? [w]).sort((a, b) => rank(a) - rank(b)); NEEDS.set(c, n = { here: of(c.re, c.need), around: of(c.fileHas, c.near?.has, c.block?.has) }); }
  const lines = n.here.length ? linesFor({ all: n.here }, view) : null; if (lines && !lines.length) return lines;
  if (n.around.some((w) => !linesFor(w, view).length)) return [];
  return !lines || lines.length * 3 > view.lines.length ? view.statements : view.covering(lines);
}

const QUIET = new Set(['doc', 'data']);
const applies = (c, v) => (c.in ? c.in.some((k) => (k === '*' ? !QUIET.has(v.kind) : v.as.includes(k))) : true) && (c.file ? c.file.test(v.name) : !!c.in);
const fits = (rule, text, own) => (!rule.has || own(rule.has).test(text)) && !(rule.lacks && own(rule.lacks).test(text));
const PER_CHECK = 20;
/** A few lines around a place are never longer than this, unless a program wrote them. */
export const NEAR = 10000;

/** Copies of patterns, made when first used. Whoever drops the copies gives back the room their translation took: a Mac allows
 *  one program 128 MB of translated patterns, and all of ours need more. The group around it makes it a pattern of its own. */
export const copies = () => { const made = new Map(); return (r) => { let c = made.get(r); if (!c) made.set(r, c = new RegExp(`(?:${r.source})`, r.flags)); return c; }; };
const AS_IT_IS = (r) => r;

export function readChecks(checks, view, { skip = true, own = AS_IT_IS } = {}) {
  const out = [];
  for (const c of checks) {
    if (!applies(c, view)) continue;
    let n = 0, last = -1;
    for (const st of skip ? placesFor(c, view) : view.statements) {
      if (n >= PER_CHECK) break;
      const m = own(c.re).exec(st.text);
      if (!m || m.index > st.first.length || (c.need && !own(c.need).test(st.text)) || (c.not && own(c.not).test(st.text))) continue;
      const at = m.index < st.first.length ? st.at : st.at + 1; if (at === last) continue; // a match that starts on the line break is one on the next line
      if (c.near && !fits(c.near, view.lines.slice(Math.max(0, st.at - (c.near.before ?? 0)), st.end + 1 + (c.near.after ?? 0)).join('\n').slice(0, NEAR), own)) continue;
      if (c.block && !fits(c.block, view.block(st, m.index), own)) continue;
      if ((c.fileHas && !own(c.fileHas).test(view.clean)) || (c.fileLacks && own(c.fileLacks).test(view.clean))) break;
      n++; last = at;
      out.push({ cls: c.cls, severity: c.severity, confidence: c.confidence || 'medium', line: view.lineOf(at), detail: c.detail, fix: c.fix });
    }
  }
  return out;
}
