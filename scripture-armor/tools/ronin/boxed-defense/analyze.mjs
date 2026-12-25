// Ronin boxed defensive analysis — static inspection of files already
// staged inside the PQC-sealed isolation box. This module never executes
// a third-party binary, never opens a network socket, never dumps a
// credential value, and never writes outside the box.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { StringDecoder } from 'node:string_decoder';
import { parseSudoers, parseSudoersLines, auditParsed } from '../sudoers-audit/sudoers-audit.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const PROFILES = JSON.parse(fs.readFileSync(path.join(HERE, 'profiles.json'), 'utf8'));

const SECRET_VALUE = /(?:password|passwd|secret|token|api[_-]?key)\s*[:=]\s*\S+/i;
const PRIVATE_KEY = /-----BEGIN [A-Z ]*PRIVATE KEY-----/;
const AWS_KEY = /\bAKIA[0-9A-Z]{16}\b/;

function walk(root, rel = '') {
  const out = [];
  let entries = [];
  try { entries = fs.readdirSync(path.join(root, rel), { withFileTypes: true }); } catch { return out; }
  for (const e of entries) {
    const r = rel ? rel + '/' + e.name : e.name;
    const abs = path.join(root, r);
    let st; try { st = fs.lstatSync(abs); } catch { continue; }
    out.push({ rel: r, low: r.toLowerCase(), abs, st, name: e.name });
    if (st.isDirectory() && !st.isSymbolicLink()) out.push(...walk(root, r));
  }
  return out;
}

const BUFFERED_LIMIT = 1024 * 1024;
const CHUNK_BYTES = 256 * 1024;

// All signals here are fixed observations, not extracted credentials. Keep
// bounded windows and continue reading after a match. Whitespace normalization
// applies only to patterns whose original rule already accepts arbitrary space.
function streamingSignals(kind, filename, relative) {
  const secrets = kind === 'secret-scan' || kind === 'credential-exposure';
  const plain = new Map();
  const compressed = new Map();
  const found = new Set();
  const lower = filename.toLowerCase();
  if (secrets) {
    compressed.set('secret', SECRET_VALUE);
    plain.set('aws', AWS_KEY);
  }
  if (kind === 'attack-definition') plain.set('attack', /attack[_-]?technique|\bT\d{4}(?:\.\d{3})?\b/i);
  if (kind === 'report-template') plain.set('report', /report|template|finding/i);
  if (kind === 'lsass-indicator') plain.set('lsass', /lsass/i);
  if (kind === 'graphql-schema') compressed.set('graphql', /__schema|introspection|type\s+Query/i);
  if (kind === 'ike-config') compressed.set('ike', /ikev?2|ipsec|conn\s+\S+/i);
  if (kind === 'snmp-config') plain.set('snmp', /\b(?:ro|rw)?community\b/i);
  if (kind === 'forensic' && lower.endsWith('.dmp')) found.add('forensic');
  if (kind === 'sbom' && /(package\.json|go\.mod|cargo\.toml|requirements\.txt|pom\.xml|sbom)/i.test(relative)) found.add('sbom');
  if (kind === 'graphql-schema' && /\.(graphql|gql)$/i.test(relative)) found.add('graphql');
  if (kind === 'ike-config' && /ipsec|ike/i.test(relative)) found.add('ike');
  if (kind === 'snmp-config' && /snmp/i.test(relative)) found.add('snmp');
  let rawTail = ['report-template','lsass-indicator'].includes(kind) ? relative.slice(-96) : '';
  let normalTail = '', priorSpace = false, keyTail = '', prefix = '';
  const keyStart = '-----BEGIN ';
  function testWindow(rules, value, final) {
    for (const [id, rule] of rules) {
      if (found.has(id)) continue;
      // A boundary at the end of a read has no right-hand context yet.
      const candidate = final ? value : value + '#';
      const match = rule.exec(candidate);
      if (match && (final || match.index + match[0].length < value.length)) found.add(id);

    }
  }
  function feed(text, final = false) {
    if (prefix.length < 4) prefix += text.slice(0,4-prefix.length);
    if (kind === 'forensic' && /^(?:MDMP|\x7fELF|MZ)/.test(prefix)) found.add('forensic');
    if (kind === 'lsass-indicator' && prefix.startsWith('MDMP')) found.add('lsass');
    if (plain.size) {
      const joined = rawTail + text;
      testWindow(plain,joined,final);
      // Do not invent a left word boundary when dropping an older chunk.
      rawTail = joined.length > 96 ? (/\w/.test(joined[joined.length-96-1])?'x':' ') + joined.slice(-96) : joined;
    }
    if (compressed.size) {
      let folded = text.replace(/\s+/g,' ');
      if (priorSpace && folded.startsWith(' ')) folded = folded.slice(1);
      if (text) priorSpace = /\s$/.test(text);
      const joined = normalTail + folded;
      testWindow(compressed,joined,final);
      normalTail = joined.slice(-96);
    }
    if (secrets && !found.has('private')) {
      const joined = keyTail + text;
      if (PRIVATE_KEY.test(joined)) found.add('private');
      const start = joined.lastIndexOf(keyStart);
      const after = start < 0 ? '' : joined.slice(start+keyStart.length);
      const open = start >= 0 && /^(?:[A-Z ]*|[A-Z ]*PRIVATE KEY-{1,4})$/.test(after);
      keyTail = open ? keyStart+after.slice(-64) : joined.slice(-(keyStart.length-1));
    }
  }
  return { feed, found };
}

// Keep only logical sudoers records; comments never enter the retained tree.
function collectSudoers() {
  const records = [];
  let physical = '', logical = '', count = 1, start = 1, retained = 0, incomplete = false;
  function emit() {
    const clean = logical.replace(/\s+/g,' ').trim();
    logical = '';
    if (!clean) return;
    retained += clean.length;
    if (records.length >= 16384 || retained > 1024 * 1024) { incomplete = true; return; }
    records.push({ line:start, text:clean });
  }
  function line(raw) {
    if (!logical) start = count;
    count++;
    if (!/^\s*[#@]include(?:dir)?\b/.test(raw)) {
      const at=raw.indexOf('#');
      if (at>=0) raw=raw.slice(0,at);
    }
    const continuation=/\\\s*$/.test(raw);
    logical += continuation ? raw.replace(/\\\s*$/,' ') : raw;
    if (logical.length>65536) { incomplete=true; return; }
    if (!continuation) emit();
  }
  return {
    feed(text) {
      if(incomplete)return;
      const parts=(physical+text).split('\n');
      physical=parts.pop();
      if(physical.length>65536){incomplete=true;return;}
      for(const raw of parts) {
        if(raw.length>65536){incomplete=true;return;}
        line(raw.endsWith('\r')?raw.slice(0,-1):raw);
        if(incomplete)return;
      }
    },
    finish() {
      if(!incomplete){
        line(physical);
        if(!incomplete&&logical.trim())emit();
      }
      return incomplete ? null : parseSudoersLines(records);
    },
  };
}

// Read one file through EOF and hand it over piece by piece. The descriptor is
// opened once, never follows a symlink, and must still identify the file after
// reading.
function readThrough(file, piece) {
  const flags = fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK;
  const fd = fs.openSync(file.abs, flags);
  const identity = s => [s.dev, s.ino, s.mode, s.size, s.mtimeNs, s.ctimeNs, s.nlink].join(':');
  const buffer = Buffer.allocUnsafe(CHUNK_BYTES);
  const decoder = new StringDecoder('utf8');
  let size = 0n;
  try {
    const before = fs.fstatSync(fd, { bigint: true });
    if (!before.isFile() || before.dev !== BigInt(file.st.dev) || before.ino !== BigInt(file.st.ino) ||
        before.size !== BigInt(file.st.size)) throw new Error('File identity changed');
    while (true) {
      const n = fs.readSync(fd, buffer, 0, buffer.length, null);
      if (!n) break;
      size += BigInt(n);
      if (size > before.size) throw new Error('File grew during scan');
      piece(decoder.write(buffer.subarray(0, n)));
    }
    piece(decoder.end());
    if (size !== before.size || identity(before) !== identity(fs.fstatSync(fd, { bigint: true })))
      throw new Error('File changed during scan');
  } finally {
    buffer.fill(0);
    fs.closeSync(fd);
  }
}

const lowered = (list) => (list || []).map((s) => String(s).toLowerCase());
// Two kinds of analyzer look for the same three marks.
const sortOf = (kind) => (kind === 'credential-exposure' ? 'secret-scan' : kind);
const WORDS = [...new Set(PROFILES.profiles.flatMap((p) => lowered(p.stringIndicators)))], LONGEST = Math.max(...WORDS.map((w) => w.length));
const KINDS = [...new Set(PROFILES.profiles.map((p) => sortOf(p.kind)))];

// Every three letters in a row are a number below 32768 (some groups share one). The groups that stand in a text are
// noted once. A word with a group that is not among them cannot be in the text, and that is nearly every word, so only
// a few are searched for.
const GROUPS = new Map(WORDS.map((w) => [w, Array.from({ length: w.length - 2 }, (_, i) => [0, 1, 2].reduce((g, j) => g << 5 | w.charCodeAt(i + j) & 31, 0))]));
function asker(text) {
  const there = new Uint8Array(32768);
  for (let i = 0, g = 0; i < text.length; i++) { g = (g << 5 | text.charCodeAt(i) & 31) & 32767; there[g] = 1; }
  return (word) => (GROUPS.get(word) || []).every((g) => there[g]) && text.includes(word);
}

// The fixed marks one kind of analyzer looks for in a file of ordinary size, in the order they are reported. `has` asks
// for a word that every match holds, so in most files no pattern has to be tried.
function marksIn(kind, { rel, low }, text, has) {
  const any = (...words) => words.some(has), starts = (...heads) => heads.some((h) => text.startsWith(h));
  // The path and the text are read as one; a word can begin in the one and end in the other.
  const inBoth = (re, ...words) => re.test(rel + text.slice(0, 8)) || (any(...words) && re.test(text));
  switch (kind) {
    case 'secret-scan': return [any('private key-----') && PRIVATE_KEY.test(text) && 'private', any('akia') && AWS_KEY.test(text) && 'aws',
      any('passw', 'secret', 'token', 'apikey', 'api_key', 'api-key') && SECRET_VALUE.test(text) && 'secret'];
    case 'forensic': return [(low.endsWith('.dmp') || starts('MDMP', '\x7fELF', 'MZ')) && 'forensic'];
    case 'sbom': return [/(package\.json|go\.mod|cargo\.toml|requirements\.txt|pom\.xml|sbom)/i.test(rel) && 'sbom'];
    case 'attack-definition': return [(/\.(ya?ml|json|md)$/i.test(rel) ? /attack[_-]?technique|\bT\d{4}(?:\.\d{3})?\b/i.test(text) : any('attack') && /attack[_-]?technique/i.test(text)) && 'attack'];
    case 'report-template': return [inBoth(/report|template|finding/i, 'report', 'template', 'finding') && 'report'];
    case 'lsass-indicator': return [(starts('MDMP') || inBoth(/lsass/i, 'lsass')) && 'lsass'];
    case 'graphql-schema': return [(/\.(graphql|gql)$/i.test(rel) || (any('__schema', 'introspection', 'query') && /__schema|introspection|type\s+Query/i.test(text))) && 'graphql'];
    case 'ike-config': return [(/ipsec|ike/i.test(rel) || (any('ikev2', 'ike2', 'ipsec', 'conn') && /ikev?2|ipsec|conn\s+\S+/i.test(text))) && 'ike'];
    case 'snmp-config': return [(/snmp/i.test(rel) || (any('community') && /(ro|rw)?community\b/i.test(text))) && 'snmp'];
    default: return [];
  }
}

// Go through one file once, for every analyzer that will ask: which of the words stand in it, the marks for each kind,
// and what it says about sudo. A file of a megabyte or more is looked at in pieces and never held as a whole.
function look(file, words, kinds) {
  const found = new Set(), marks = {}, whole = file.st.size < BUFFERED_LIMIT, sudo = kinds.includes('sudoers') || file.low.includes('sudoers');
  const search = (view) => { const has = asker(view); for (const w of words) if (!found.has(w) && has(w)) found.add(w); return has; };
  let parsed = null, hits = null;
  if (whole) {
    let text = '';
    readThrough(file, (piece) => { text += piece; });
    const has = search(text.toLowerCase());
    for (const kind of kinds) marks[kind] = marksIn(kind, file, text, has).filter(Boolean);
    if (sudo) parsed = parseSudoers(text);
  } else {
    const signals = kinds.map((kind) => [kind, streamingSignals(kind, file.name, file.rel)]), lines = sudo ? collectSudoers() : null;
    let carry = '';
    readThrough(file, (piece) => {
      const view = carry + piece.toLowerCase(); search(view); carry = view.slice(1 - LONGEST);
      for (const [, s] of signals) s.feed(piece);
      lines?.feed(piece);
    });
    for (const [kind, s] of signals) { s.feed('', true); marks[kind] = [...s.found]; }
    if (lines) parsed = lines.finish();
  }
  return { words: found, marks, whole, sudo: () => (hits ??= parsed && auditParsed(parsed, { file: file.rel })) };
}

/** One batch of files, each gone through once for all analyzers that look at it. */
export function openTree(root) {
  const files = walk(root), seen = new Map();
  return {
    files,
    look(file) {
      if (!seen.has(file)) { let got; try { got = look(file, WORDS, KINDS); } catch (error) { got = error; } seen.set(file, got); }
      const got = seen.get(file); if (got instanceof Error) throw got; return got;
    },
  };
}

function finding(id, severity, file, detail) {
  return { id, severity, file, detail };
}

export function profileById(id) {
  return (PROFILES.profiles || []).find((p) => p.id === id) || null;
}

// What is said about each mark: finding, severity, and the wording for a whole file and for one read in pieces.
const SAYS = {
  private: ['boxed-private-key-header', 'high', 'Private-key header found in a boxed artifact. The key material is not copied out.', 'Private-key header detected. No key material was copied out.'],
  aws: ['boxed-cloud-key-id', 'high', 'Cloud access-key identifier pattern found in a boxed artifact. The secret value is not copied out.', 'Cloud access-key identifier pattern detected. No value was copied out.'],
  secret: ['boxed-plaintext-secret-key', 'high', 'Plaintext secret assignment found in a boxed artifact. The value is not copied out.', 'Plaintext secret assignment detected. No value was copied out.'],
  forensic: ['boxed-forensic-artifact', 'info', 'Forensic or binary artifact present in the box. Metadata only; the sample was not executed.', 'Forensic or binary artifact present. Nothing was executed.'],
  sbom: ['boxed-sbom-manifest', 'info', 'Dependency or SBOM manifest present in the box for static inspection.', 'Dependency manifest present for static review.'],
  attack: ['boxed-attack-definition', 'info', 'ATT&CK technique definition or YAML artifact found in the box. Read locally; nothing was executed.', 'Technique definition artifact found. Nothing was executed.'],
  report: ['boxed-report-template', 'info', 'Report or finding template artifact found in the box. No reporting server was started.', 'Report template artifact found. No server was started.'],
  lsass: ['boxed-lsass-indicator', 'moderate', 'LSASS-related indicator found in a boxed artifact. No dump binary was run and no credential value was read out.', 'LSASS-related indicator found. No credential value was read out.'],
  graphql: ['boxed-graphql-schema', 'info', 'GraphQL schema or introspection artifact found in the box. No Burp or Gradle runtime was used.', 'GraphQL schema marker found. No network was used.'],
  ike: ['boxed-ike-config', 'info', 'IKE/IPsec configuration or capture artifact found in the box. No scanner binary was run and no network was used.', 'IKE/IPsec configuration marker found. No network was used.'],
  snmp: ['boxed-snmp-config', 'moderate', 'SNMP configuration or community-string directive found in a boxed artifact. The community value is not copied out.', 'SNMP configuration marker found. No value was copied out.'],
};

// A sudo rule is read properly, so its line and its repair are known. Something missing from the file is shown on its first line.
const sudoFinding = (hit, file) => ({ ...finding('boxed-sudoers-' + hit.rule, hit.severity, file, hit.detail), line: Number(/:(\d+)$/.exec(hit.location)?.[1]) || 1, fix: hit.fix });

/** `tree` is a shared openTree(root); without it every file is read for this analyzer alone. */
export function analyzeBoxedTree(root, profileId, tree = null) {
  const profile = profileById(profileId);
  if (!profile) return [finding('boxed-defense-unknown-profile', 'low', profileId || '', 'No defensive profile is registered for this boxed analyzer.')];
  const files = tree?.files ?? walk(root), kind = sortOf(profile.kind), names = lowered(profile.filenameIndicators), strings = lowered(profile.stringIndicators), out = [];

  for (const f of files) {
    if (!f.st.isFile()) continue;
    for (const ind of names) if (f.low.includes(ind)) out.push(finding('boxed-filename-indicator', 'moderate', f.rel, `${profile.replaces} artifact name indicator "${ind}" in a boxed file. Static inspection only.`));
    let seen;
    try {
      seen = tree ? tree.look(f) : look(f, strings, [kind]);
    } catch {
      out.push(finding('boxed-content-not-verified', 'moderate', f.rel, 'The file could not be verified through EOF. No clean result is issued.'));
      continue;
    }
    for (const ind of strings) if (seen.words.has(ind)) out.push(finding('boxed-string-indicator', 'moderate', f.rel, `${profile.replaces} artifact string indicator present in boxed text. Static inspection only.`));
    const marks = seen.marks[kind].map((m) => finding(SAYS[m][0], SAYS[m][1], f.rel, SAYS[m][seen.whole ? 2 : 3])), sudo = [];
    if (kind === 'sudoers' || f.low.includes('sudoers')) {
      const hits = seen.sudo();
      if (hits) for (const hit of hits) sudo.push(sudoFinding(hit, f.rel));
      else sudo.push(finding('boxed-specialized-check-not-verified', 'moderate', f.rel, 'Text was checked through EOF. Sudoers exceeds bounded logical-line or rule limits.'));
    }
    // Sudo rules come after what was found in pieces and after secrets, before every other mark.
    for (const x of seen.whole && kind !== 'secret-scan' ? [sudo, marks] : [marks, sudo]) for (const y of x) out.push(y);
  }

  if (!out.length) {
    out.push(finding('boxed-defense-clean', 'info', profile.id, `${profile.displayName} inspected ${files.filter((f) => f.st.isFile()).length} boxed file(s). No indicator matched. Nothing was executed and no network was used.`));
  }
  return out;
}
