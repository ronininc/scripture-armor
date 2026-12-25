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
    out.push({ rel: r, abs, st, name: e.name });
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
function readThrough(file, piece, wanted = () => true) {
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
      if (wanted()) piece(decoder.write(buffer.subarray(0, n)));
    }
    if (wanted()) piece(decoder.end());
    if (size !== before.size || identity(before) !== identity(fs.fstatSync(fd, { bigint: true })))
      throw new Error('File changed during scan');
  } finally {
    buffer.fill(0);
    fs.closeSync(fd);
  }
}

/** One batch of files, read once for all analyzers that look at it. */
export function openTree(root) {
  const files = walk(root), read = new Map();
  return {
    files,
    pieces(file) {
      if (!read.has(file)) { const list = []; try { readThrough(file, (text) => list.push({ text, lower: text.toLowerCase() })); read.set(file, list); } catch (error) { read.set(file, error); } }
      const got = read.get(file); if (got instanceof Error) throw got; return got;
    },
  };
}

// Look for literal indicators through EOF, in the file or in pieces read before.
function scanLiteralContents(file, indicators, profile, pieces) {
  const pending = new Set(indicators);
  const found = new Set();
  const carryLimit = Math.max(0, ...indicators.map(i => i.length - 1));
  let carry = '', text = '';
  const bufferText = file.st.size < BUFFERED_LIMIT;
  const specialized = bufferText ? null : streamingSignals(profile.kind, file.name, file.rel);
  const sudo = !bufferText && (profile.kind==='sudoers'||/sudoers/i.test(file.rel)) ? collectSudoers() : null;
  function inspect(chunk, lower = null) {
    if (bufferText) text += chunk;
    specialized?.feed(chunk);
    sudo?.feed(chunk);
    if (!pending.size) return;
    const view = carry + (lower ?? chunk.toLowerCase());
    for (const ind of pending) if (view.includes(ind)) { found.add(ind); pending.delete(ind); }
    carry = carryLimit ? view.slice(-carryLimit) : '';
  }
  if (pieces) for (const p of pieces) inspect(p.text, p.lower);
  else readThrough(file, inspect, () => bufferText || pending.size || specialized);
  specialized?.feed('',true);
  return { indicators: found, text: bufferText ? text : null, signals:specialized?.found, sudo:sudo?.finish() };
}

function finding(id, severity, file, detail) {
  return { id, severity, file, detail };
}

export function profileById(id) {
  return (PROFILES.profiles || []).find((p) => p.id === id) || null;
}

/** `tree` is a shared openTree(root); without it every file is read for this analyzer alone. */
// A sudo rule is read properly, so its line and its repair are known. Something missing from the file is shown on its first line.
const sudoFinding = (hit, file) => ({ ...finding('boxed-sudoers-' + hit.rule, hit.severity, file, hit.detail), line: Number(/:(\d+)$/.exec(hit.location)?.[1]) || 1, fix: hit.fix });

export function analyzeBoxedTree(root, profileId, tree = null) {
  const profile = profileById(profileId);
  if (!profile) return [finding('boxed-defense-unknown-profile', 'low', profileId || '', 'No defensive profile is registered for this boxed analyzer.')];
  const files = tree?.files ?? walk(root);
  const out = [];
  const names = (profile.filenameIndicators || []).map((s) => String(s).toLowerCase());
  const strings = (profile.stringIndicators || []).map((s) => String(s).toLowerCase());

  for (const f of files) {
    if (!f.st.isFile()) continue;
    const lowerName = f.name.toLowerCase();
    const relLower = f.rel.toLowerCase();
    for (const ind of names) {
      if (lowerName.includes(ind) || relLower.includes(ind)) {
        out.push(finding('boxed-filename-indicator', 'moderate', f.rel, `${profile.replaces} artifact name indicator "${ind}" in a boxed file. Static inspection only.`));
      }
    }
    let scanned;
    try {
      scanned = scanLiteralContents(f, strings, profile, tree?.pieces(f));
    } catch {
      out.push(finding('boxed-content-not-verified', 'moderate', f.rel, 'The file could not be verified through EOF. No clean result is issued.'));
      continue;
    }
    for (const ind of strings) {
      if (scanned.indicators.has(ind)) {
        out.push(finding('boxed-string-indicator', 'moderate', f.rel, `${profile.replaces} artifact string indicator present in boxed text. Static inspection only.`));
      }
    }
    const text = scanned.text;
    if (text === null) {
      const signals = {
        private:['boxed-private-key-header','high','Private-key header detected. No key material was copied out.'],
        aws:['boxed-cloud-key-id','high','Cloud access-key identifier pattern detected. No value was copied out.'],
        secret:['boxed-plaintext-secret-key','high','Plaintext secret assignment detected. No value was copied out.'],
        forensic:['boxed-forensic-artifact','info','Forensic or binary artifact present. Nothing was executed.'],
        sbom:['boxed-sbom-manifest','info','Dependency manifest present for static review.'],
        attack:['boxed-attack-definition','info','Technique definition artifact found. Nothing was executed.'],
        report:['boxed-report-template','info','Report template artifact found. No server was started.'],
        lsass:['boxed-lsass-indicator','moderate','LSASS-related indicator found. No credential value was read out.'],
        graphql:['boxed-graphql-schema','info','GraphQL schema marker found. No network was used.'],
        ike:['boxed-ike-config','info','IKE/IPsec configuration marker found. No network was used.'],
        snmp:['boxed-snmp-config','moderate','SNMP configuration marker found. No value was copied out.'],
      };
      for (const key of scanned.signals) out.push(finding(...signals[key].slice(0,2), f.rel, signals[key][2]));
      if (profile.kind === 'sudoers' || /sudoers/.test(relLower)) {
        if (scanned.sudo) {
          for (const hit of auditParsed(scanned.sudo, { file:f.rel }))
            out.push(sudoFinding(hit, f.rel));
        } else {
          out.push(finding('boxed-specialized-check-not-verified', 'moderate', f.rel,
            'Text was checked through EOF. Sudoers exceeds bounded logical-line or rule limits.'));
        }
      }
      continue;
    }
    if (profile.kind === 'secret-scan' || profile.kind === 'credential-exposure') {
      if (PRIVATE_KEY.test(text)) out.push(finding('boxed-private-key-header', 'high', f.rel, 'Private-key header found in a boxed artifact. The key material is not copied out.'));
      if (AWS_KEY.test(text)) out.push(finding('boxed-cloud-key-id', 'high', f.rel, 'Cloud access-key identifier pattern found in a boxed artifact. The secret value is not copied out.'));
      if (SECRET_VALUE.test(text)) out.push(finding('boxed-plaintext-secret-key', 'high', f.rel, 'Plaintext secret assignment found in a boxed artifact. The value is not copied out.'));
    }
    if (profile.kind === 'sudoers' || /sudoers/.test(relLower) || lowerName === 'sudoers') {
      const parsed = parseSudoers(text);
      for (const hit of auditParsed(parsed, { file: f.rel })) {
        out.push(sudoFinding(hit, f.rel));
      }
    }
    if (profile.kind === 'forensic' && (lowerName.endsWith('.dmp') || text.startsWith('MDMP') || text.startsWith('\x7fELF') || text.startsWith('MZ'))) {
      out.push(finding('boxed-forensic-artifact', 'info', f.rel, 'Forensic or binary artifact present in the box. Metadata only; the sample was not executed.'));
    }
    if (profile.kind === 'sbom' && /(package\.json|go\.mod|cargo\.toml|requirements\.txt|pom\.xml|sbom)/i.test(f.rel)) {
      out.push(finding('boxed-sbom-manifest', 'info', f.rel, 'Dependency or SBOM manifest present in the box for static inspection.'));
    }
    if (profile.kind === 'attack-definition' && (/\.(ya?ml|json|md)$/i.test(f.rel) || /attack[_-]?technique/i.test(text))) {
      if (/attack[_-]?technique|\bT\d{4}(?:\.\d{3})?\b/i.test(text)) {
        out.push(finding('boxed-attack-definition', 'info', f.rel, 'ATT&CK technique definition or YAML artifact found in the box. Read locally; nothing was executed.'));
      }
    }
    if (profile.kind === 'report-template' && /(report|template|finding)/i.test(f.rel + text)) {
      out.push(finding('boxed-report-template', 'info', f.rel, 'Report or finding template artifact found in the box. No reporting server was started.'));
    }
    if (profile.kind === 'lsass-indicator' && (/lsass/i.test(f.rel + text) || text.startsWith('MDMP'))) {
      out.push(finding('boxed-lsass-indicator', 'moderate', f.rel, 'LSASS-related indicator found in a boxed artifact. No dump binary was run and no credential value was read out.'));
    }
    if (profile.kind === 'graphql-schema' && (/__schema|introspection|type\s+Query/i.test(text) || /\.(graphql|gql)$/i.test(f.rel))) {
      out.push(finding('boxed-graphql-schema', 'info', f.rel, 'GraphQL schema or introspection artifact found in the box. No Burp or Gradle runtime was used.'));
    }
    if (profile.kind === 'ike-config' && (/ikev?2|ipsec|conn\s+\S+/i.test(text) || /ipsec|ike/i.test(f.rel))) {
      out.push(finding('boxed-ike-config', 'info', f.rel, 'IKE/IPsec configuration or capture artifact found in the box. No scanner binary was run and no network was used.'));
    }
    if (profile.kind === 'snmp-config' && (/(ro|rw)?community\b/i.test(text) || /snmp/i.test(f.rel))) {
      out.push(finding('boxed-snmp-config', 'moderate', f.rel, 'SNMP configuration or community-string directive found in a boxed artifact. The community value is not copied out.'));
    }
  }

  if (!out.length) {
    out.push(finding('boxed-defense-clean', 'info', profile.id, `${profile.displayName} inspected ${files.filter((f) => f.st.isFile()).length} boxed file(s). No indicator matched. Nothing was executed and no network was used.`));
  }
  return out;
}
