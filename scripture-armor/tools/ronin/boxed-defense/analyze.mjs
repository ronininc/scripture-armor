// Ronin boxed defensive analysis — static inspection of files already
// staged inside the PQC-sealed isolation box. This module never executes
// a third-party binary, never opens a network socket, never dumps a
// credential value, and never writes outside the box.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { StringDecoder } from 'node:string_decoder';
import { parseSudoers, auditParsed } from '../sudoers-audit/sudoers-audit.mjs';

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

// Inspect existing literal indicators through EOF. The descriptor is opened
// once, never follows a symlink, and must still identify the file after reading.
function scanLiteralContents(file, indicators) {
  const flags = fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK;
  const fd = fs.openSync(file.abs, flags);
  const identity = s => [s.dev, s.ino, s.mode, s.size, s.mtimeNs, s.ctimeNs, s.nlink].join(':');
  const before = fs.fstatSync(fd, { bigint: true });
  const buffer = Buffer.allocUnsafe(CHUNK_BYTES);
  const decoder = new StringDecoder('utf8');
  const pending = new Set(indicators);
  const found = new Set();
  const carryLimit = Math.max(0, ...indicators.map(i => i.length - 1));
  let carry = '', text = '';
  let size = 0n;
  const bufferText = before.size < BigInt(BUFFERED_LIMIT);
  function inspect(chunk) {
    if (bufferText) text += chunk;
    if (!pending.size) return;
    const view = carry + chunk.toLowerCase();
    for (const ind of pending) if (view.includes(ind)) { found.add(ind); pending.delete(ind); }
    carry = carryLimit ? view.slice(-carryLimit) : '';
  }
  try {
    if (!before.isFile() || before.dev !== BigInt(file.st.dev) || before.ino !== BigInt(file.st.ino) ||
        before.size !== BigInt(file.st.size)) throw new Error('File identity changed');
    while (true) {
      const n = fs.readSync(fd, buffer, 0, buffer.length, null);
      if (!n) break;
      size += BigInt(n);
      if (size > before.size) throw new Error('File grew during scan');
      if (bufferText || pending.size) inspect(decoder.write(buffer.subarray(0, n)));
    }
    if (bufferText || pending.size) inspect(decoder.end());
    if (size !== before.size || identity(before) !== identity(fs.fstatSync(fd, { bigint: true })))
      throw new Error('File changed during scan');
    return { indicators: found, text: bufferText ? text : null };
  } finally {
    buffer.fill(0);
    fs.closeSync(fd);
  }
}

function finding(id, severity, file, detail) {
  return { id, severity, file, detail };
}

export function profileById(id) {
  return (PROFILES.profiles || []).find((p) => p.id === id) || null;
}

export function analyzeBoxedTree(root, profileId) {
  const profile = profileById(profileId);
  if (!profile) return [finding('boxed-defense-unknown-profile', 'low', profileId || '', 'No defensive profile is registered for this boxed analyzer.')];
  const files = walk(root);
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
      scanned = scanLiteralContents(f, strings);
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
      const bufferedKinds = new Set(['secret-scan', 'credential-exposure', 'sudoers', 'forensic', 'sbom',
        'attack-definition', 'report-template', 'lsass-indicator', 'graphql-schema', 'ike-config', 'snmp-config']);
      if (bufferedKinds.has(profile.kind) || /sudoers/.test(relLower))
        out.push(finding('boxed-specialized-check-not-verified', 'moderate', f.rel,
          'Literal indicators were checked through EOF. This profile also requires a bounded parser that did not run on this file size.'));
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
        out.push(finding('boxed-sudoers-' + hit.rule, hit.severity, f.rel, hit.detail));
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
