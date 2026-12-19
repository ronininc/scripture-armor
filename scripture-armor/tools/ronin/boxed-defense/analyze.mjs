// Ronin boxed defensive analysis — static inspection of files already
// staged inside the PQC-sealed isolation box. This module never executes
// a third-party binary, never opens a network socket, never dumps a
// credential value, and never writes outside the box.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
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

function readText(abs, max = 1024 * 1024) {
  try {
    const b = fs.readFileSync(abs);
    return b.length > max ? null : b.toString('utf8');
  } catch { return null; }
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
    const text = f.st.size < 1024 * 1024 ? readText(f.abs) : null;
    if (!text) continue;
    const lower = text.toLowerCase();
    for (const ind of strings) {
      if (lower.includes(ind)) {
        out.push(finding('boxed-string-indicator', 'moderate', f.rel, `${profile.replaces} artifact string indicator present in boxed text. Static inspection only.`));
      }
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
