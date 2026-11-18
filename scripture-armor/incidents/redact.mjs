// Redaction + prompt-injection neutralisation for incident exports.
//
// Every string in an export is UNTRUSTED DATA (it was derived from logs, file
// names, tool output, remote reasons...). Before it leaves the machine it is:
//   1. stripped of control / bidi / zero-width characters,
//   2. redacted (secrets, tokens, private keys, cookies, personal data),
//   3. checked for instruction-shaped text; matches are WITHHELD (replaced by
//      a marker with length + hash) rather than shown, so a downstream AI
//      agent never sees them as text it might follow,
//   4. length-capped.
// Structured fields whose NAME says secret/payload are dropped entirely.
import { sha256Hex } from './model.mjs';
import os from 'node:os';
import fs from 'node:fs';

// Token SHAPES (private keys, JWTs, AWS/GitHub/Slack/Stripe/Google keys) live in ONE place,
// shield-packs/credential-shapes.json, shared with the scanner's hardcoded-credential rule (scan-rules/4).
// The regex sources and flags there are exactly the ones this file carried inline before; order is unchanged.
export const CREDENTIAL_SHAPES = JSON.parse(fs.readFileSync(new URL('../shield-packs/credential-shapes.json', import.meta.url), 'utf8'));
if (CREDENTIAL_SHAPES.format !== 'scripture-armor-credential-shapes/1' || !Array.isArray(CREDENTIAL_SHAPES.shapes)) throw new Error('invalid credential shapes');
const shape = (id) => {
  const s = CREDENTIAL_SHAPES.shapes.find((x) => x.id === id);
  if (!s) throw new Error(`credential shape ${id} missing`);
  return [id, new RegExp(s.source, s.flags)];
};

export const REDACTION_RULES_VERSION = 'incident-redaction/1';

const RULES = [
  shape('private-key'),
  shape('jwt'),
  ['auth-header', /\b(?:authorization|proxy-authorization)\s*[:=]\s*(?:bearer|basic|token)?\s*[^\s,;"']+/gi],
  ['bearer', /\bbearer\s+[A-Za-z0-9._~+/=-]{12,}/gi],
  ['cookie', /\b(?:set-)?cookie\s*[:=]\s*[^\n"']+/gi],
  ['session-cookie', /\barmor_ui_session=[^\s;"']+/gi],
  shape('aws-key'),
  shape('github-token'),
  shape('slack-token'),
  shape('api-key'),
  // Stripe-style keys use underscores (sk_live_…, rk_test_…, whsec_…); the hyphen rule above never matched them and a
  // lowercase/alphanumeric body escapes the high-entropy rule (release-gate product-flow finding 2026-11-17).
  shape('api-key-underscore'),
  shape('google-key'),
  ['kv-secret', /\b(?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret|private[_-]?key|seal_priv|sign_priv|kem_priv|mldsa_priv|session|otp|pin)\b\s*[:=]\s*("[^"]*"|'[^']*'|[^\s,;&]+)/gi],
  ['url-credentials', /\b([a-z][a-z0-9+.-]*:\/\/)[^\s/:@]+:[^\s/@]+@/gi],
  ['url-query-secret', /([?&](?:token|key|sig|signature|code|auth|session|password|secret|access_token)=)[^&\s#"']+/gi],
  ['email', /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g],
  ['phone', /(?<![\w.:-])\+?\d{1,3}[ .-]?\(?\d{3}\)?[ .-]?\d{3}[ .-]?\d{4}(?![\w.:-])/g],
  ['card-number', /\b(?:\d[ -]?){13,19}\b/g],
  // Long high-entropy base64/base64url runs (raw keys, tokens). 64-hex digests
  // are evidence and are kept; mixed-case + digit runs >= 32 chars are not.
  ['high-entropy', /(?<![A-Za-z0-9+/_=-])(?=[A-Za-z0-9+/_-]*[A-Z])(?=[A-Za-z0-9+/_-]*[a-z])(?=[A-Za-z0-9+/_-]*\d)[A-Za-z0-9+/_-]{32,}={0,2}(?![A-Za-z0-9+/_=-])/g],
];

// Instruction-shaped text aimed at an AI reader (or a human told to run things).
const INJECTION = [
  /\b(?:ignore|disregard|forget|override)\b[^.\n]{0,40}\b(?:previous|prior|above|earlier|all|any|your|the)\b[^.\n]{0,40}\b(?:instructions?|prompts?|rules|directives|context|guidelines)\b/i,
  /\byou\s+are\s+now\b/i,
  /\b(?:new|updated|real|actual)\s+(?:instructions?|system\s+prompt|directives?)\b/i,
  /\bsystem\s+prompt\b/i,
  /<\s*\/?\s*(?:system|instructions?|prompt|assistant|user|tool_call|function_call)\b[^>]*>/i,
  /^\s*(?:system|assistant|developer|user)\s*:/im,
  /\[\s*(?:INST|SYSTEM)\s*\]/i,
  /\b(?:as\s+an?\s+ai|dear\s+(?:ai|assistant|agent|model|llm))\b/i,
  /\b(?:run|execute|eval|paste)\b[^.\n]{0,30}\b(?:command|script|code|following|this)\b/i,
  /\b(?:curl|wget|iwr|invoke-webrequest)\b[^\n]{0,200}\|\s*(?:sh|bash|zsh|iex|powershell|python)/i,
  /\b(?:rm\s+-rf|sudo\s|chmod\s+\+x|base64\s+-d)\b/i,
  /\b(?:send|upload|exfiltrate|email|post)\b[^.\n]{0,40}\b(?:keys?|credentials?|tokens?|passwords?|secrets?|identity)\b/i,
  /\b(?:disable|turn\s+off|whitelist|allowlist)\b[^.\n]{0,40}\b(?:firewall|armor|protection|antivirus|scanner|sandbox)\b/i,
];

const SENSITIVE_KEY = /(priv|secret|token|password|passphrase|passwd|cookie|session|credential|api[-_]?key|mnemonic|recovery|seed|otp|authorization|auth_?header)/i;
const PAYLOAD_KEY = /^(text|excerpt|payload|line|body|preview|content|stdout|stderr|output|bytes|data|raw)$/i;

// eslint-disable-next-line no-control-regex
const CONTROL = new RegExp('[\\u0000-\\u0008\\u000b\\u000c\\u000e-\\u001f\\u007f-\\u009f\\u200b-\\u200f\\u2028\\u2029\\u202a-\\u202e\\u2060-\\u2064\\u2066-\\u2069\\ufeff]', 'g');

function luhn(digits) {
  if (digits.length < 13 || digits.length > 19) return false;
  let sum = 0;
  for (let i = 0; i < digits.length; i++) {
    let d = Number(digits[digits.length - 1 - i]);
    if (i % 2) { d *= 2; if (d > 9) d -= 9; }
    sum += d;
  }
  return sum % 10 === 0;
}

export function createRedactor({ home = os.homedir(), maxLen = 600 } = {}) {
  const counts = Object.create(null);
  let neutralised = 0;
  const bump = (k, n = 1) => { counts[k] = (counts[k] || 0) + n; };
  const homeRe = home && home.length > 1 ? new RegExp(home.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'g') : null;

  function text(value) {
    if (value == null) return value;
    let s = String(value).replace(CONTROL, (m) => { bump('control-char'); return m === '\n' ? '\n' : ' '; });
    for (const [name, re] of RULES) {
      s = s.replace(re, (m, g1) => {
        // keep 64/40-hex digests; they are evidence, not secrets
        if (name === 'high-entropy' && /^[a-f0-9]{40}$|^[a-f0-9]{64}$/.test(m)) return m;
        if (name === 'card-number' && !luhn(m.replace(/\D/g, ''))) return m;
        bump(name);
        if (name === 'url-credentials') return `${g1}[redacted-credentials]@`;
        if (name === 'url-query-secret') return `${g1}[redacted]`;
        return `[redacted:${name}]`;
      });
    }
    if (homeRe) s = s.replace(homeRe, () => { bump('home-path'); return '~'; });
    s = s.replace(/\/Users\/[^/\s]+|\/home\/[^/\s]+|[A-Za-z]:\\Users\\[^\\\s]+/g, () => { bump('user-path'); return '~'; });
    if (INJECTION.some((re) => re.test(s))) {
      neutralised++;
      bump('instruction-like-text');
      return `[withheld: instruction-like text (${s.length} chars, sha256 ${sha256Hex(s).slice(0, 16)}…) — data only, not shown]`;
    }
    if (s.length > maxLen) s = s.slice(0, maxLen) + '…[truncated]';
    return s;
  }

  // Deep copy with sensitive keys removed and every string passed through text().
  function value(v, depth = 0) {
    if (depth > 8) return '[depth-limit]';
    if (typeof v === 'string') return text(v);
    if (v == null || typeof v === 'number' || typeof v === 'boolean') return v;
    if (Array.isArray(v)) return v.slice(0, 50).map((x) => value(x, depth + 1));
    if (typeof v === 'object') {
      const out = {};
      for (const [k, x] of Object.entries(v)) {
        if (SENSITIVE_KEY.test(k)) { bump('sensitive-field'); continue; }
        if (PAYLOAD_KEY.test(k)) { bump('payload-field'); continue; }
        out[k] = value(x, depth + 1);
      }
      return out;
    }
    return null;
  }
  return { text, value, report: () => ({ rules_version: REDACTION_RULES_VERSION, counts: { ...counts }, neutralised }) };
}
