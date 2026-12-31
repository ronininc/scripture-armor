// Test-only contract shared by the default and estate batteries. The one
// hosted DNS Shield template is an approved fallback profile, not a generated
// profile: its ServerURL must retain the exact unmaterialized token marker.
import fs from 'node:fs';
import path from 'node:path';

const SHIELD_TEMPLATE = 'dns-shield.mobileconfig.template';
const SHIELD_URL = 'https://scripture-dns-shield.robbiebrown2026.workers.dev/dns-query/__DOH_TOKEN__';
const APPLE_DTD = 'http://www.apple.com/DTDs/PropertyList-1.0.dtd';
const placeholderHost = (host) => host === 'example-loop.invalid' || host.endsWith('.example-loop.invalid');

export function dnsTemplateIsSafe(name, text) {
  const isShield = name === SHIELD_TEMPLATE;
  if (isShield) {
    const profile = text.replace(/<!--[\s\S]*?-->/g, '');
    const serverUrls = [...profile.matchAll(/<key>ServerURL<\/key>\s*<string>([^<]*)<\/string>/g)];
    if (serverUrls.length !== 1 || serverUrls[0][1] !== SHIELD_URL) return false;
  } else if (!text.includes('example-loop.invalid')) return false;

  for (const match of text.matchAll(/https?:\/\/[^\s/"'<>]+[^\s"'<>]*/g)) {
    const value = match[0];
    let url;
    try { url = new URL(value); } catch { return false; }
    if (url.username || url.password) return false;
    if (value === APPLE_DTD || (isShield && value === SHIELD_URL)) continue;
    if (!placeholderHost(url.hostname)) return false;
  }
  return true;
}

export function dnsTemplatesHaveOnlyPlaceholders(dnsDir) {
  const files = fs.readdirSync(dnsDir).filter((f) => fs.statSync(path.join(dnsDir, f)).isFile());
  return {
    count: files.length,
    ok: files.length >= 5 && files.includes(SHIELD_TEMPLATE) &&
      files.every((f) => dnsTemplateIsSafe(f, fs.readFileSync(path.join(dnsDir, f), 'utf8'))),
  };
}
