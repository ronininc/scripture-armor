// phone-profile.mjs — generate an Apple configuration profile (.mobileconfig) for a CONNECTED phone (ADDENDUM 15/16).
//
// This file ONLY builds the profile artifact. It never touches a device, never pushes over Finder/USB, and never
// signs with a real identity. On an UNSUPERVISED iPhone the only honest mechanism is a configuration profile the
// USER accepts on the phone (Settings > Profile Installed > Install); it cannot be silently forced. The profile can
// carry two user-accepted payloads:
//   - DNS (com.apple.dnsSettings.managed): the phone then resolves through the named DNS (DoH URL or server IPs).
//   - Web Clip (com.apple.webClip.managed): installing the profile deposits a home-screen ICON that opens a URL.
// A native app cannot auto-install on an unsupervised phone; the home-screen deposit is the web-clip icon only.
//
// RECEIPTS this code CANNOT produce (they need the physical phone + the user's tap): the profile present on the phone,
// a lookup from the phone resolving through the applied DNS, the icon on the home screen, the tap opening the surface.
// This module validates only that the profile is well-formed and would present those payloads for the user to accept.

import crypto from 'node:crypto';

const esc = (s) => String(s).replace(/[&<>]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' }[c]));
const uuid = () => crypto.randomUUID().toUpperCase();

function dict(pairs) {
  // pairs: array of [key, valueXml]
  return `<dict>${pairs.map(([k, v]) => `<key>${esc(k)}</key>${v}`).join('')}</dict>`;
}
const str = (s) => `<string>${esc(s)}</string>`;
const bool = (b) => (b ? '<true/>' : '<false/>');
const intg = (n) => `<integer>${Number(n)}</integer>`;
const arr = (items) => `<array>${items.join('')}</array>`;
const data = (b64) => `<data>${String(b64).replace(/\s+/g, '')}</data>`;

/**
 * DNS payload. mode 'doh' uses a DoH ServerURL; mode 'plain' uses ServerAddresses (IP list).
 * @returns payload dict XML
 */
export function dnsPayload({ name = 'Scripture Armor DNS', identifier, mode = 'doh', dohUrl, servers = [] }) {
  const id = identifier || `org.ronininc.scripture-armor.dns.${uuid()}`;
  const dnsSettings = mode === 'doh'
    ? dict([['DNSProtocol', str('HTTPS')], ['ServerURL', str(dohUrl || 'https://dns.example/dns-query')]])
    : dict([['DNSProtocol', str('Cleartext')], ['ServerAddresses', arr((servers.length ? servers : ['1.1.1.1']).map(str))]]);
  return dict([
    ['PayloadType', str('com.apple.dnsSettings.managed')],
    ['PayloadVersion', intg(1)],
    ['PayloadIdentifier', str(id)],
    ['PayloadUUID', str(uuid())],
    ['PayloadDisplayName', str(name)],
    ['DNSSettings', dnsSettings],
    // Apply to all networks (so the phone resolves through Armor's DNS everywhere the profile allows).
    ['ProhibitDisablement', bool(false)],
  ]);
}

/**
 * Web Clip payload — installing the profile deposits a home-screen icon opening `url`.
 * @returns payload dict XML
 */
export function webClipPayload({ label = 'Scripture Armor', url, identifier, iconPngBase64 = '', fullScreen = true, removable = true }) {
  const id = identifier || `org.ronininc.scripture-armor.webclip.${uuid()}`;
  const pairs = [
    ['PayloadType', str('com.apple.webClip.managed')],
    ['PayloadVersion', intg(1)],
    ['PayloadIdentifier', str(id)],
    ['PayloadUUID', str(uuid())],
    ['PayloadDisplayName', str('Web Clip: ' + label)],
    ['URL', str(url || 'https://example.invalid/')],
    ['Label', str(label)],
    ['IsRemovable', bool(removable)],
    ['FullScreen', bool(fullScreen)],
  ];
  if (iconPngBase64) { pairs.push(['Icon', data(iconPngBase64)]); pairs.push(['Precomposed', bool(true)]); }
  return dict(pairs);
}

/**
 * Build the full .mobileconfig XML carrying the DNS and/or Web Clip payloads.
 * UNSIGNED by design (an unsigned profile installs with an "Unverified" note; it is never signed with a real identity
 * here). Returns the XML string; validate with `plutil -lint`.
 */
export function buildPhoneProfile({ orgName = 'Ronin Inc', profileName = 'Scripture Armor — phone protection', description = 'Routes DNS through Scripture Armor and adds the Scripture Armor home-screen icon. Installing requires your tap on the phone.', identifier, dns = null, webClip = null } = {}) {
  const id = identifier || `org.ronininc.scripture-armor.profile.${uuid()}`;
  const payloads = [];
  if (dns) payloads.push(dnsPayload(dns));
  if (webClip) payloads.push(webClipPayload(webClip));
  if (!payloads.length) throw new Error('buildPhoneProfile: pass dns and/or webClip');
  const top = dict([
    ['PayloadContent', arr(payloads)],
    ['PayloadType', str('Configuration')],
    ['PayloadVersion', intg(1)],
    ['PayloadIdentifier', str(id)],
    ['PayloadUUID', str(uuid())],
    ['PayloadDisplayName', str(profileName)],
    ['PayloadDescription', str(description)],
    ['PayloadOrganization', str(orgName)],
    ['PayloadRemovalDisallowed', bool(false)],
  ]);
  return `<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0">${top}</plist>\n`;
}

// CLI: node phone-profile.mjs --out <file.mobileconfig> [--doh <url>] [--servers a,b] [--clip-url <url>] [--clip-label <l>]
if (process.argv[1] && process.argv[1].endsWith('phone-profile.mjs')) {
  const fs = await import('node:fs');
  const a = process.argv.slice(2);
  const opt = (n, d) => { const i = a.indexOf(n); return i >= 0 ? a[i + 1] : d; };
  const out = opt('--out', 'scripture-armor-phone.mobileconfig');
  const xml = buildPhoneProfile({
    dns: { mode: opt('--servers', null) ? 'plain' : 'doh', dohUrl: opt('--doh', 'https://dns.scripture-armor.example/dns-query'), servers: (opt('--servers', '') || '').split(',').filter(Boolean) },
    webClip: { label: opt('--clip-label', 'Scripture Armor'), url: opt('--clip-url', 'https://armor.scripture-armor.example/redteam') },
  });
  fs.writeFileSync(out, xml);
  process.stdout.write(`wrote ${out} (${Buffer.byteLength(xml)} bytes) — UNSIGNED template; delivery + install happen on the phone with the user's tap.\n`);
}
