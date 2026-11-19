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
// redTeamSurfaceHtml is defined below and used by the CLI for the LOCAL (on-device) web clip.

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
export function webClipPayload({ label = 'Scripture Armor', url, localHtml = '', identifier, iconPngBase64 = '', fullScreen = true, removable = true }) {
  if (localHtml) url = 'data:text/html;base64,' + Buffer.from(localHtml, 'utf8').toString('base64');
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
    webClip: opt('--clip-url', null) ? { label: opt('--clip-label', 'Scripture Armor'), url: opt('--clip-url') } : { label: opt('--clip-label', 'Scripture Armor Red Team'), localHtml: redTeamSurfaceHtml({}) },
  });
  fs.writeFileSync(out, xml);
  process.stdout.write(`wrote ${out} (${Buffer.byteLength(xml)} bytes) — UNSIGNED template; delivery + install happen on the phone with the user's tap.\n`);
}

// ───────────────────────────── local (on-device) red-team surface (ADDENDUM 15 item correction) ─────────────────
// A self-contained offline web surface for the home-screen web clip. It loads LOCALLY on the phone from the profile's
// data: URI — no server, no remote URL, no model. Voice uses the phone's built-in Web Speech APIs. A sandboxed web
// clip cannot scan networks or read other apps; the real scanning runs on the paired Mac over the local link.
export function redTeamSurfaceHtml({ orgName = 'Ronin Inc' } = {}) {
  return [
    '<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><meta name="apple-mobile-web-app-capable" content="yes"><title>Scripture Armor Red Team</title>',
    '<style>:root{color-scheme:dark}*{box-sizing:border-box}body{margin:0;background:#020603;color:#cfe7d8;font:15px/1.5 ui-monospace,Menlo,monospace;min-height:100vh;padding:env(safe-area-inset-top) 16px 24px}h1{font:800 20px Georgia,serif;letter-spacing:.12em;margin:18px 0 2px;color:#e7efe9}.by{color:#6b8a78;font-size:11px;letter-spacing:.14em;margin-bottom:16px}.card{border:1px solid #17402a;background:#060d09;border-radius:12px;padding:14px;margin:10px 0}.mic{width:100%;background:linear-gradient(#123a26,#0c2a1b);border:1px solid #2f7a52;color:#8ff5bd;padding:16px;font:700 14px ui-monospace,Menlo,monospace;border-radius:10px;cursor:pointer}.t{display:flex;flex-wrap:wrap;gap:6px}.t span{border:1px solid #28533c;background:#0a1710;color:#8ff0b5;padding:5px 8px;border-radius:6px;font-size:11px}.n{color:#6b8a78;font-size:12px}#out{min-height:40px;color:#8ff5bd}</style></head><body>',
    '<h1>SCRIPTURE ARMOR</h1><div class="by">RED TEAM - ON DEVICE - by ' + orgName + '</div>',
    '<div class="card"><button class="mic" id="mic">● HOLD TO SPEAK</button><div id="out" class="n">Voice uses your iPhone’s built-in speech - no model is loaded.</div></div>',
    '<div class="card"><div class="n" style="margin-bottom:8px">Toolkit (runs on your paired Mac over the local link):</div><div class="t"><span>nuclei</span><span>nmap</span><span>httpx</span><span>katana</span><span>nikto</span><span>sqlmap</span><span>ffuf</span><span>wapiti</span><span>+22 more</span></div></div>',
    '<div class="card n">This surface loaded locally on your phone (no server, no remote page). A sandboxed web clip cannot scan networks or read other apps - scanning runs on the paired Mac; this is the controller + voice side.</div>',
    '<script>var m=document.getElementById("mic"),o=document.getElementById("out");var SR=window.SpeechRecognition||window.webkitSpeechRecognition;var r=null;if(SR){r=new SR();r.onresult=function(e){o.textContent=e.results[0][0].transcript;if(window.speechSynthesis)speechSynthesis.speak(new SpeechSynthesisUtterance("Heard: "+e.results[0][0].transcript));};}m.onclick=function(){if(r){o.textContent="Listening...";try{r.start();}catch(e){}}else{o.textContent="Speech recognition is not available on this device.";}};<\/script>',
    '</body></html>',
  ].join('');
}
