// Companion host/network policy shared by the Mac phone companion and its tests.
// Phones may reach a Mac on private LAN (RFC1918, loopback, link-local) or on the
// private Headscale / Tailscale mesh (CGNAT 100.64.0.0/10 and Tailscale IPv6 ULA
// fd7a:115c:a1e0::/48), over Wi-Fi or cellular/eSIM. Arbitrary public IPs and
// public internet hostnames stay refused.

const IPV4 = /^(?:\d{1,3}\.){3}\d{1,3}$/;

export function normalizeCompanionAddress(raw) {
  let addr = String(raw ?? '').trim().toLowerCase();
  if (!addr) return '';
  if (addr.startsWith('[') && addr.endsWith(']')) addr = addr.slice(1, -1);
  const zone = addr.indexOf('%');
  if (zone >= 0) addr = addr.slice(0, zone);
  if (addr.startsWith('::ffff:')) {
    const mapped = addr.slice(7);
    if (IPV4.test(mapped)) return mapped;
  }
  return addr;
}

export function parseIpv4(host) {
  const h = normalizeCompanionAddress(host);
  if (!IPV4.test(h)) return null;
  const parts = h.split('.').map((p) => Number(p));
  if (parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return parts;
}

export function isLoopbackIpv4(parts) {
  return parts[0] === 127;
}

export function isRfc1918Ipv4(parts) {
  const [a, b] = parts;
  if (a === 10) return true;
  if (a === 192 && b === 168) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  return false;
}

export function isLinkLocalIpv4(parts) {
  return parts[0] === 169 && parts[1] === 254;
}

/** Headscale / Tailscale CGNAT mesh: 100.64.0.0/10. */
export function isCgnatIpv4(parts) {
  return parts[0] === 100 && parts[1] >= 64 && parts[1] <= 127;
}

export function isCompanionAllowedIpv4(host) {
  const parts = parseIpv4(host);
  if (!parts) return false;
  return isLoopbackIpv4(parts) || isRfc1918Ipv4(parts) || isLinkLocalIpv4(parts) || isCgnatIpv4(parts);
}

function ipv6Bytes(host) {
  const h = normalizeCompanionAddress(host);
  if (!h.includes(':')) return null;
  try {
    const url = new URL(`http://[${h}]/`);
    if (!url.hostname) return null;
  } catch {
    return null;
  }
  // Expand via a WHATWG URL hostname, then parse hextets. Node keeps IPv6 compressed.
  let expanded;
  try {
    expanded = new URL(`http://[${h}]/`).hostname.replace(/^\[|\]$/g, '');
  } catch {
    return null;
  }
  if (expanded.startsWith('::ffff:')) {
    const mapped = expanded.slice(7);
    if (IPV4.test(mapped)) return { mapped };
  }
  const halves = expanded.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  if (left.some((p) => !/^[0-9a-f]{1,4}$/.test(p)) || right.some((p) => !/^[0-9a-f]{1,4}$/.test(p))) return null;
  const fill = 8 - left.length - right.length;
  if (halves.length === 1 && left.length !== 8) return null;
  if (halves.length === 2 && fill < 0) return null;
  const hextets = halves.length === 1 ? left : [...left, ...Array(fill).fill('0'), ...right];
  if (hextets.length !== 8) return null;
  const bytes = [];
  for (const hex of hextets) {
    const n = Number.parseInt(hex, 16);
    bytes.push((n >> 8) & 0xff, n & 0xff);
  }
  return { bytes };
}

export function isCompanionAllowedIpv6(host) {
  const parsed = ipv6Bytes(host);
  if (!parsed) return false;
  if (parsed.mapped) return isCompanionAllowedIpv4(parsed.mapped);
  const b = parsed.bytes;
  // ::1 loopback
  if (b.every((v, i) => (i < 15 ? v === 0 : v === 1))) return true;
  // fe80::/10 link-local
  if (b[0] === 0xfe && (b[1] & 0xc0) === 0x80) return true;
  // fd7a:115c:a1e0::/48 Tailscale / Headscale ULA
  if (b[0] === 0xfd && b[1] === 0x7a && b[2] === 0x11 && b[3] === 0x5c && b[4] === 0xa1 && b[5] === 0xe0) return true;
  return false;
}

export function isCompanionAllowedAddress(host) {
  const addr = normalizeCompanionAddress(host);
  if (!addr) return false;
  if (addr.includes(':')) return isCompanionAllowedIpv6(addr);
  return isCompanionAllowedIpv4(addr);
}

function isAllowedHostname(host) {
  const h = normalizeCompanionAddress(host);
  if (h === 'localhost') return true;
  if (h.endsWith('.local') && h.length > '.local'.length && !h.includes('..')) return true;
  // MagicDNS used by the Mac companion when Tailscale / Headscale is up.
  if (h.endsWith('.ts.net') && h.length > '.ts.net'.length && !h.includes('..')) return true;
  return false;
}

/** Pairing / advertised Mac host: private LAN or mesh address, .local, or .ts.net. */
export function isCompanionAllowedHost(host) {
  const h = normalizeCompanionAddress(host);
  if (!h) return false;
  if (isCompanionAllowedAddress(h)) return true;
  if (parseIpv4(h) || h.includes(':')) return false;
  return isAllowedHostname(h);
}

/** Incoming phone peer on the Mac companion: private LAN or mesh address only. */
export function isCompanionAllowedPeer(remoteAddress) {
  return isCompanionAllowedAddress(remoteAddress);
}

export function companionHostRefusal(host) {
  if (isCompanionAllowedHost(host)) return null;
  return 'pair on local LAN or private Headscale/Tailscale mesh only; public internet hosts are refused';
}

export function pickCompanionLanAddress(addresses) {
  const ipv4 = (addresses || []).filter((a) => a && (a.family === 'IPv4' || a.family === 4) && !a.internal).map((a) => a.address);
  const rfc1918 = ipv4.find((ip) => {
    const parts = parseIpv4(ip);
    return parts && isRfc1918Ipv4(parts);
  });
  if (rfc1918) return rfc1918;
  const mesh = ipv4.find((ip) => {
    const parts = parseIpv4(ip);
    return parts && isCgnatIpv4(parts);
  });
  if (mesh) return mesh;
  const link = ipv4.find((ip) => {
    const parts = parseIpv4(ip);
    return parts && isLinkLocalIpv4(parts);
  });
  return link || '127.0.0.1';
}
