/** Redeem the one-time ?launch= nonce into an HttpOnly session cookie for API tests. */
export async function redeemDashboardSession(server, origin) {
  const nonce = server.armorLaunchNonce;
  if (!nonce) throw new Error('armorLaunchNonce already consumed or missing');
  const response = await fetch(`${origin}/?launch=${encodeURIComponent(nonce)}`, { redirect: 'manual' });
  if (response.status !== 302) throw new Error(`launch redeem expected 302, got ${response.status}`);
  const setCookie = response.headers.get('set-cookie') || '';
  const match = /^(armor_ui_session=[^;]+)/.exec(setCookie);
  if (!match) throw new Error('launch redeem missing armor_ui_session Set-Cookie');
  return match[1];
}

export function sessionHeaders(cookie, origin, extra = {}) {
  return { cookie, origin, 'content-type': 'application/json', ...extra };
}
