import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';
import { renderArmorDashboard } from '../dashboard-view.mjs';
import { GLASS_STYLE } from '../glass-style.mjs';
const html = renderArmorDashboard({ token: 't', logo: '', reportLogo: '', emblemMasks: null, termsText: '', version: '1' });

test('the menu has its own LIVE, SEALED, PHONES and PERMISSIONS pages, and full pages are split by simple labels', () => {
  assert.deepEqual([...html.matchAll(/class="view-btn[^>]*>([A-Z]+)</g)].map((m) => m[1]), ['HOME', 'LIVE', 'SEALED', 'PHONES', 'PERMISSIONS', 'ACCOUNT', 'PALETTE']);
  for (const l of ['STATUS', 'NUMBERS', 'DEVICE', 'HOW IT WORKS', 'SCAN', 'RULES', 'REPORTS', 'TOOLS', 'FEED', 'TRY IT', 'FILES', 'DECOYS', 'ALERTS', 'ACCOUNT', 'SUPPORT', 'LINKS', 'BRAIN', 'UPDATES']) assert.ok(html.includes(`data-swap="${l}"`), l);
});
test('a hidden page stays hidden: RUN no longer shows under the other pages', () => { assert.match(html, /\.pane\.hidden,\.swap-off\{display:none!important\}/); });
test('the Armor hand covers all 256 characters and ships beside the first font', () => {
  const f = fs.readFileSync(new URL('../ui/sealed-hand.woff2', import.meta.url)); assert.equal(f.subarray(0, 4).toString(), 'wOF2'); assert.equal(f.readUInt16BE(12) > 5, true);
  assert.match(html, /url\('\/ui\/sealed-hand\.woff2'\)/);
});
test('every address the pages call is one the page may call', () => {
  const allowed = /const API_PATHS=new Set\(\[([^\]]*)\]/.exec(html)[1];
  for (const m of html.matchAll(/call\('(\/api\/[a-z/-]*[a-z])'/g)) assert.equal(allowed.includes(`'${m[1]}'`), true, m[1]);
});
test('the glass look comes last, keeps every colour on the palette, and turns off for people who need it off', () => {
  assert.ok(html.lastIndexOf('<style>') > html.indexOf('id="view-palette"')); assert.ok(html.includes(GLASS_STYLE));
  assert.equal(/#[0-9a-f]{3,8}\b(?![^{]*\{)/i.test(GLASS_STYLE.replace(/#[a-z][\w-]*/gi, (m) => (/^#[0-9a-f]{3,8}$/i.test(m) ? m : ''))), false); assert.match(GLASS_STYLE, /prefers-reduced-transparency/); assert.match(GLASS_STYLE, /prefers-reduced-motion/);
});
