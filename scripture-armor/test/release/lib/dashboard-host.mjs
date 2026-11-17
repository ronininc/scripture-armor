#!/usr/bin/env node
// TEST-ONLY dashboard host (owner Keychain hold 2026-11-17). Serves the PACKAGED app's own dashboard
// (<armorDir>/dashboard.mjs createArmorDashboard) on the app's bundled node, 127.0.0.1, ephemeral port, with the
// per-launch native proof + review token read from stdin exactly as the native app hands them over.
// Difference from the app's launch (dashboard.mjs main): sessionStore is null instead of createAccountSessionStore(),
// because the real store reads/writes the user's login Keychain via /usr/bin/security (temp HOME does not isolate it),
// and deviceProtection stays off (no whole-device scan). Account-session persistence is therefore not exercised here.
//   node dashboard-host.mjs <armorDir> <identityDir>
import './keychain-tripwire.mjs';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const [A0, identityDir] = process.argv.slice(2);
const A = fs.realpathSync(A0);
const secrets = await new Promise((resolve) => { let buf = ''; process.stdin.setEncoding('utf8');
  process.stdin.on('data', (d) => { buf += d; const i = buf.indexOf('\n'); if (i >= 0) { process.stdin.pause(); try { resolve(JSON.parse(buf.slice(0, i))); } catch { resolve({}); } } });
  process.stdin.on('end', () => { try { resolve(JSON.parse(buf)); } catch { resolve({}); } }); });
const { createArmorDashboard } = await import(pathToFileURL(path.join(A, 'dashboard.mjs')).href);
const server = createArmorDashboard({ deviceProtection: false, nativeReviewToken: secrets.nativeReviewToken || null, nativeProof: secrets.nativeProof || null, sessionStore: null, identityDir });
server.listen(0, '127.0.0.1', () => {
  console.log(`Scripture Armor UI: http://127.0.0.1:${server.address().port}/?launch=${server.armorLaunchNonce}`);
});
process.on('SIGTERM', () => server.close(() => process.exit(0)));
