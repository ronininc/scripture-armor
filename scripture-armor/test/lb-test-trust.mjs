// lb-test-trust.mjs — TEST-ONLY trust anchor for Little Brother's entitlement gate. NOT PRODUCTION.
//
// Production LB verifies entitlement receipts against lb-trust-anchor.mjs (the pinned, currently unprovisioned
// production issuer key set, mode 'production', which refuses test key sets). Tests need an issuer they control, so
// this helper REPLACES the lb-trust-anchor.mjs module (only that module) in the current process through
// node:module registerHooks, with a key set generated in-process by firewall/test/mock-issuer.mjs (key ids start
// with TEST-ONLY, label "MOCK ISSUER - NOT PRODUCTION"). Call installTestTrustAnchor() BEFORE the first (dynamic)
// import of any LB module. A child process gets the same through `--import test/lb-test-trust-preload.mjs` with
// LB_TEST_ISSUER_KEYSET set — which is exactly the kind of launch the lb-host CLI refuses for tool runs.
import { registerHooks } from 'node:module';
import { pathToFileURL } from 'node:url';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createMockIssuer } from '../firewall/test/mock-issuer.mjs';
import { ensureDeviceKey } from '../firewall/enrollment.mjs';
import { storeReceipt } from '../firewall/trust.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const ANCHOR_URL = pathToFileURL(path.join(ROOT, 'lb-trust-anchor.mjs')).href;
const SIGNING_URL = pathToFileURL(path.join(ROOT, 'firewall', 'signing.mjs')).href;
let installed = null;
let issuerOffsetS = 0; // lets a test mint a receipt "issued" in the past (an expired receipt must have issuedAt < expiresAt)

export function installTestTrustAnchor({ keysetJson, lapsePolicy = 'refuse-new-assessments' }) {
  if (installed) throw new Error('test trust anchor already installed in this process');
  installed = { keysetJson, lapsePolicy };
  const source = `import { createKeyset } from ${JSON.stringify(SIGNING_URL)};
export const LB_ISSUER_KEYSET = createKeyset(${JSON.stringify(keysetJson)});
export const LB_VERIFY_MODE = 'test';
export const LB_LAPSE_POLICY = ${JSON.stringify(lapsePolicy)};
export const LB_TRUST_ANCHOR_LABEL = 'TEST ANCHOR (hooked in by test/lb-test-trust.mjs) - NOT PRODUCTION';
`;
  registerHooks({
    load(url, context, next) {
      if (url.split('?')[0] === ANCHOR_URL) return { format: 'module', source, shortCircuit: true };
      return next(url, context);
    },
  });
}

/** A mock issuer + its key set, and the anchor installed for it. */
export function setupTestIssuer({ lapsePolicy } = {}) {
  const issuer = createMockIssuer({ now: () => Math.floor(Date.now() / 1000) + issuerOffsetS });
  installTestTrustAnchor({ keysetJson: issuer.keysetJson(), lapsePolicy });
  return issuer;
}

/** Give profileDir a device key and (optionally) a receipt from `issuer`. Returns the device identity. */
export function provisionProfile(profileDir, issuer, receipt = {}) {
  const dev = ensureDeviceKey(profileDir);
  if (receipt !== null) storeReceipt(profileDir, issuedReceipt(issuer, { deviceFingerprint: dev.fingerprint, ...receipt }));
  return dev;
}

/** issuer.receipt(), with issuedAt moved before notBefore when the receipt is minted in the past. */
export function issuedReceipt(issuer, opts) {
  const nowS = Math.floor(Date.now() / 1000);
  issuerOffsetS = opts.notBefore !== undefined && opts.notBefore < nowS ? opts.notBefore - nowS : 0;
  try { return issuer.receipt(opts); } finally { issuerOffsetS = 0; }
}
