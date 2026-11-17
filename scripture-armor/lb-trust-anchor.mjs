// lb-trust-anchor.mjs — the ONE place Armor's entitlement checks take their trust roots from, and Little Brother its
// lapse policy (2026-11-17). Since the signed-entitlement pass, entitlement-client.mjs (the online membership check
// behind account-session verifyEntitlement and the dashboard's membership line) uses LB_ISSUER_KEYSET/LB_VERIFY_MODE
// from here too: one anchor for every entitlement decision. Nothing here is configurable by a caller: there is no parameter, environment variable or CLI flag
// that changes these values. A release pass changes them by editing this file (which BUNDLE.json pins and the macOS
// app signature seals).
//
//  * LB_ISSUER_KEYSET — the pinned entitlement-receipt issuer keys. It IS Armor's firewall production key set
//    (firewall/signing.mjs PRODUCTION_ISSUER_KEYSET): one issuer, one pin, for vault/firewall and LB alike. No
//    production issuer key has been provisioned yet, so today every LB entitlement check fails closed with
//    'issuer-key-not-provisioned' (honest refusal; there is no unsigned fallback).
//  * LB_VERIFY_MODE — always 'production', which refuses any key set marked test:true.
//  * LB_LAPSE_POLICY — the named policy switch for a LAPSED (expired, not revoked) membership trying to start a NEW
//    Little Brother assessment. See lb-entitlement.mjs and LB-OWNERSHIP.md "Lapse policy". Values:
//      'refuse-new-assessments' (default; conservative reading of product.json licenceRule)
//      'allow-new-assessments'
//    Either way a lapse never touches already-running vault/firewall protection (the LB gate does not read or write
//    any of their state other than the shared clock high-water mark).
//
// Tests replace this module (only this module) with a TEST anchor through node:module registerHooks; see
// test/lb-test-trust.mjs. The lb-host CLI refuses to run tools when the Node process was started with module-loading
// flags (--import/--require/--loader/…) in its argv or NODE_OPTIONS, so a caller cannot do the same to a CLI run.
import { PRODUCTION_ISSUER_KEYSET } from './firewall/signing.mjs';

export const LB_ISSUER_KEYSET = PRODUCTION_ISSUER_KEYSET;
export const LB_VERIFY_MODE = 'production';
export const LB_LAPSE_POLICY = 'refuse-new-assessments';
export const LB_TRUST_ANCHOR_LABEL = 'production (pinned in lb-trust-anchor.mjs)';
