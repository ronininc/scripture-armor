// Foundation snapshot retired (2026-11-17 signed-entitlement pass): the original snapshot verified the UNSIGNED
// ronin.armor-entitlement/v1 answer. There is exactly ONE entitlement client — the live module — so this path
// re-exports it rather than keeping a second (weaker) verifier.
export * from '../../entitlement-client.mjs';
