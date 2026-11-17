// TEST-ONLY preload (node --import): installs the test trust anchor from LB_TEST_ISSUER_KEYSET. NOT PRODUCTION.
import { installTestTrustAnchor } from './lb-test-trust.mjs';
if (process.env.LB_TEST_ISSUER_KEYSET) installTestTrustAnchor({ keysetJson: JSON.parse(process.env.LB_TEST_ISSUER_KEYSET), lapsePolicy: process.env.LB_TEST_LAPSE_POLICY || 'refuse-new-assessments' });
