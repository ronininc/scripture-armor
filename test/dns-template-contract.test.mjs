import test from 'node:test';
import assert from 'node:assert/strict';
import { dnsTemplateIsSafe } from './dns-template-contract.mjs';

const name = 'dns-shield.mobileconfig.template';
const endpoint = 'https://scripture-dns-shield.robbiebrown2026.workers.dev/dns-query/__DOH_TOKEN__';
const profile = (url) => `<key>ServerURL</key><string>${url}</string>`;

test('only the named Shield template may carry the exact unmaterialized hosted URL', () => {
  assert.equal(dnsTemplateIsSafe(name, profile(endpoint)), true);
  assert.equal(dnsTemplateIsSafe(name, profile(endpoint.replace('__DOH_TOKEN__', 'materialized-test-only-token'))), false);
  assert.equal(dnsTemplateIsSafe(name, profile(endpoint) + profile(endpoint)), false);
  assert.equal(dnsTemplateIsSafe(name, '<!-- ' + profile(endpoint) + ' -->'), false);
  assert.equal(dnsTemplateIsSafe(name, '<!-- ' + profile(endpoint) + ' -->' + profile('https://unapproved.invalid')), false);
  assert.equal(dnsTemplateIsSafe('other.mobileconfig', 'example-loop.invalid ' + profile(endpoint)), false);
  assert.equal(dnsTemplateIsSafe(name, profile(endpoint) + ' https://unapproved.invalid'), false);
});

test('ordinary profiles must retain placeholders and reject credentialed or lookalike hosts', () => {
  assert.equal(dnsTemplateIsSafe('linux-resolved.conf', 'dns.example-loop.invalid'), true);
  assert.equal(dnsTemplateIsSafe('windows-doh.md', 'https://dns.example-loop.invalid/dns-query'), true);
  assert.equal(dnsTemplateIsSafe('windows-doh.md', 'https://dns.example-loop.invalid.other.invalid/dns-query'), false);
  assert.equal(dnsTemplateIsSafe('windows-doh.md', 'example-loop.invalid https://user:pass@dns.example-loop.invalid'), false);
});
