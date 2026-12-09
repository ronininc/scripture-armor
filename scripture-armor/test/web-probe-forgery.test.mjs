// PR #23 review P1/P2 (2026-12-08): page-world probe messages must not drive
// firewall blocks unless the native probe corroborated the destination, and
// URL-less watcher events (eval, permission) must survive the native guard.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { compileWebTestFindings } from '../web-test-findings.mjs';
import { condemnedHosts, heldHosts, recordBlocklistVerdicts, readBlocklistLog } from '../blocklist-feed.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const temp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'armor-probe-forgery-'));
// Never let a test stage a real pf reload: point the drop-box at a path that does not exist.
process.env.SCRIPTURE_ARMOR_PF_STAGING_DIR = path.join(os.tmpdir(), 'armor-probe-forgery-no-dropbox-' + process.pid);
const probe = (events, requests = []) => ({ schema: 'scripture-armor.web-probe/1', url: 'https://page.example/', finalUrl: 'https://page.example/', requests, events, coverage: {} });
const lookup = async () => [{ address: '203.0.113.7' }];

test('a forged, uncorroborated page-hook data-send is reported but never blocked', async () => {
  const { findings } = compileWebTestFindings(probe([{ kind: 'data-send', url: 'https://victim.example/', source: 'page-hook', corroborated: false }]));
  const f = findings.find((x) => x.rule === 'web-data-sent-offsite');
  assert.ok(f, 'the finding is still reported');
  assert.equal(f.evidence, 'page-hook'); assert.equal(f.corroborated, false);
  assert.deepEqual(condemnedHosts(findings, 'https://page.example/'), []);
  assert.deepEqual(heldHosts(findings).map((h) => h.host), ['victim.example']);
  const dir = temp();
  const result = await recordBlocklistVerdicts({ identityDir: dir, target: 'https://page.example/', findings, lookup });
  assert.deepEqual(result.added, []);
  assert.equal(result.held[0].host, 'victim.example');
  assert.equal(readBlocklistLog(dir).count, 0);
  assert.equal(fs.existsSync(path.join(dir, 'blocklist-feed.json')), false);
});

test('events from older probes with no provenance are treated as uncorroborated page telemetry', () => {
  const { findings } = compileWebTestFindings(probe([{ kind: 'form-submit', url: 'https://victim.example/collect' }]));
  assert.deepEqual(condemnedHosts(findings, 'https://page.example/'), []);
});

test('a corroborated data-send still condemns its host', async () => {
  const { findings } = compileWebTestFindings(probe([{ kind: 'data-send', url: 'https://exfil.example/x', source: 'page-hook', corroborated: true }]));
  assert.deepEqual(condemnedHosts(findings, 'https://page.example/').map((h) => h.host), ['exfil.example']);
  const result = await recordBlocklistVerdicts({ identityDir: temp(), target: 'https://page.example/', findings, lookup });
  assert.deepEqual(result.added.map((e) => e.cidr), ['203.0.113.7/32']);
  assert.equal(result.reload.requested, false);
});

test('native events (redirect, download) are corroborated by construction', () => {
  const { findings } = compileWebTestFindings(probe([{ kind: 'download', url: 'https://dl.example/f.bin', source: 'native' }]));
  const f = findings.find((x) => x.rule === 'web-download-triggered');
  assert.equal(f.evidence, 'native'); assert.equal(f.corroborated, true);
});

test('URL-less runtime-code (kind "eval") and permission events compile into findings', () => {
  const { findings } = compileWebTestFindings(probe([{ kind: 'eval', source: 'page-hook' }, { kind: 'permission', detail: 'geolocation', source: 'page-hook' }]));
  assert.ok(findings.some((f) => f.rule === 'web-code-built-at-runtime'));
  assert.ok(findings.some((f) => f.rule === 'web-permission-requested'));
});

test('WebProbe.swift authenticates watcher messages and reads the census from an isolated world', () => {
  const source = fs.readFileSync(path.join(ROOT, 'mac', 'WebProbe.swift'), 'utf8');
  assert.match(source, /__ARMOR_PROBE_NONCE__/);
  assert.match(source, /SecRandomCopyBytes/);
  assert.match(source, /constantTimeEqual\(nonce, probeNonce\)/);
  assert.match(source, /evaluateJavaScript\(censusScript, in: nil, in: WebProbe\.probeWorld\)/);
  assert.doesNotMatch(source, /window\.__armorCensus/);
  assert.doesNotMatch(source, /guard let type = body\["type"\] as\? String, let url = body\["url"\]/);
});

test('WebProbe corroboration logic: only census-matched or native destinations count', { skip: process.platform !== 'darwin' && 'needs swiftc on macOS' }, () => {
  const dir = temp();
  fs.writeFileSync(path.join(dir, 'main.swift'), `
import Foundation
let census: Set<String> = ["https://cdn.example/a.js", "https://exfil.example/x"]
let nav: Set<String> = ["https://forms.example/post"]
let out = WebProbe.corroborate(events: [
  ["kind": "data-send", "url": "https://victim.example/", "source": "page-hook"],
  ["kind": "data-send", "url": "https://exfil.example/x", "source": "page-hook"],
  ["kind": "form-submit", "url": "https://forms.example/post", "source": "page-hook"],
  ["kind": "eval", "source": "page-hook"],
  ["kind": "redirect", "url": "https://elsewhere.example/", "source": "native"],
], censusURLs: census, navigationURLs: nav)
print(out.map { ($0["corroborated"] as? Bool) == true ? "1" : "0" }.joined())
print(WebProbe.constantTimeEqual("abc", "abc") && !WebProbe.constantTimeEqual("abc", "abd") && !WebProbe.constantTimeEqual("abc", "abcd") ? "eq-ok" : "eq-bad")
`);
  const bin = path.join(dir, 'probe-check');
  execFileSync('swiftc', ['-j', '1', path.join(ROOT, 'mac', 'WebProbe.swift'), path.join(dir, 'main.swift'), '-o', bin], { stdio: 'pipe' });
  const lines = execFileSync(bin, { encoding: 'utf8' }).trim().split('\n');
  assert.deepEqual(lines, ['01101', 'eq-ok']);
});
