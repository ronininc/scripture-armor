import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { stageStandaloneSources } from '../build-standalone.mjs';
import { createLoopbackClient } from './loopback-http.mjs';

const root = fileURLToPath(new URL('..', import.meta.url));
const fixtures = new Map([
  ['greeting.js', { bytes: 'export function greeting() {\n  return "Hello, Scripture Armor."\n}\n', format: 'Source text · source' }],
  ['benign.txt', { bytes: 'Scripture Armor benign seal and open acceptance fixture.\n', format: 'Text · data' }],
]);
const tools = ['format-inspection', 'source-scan', 'rea-inspection'];

test('packaged native file route streams real worker outcomes into the same-run terminal and findings report', {
  skip: process.platform !== 'darwin' && 'Requires the packaged macOS Seatbelt lane',
  timeout: 30000,
}, async () => {
  const temp = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'armor-packaged-native-review-')));
  const packaged = process.env.ARMOR_REVIEW_APP;
  const bundle = packaged ? path.join(packaged, 'Contents', 'Resources', 'armor') : path.join(temp, 'bundle');
  let server;
  try {
    if (!packaged) stageStandaloneSources(bundle, { reaDir: path.join(root, '..', 'lib') });
    const { createArmorDashboard } = await import(pathToFileURL(path.join(bundle, 'dashboard.mjs')));
    const { attachReviewControls } = await import(pathToFileURL(path.join(bundle, 'review-controls.mjs')));
    const scope = path.join(temp, 'scope');
    fs.mkdirSync(scope);
    const now = Math.floor(Date.now() / 1000);
    const nativeToken = 'e'.repeat(64);
    const json = (value, status = 200, headers = {}) => new Response(JSON.stringify(value), {
      status, headers: { 'content-type': 'application/json', ...headers },
    });
    server = createArmorDashboard({
      identityDir: path.join(temp, 'identity'), nativeReviewRoot: scope, nativeReviewToken: nativeToken,
      fetchImpl: async (url, options) => {
        const endpoint = new URL(url);
        assert.equal(endpoint.origin, 'https://www.ronininc.org');
        const member = { email: 'fixture@example.test', paid: true, mfa_verified_at: now };
        const data = options.body ? JSON.parse(options.body) : {};
        switch (endpoint.pathname.split('/').pop()) {
          case 'login': return json({ ok: true, emailCodeRequired: true, email: member.email, purpose: 'login', challengeId: 'fixture', expiresAt: now + 300 }, 202);
          case 'verify': return json({ ok: true, mfaVerified: true, member }, 200, { 'set-cookie': 'ronin_armor=' + 'f'.repeat(64) + ';HttpOnly;Secure;Path=/;SameSite=Strict' });
          case 'me': return json({ ok: true, mfaVerified: true, member });
          case 'reserve': return json({ installationId: data.installationId, reserved: true, quotaReservationOnly: true, deviceAdmissionGranted: false });
          case 'check': return json({ ok: true, installationId: data.installationId, active: true, quotaReservationOnly: true, deviceAdmissionGranted: false });
          case 'entitlement': return json({ schema: 'ronin.armor-entitlement/v1', product: 'scripture-armor', entitled: true, verifiedAt: now, term: { startsAt: now - 10, endsAt: now + 3600 }, discordAccess: 'separate_verified_admission_required' });
          default: throw Error('Unexpected account endpoint');
        }
      },
    });
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    const origin = 'http://127.0.0.1:' + server.address().port;
    const local = createLoopbackClient(origin);
    const html = await (await local('/?native=1')).text();
    const token = JSON.parse(/const TOKEN=("[^"]+")/.exec(html)[1]);
    const headers = { origin, 'content-type': 'application/json', 'x-scripture-armor-token': token };
    const post = async (route, payload, extra = {}) => {
      const res = await local(route, { method: 'POST', headers: { ...headers, ...extra }, body: JSON.stringify(payload) });
      assert.equal(res.status, 200, await res.clone().text());
      return res.json();
    };
    await post('/api/account/login', { email: 'fixture@example.test', password: 'inert-fixture-password' });
    await post('/api/account/verify', { code: '12345678' });
    await post('/api/activate', { acceptTerms: true, confirmMigration: true });

    const nodes = new Map();
    const createElement = () => ({
      style: {}, dataset: {}, children: [],
      replaceChildren() { this.children = []; },
      append(...children) { this.children.push(...children); },
    });
    const q = selector => {
      if (!nodes.has(selector)) nodes.set(selector, createElement());
      return nodes.get(selector);
    };
    let exported;
    const window = { webkit: { messageHandlers: { armorSaveFindingReport: { postMessage: body => { exported = body.text; } } } } };
    const state = async () => (await local('/api/status', { headers })).json();
    attachReviewControls({
      q, window, location: { search: '?native=1' }, document: { createElement, addEventListener() {} },
      call: state, refresh() {}, feedback() {},
    });
    const results = [];
    for (const [name, fixture] of fixtures) {
      const file = path.join(scope, name);
      const staged = process.env.ARMOR_REVIEW_FIXTURES;
      const bytes = staged ? fs.readFileSync(path.join(staged, name), 'utf8') : fixture.bytes;
      assert.equal(bytes, fixture.bytes);
      fs.writeFileSync(file, bytes);
      // This is the endpoint and native authorization header used by the Swift file chooser.
      const run = await post('/api/review/native-file', { path: file }, { 'x-armor-native-review-token': nativeToken });
      assert.equal(run.review.contentSha256, createHash('sha256').update(bytes).digest('hex'));
      assert.equal(run.review.targetExecuted, false);
      assert.equal(run.review.rea.verdict, 'clean');
      assert.equal(run.review.defensiveChecks.scan, run.runId);
      const statuses = [fixture.format, name + ' — 1 pattern finding', 'verdict clean'];
      assert.deepEqual(run.review.defensiveChecks.checks.map(({ id, state, status }) => [id, state, status]),
        tools.map((id, i) => [id, 'completed', statuses[i]]));
      assert.deepEqual(run.review.defensiveChecks.counts, { completed: 3, skipped: 0, failed: 0 });
      const feed = (await state()).feed.filter(row => row.run === run.runId);
      assert.equal(feed.filter(row => row.type === 'native-file-review').length, 1);
      assert.deepEqual(feed.filter(row => row.type === 'tool-activity').map(row => [row.toolId, row.state]).reverse(),
        tools.flatMap(id => [[id, 'started'], [id, 'completed']]));
      const terminal = feed.filter(row => row.type === 'run-terminal').map(row => row.message).reverse();
      assert.equal(terminal.length, 6);
      window.showReview(run);
      window.renderRunTerminal([{ type: 'run-terminal', run: 'different-run', message: 'stale' }, ...feed]);
      assert.deepEqual(q('#reviewTerminal').children.map(row => row.textContent), ['Review run ' + run.runId, ...terminal]);
      for (const status of statuses) assert.ok(q('#findingCheckSummary').textContent.includes(status));
      q('#downloadFindingReport').onclick();
      assert.ok(exported.includes(run.runId));
      for (const status of statuses) assert.ok(exported.includes(status));
      results.push({ name, run: run.runId, checks: run.review.defensiveChecks.checks, terminal });
    }
    if (process.env.ARMOR_REVIEW_RECEIPT) {
      fs.writeFileSync(process.env.ARMOR_REVIEW_RECEIPT, JSON.stringify(results, null, 2) + '\n', { flag: 'wx' });
    }
  } finally {
    if (server?.listening) await new Promise(resolve => server.close(resolve));
    fs.rmSync(temp, { recursive: true, force: true });
  }
});
