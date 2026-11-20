// scan-rules/4 — hardcoded-credential (OroSolu demo gap s1, 2026-11-17).
//
// Every token below is GENERATED AT TEST TIME from random bytes in the provider's shape (nothing token-shaped is
// committed). The AWS documented example key pair is AWS's public documentation value, used here as the one fixed
// placeholder the rule must recognise. No value may ever appear in a scan record.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  scanSourceText, scanFile, canonicalScanRecord, credentialFindings, DEFAULT_POLICY, SCAN_RULES_VERSION,
  CREDENTIAL_SHAPES, shannonEntropy,
} from '../scan.mjs';
import { CREDENTIAL_SHAPES as REDACT_SHAPES, createRedactor } from '../incidents/redact.mjs';

const B62 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
const rnd = (n, alphabet = B62) => { const b = crypto.randomBytes(n); return [...b].map((x) => alphabet[x % alphabet.length]).join(''); };
const UP = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
const tok = {
  github: () => 'gh' + 'p_' + rnd(36),
  stripeTest: () => 's' + 'k_test_' + rnd(32),
  stripeLive: () => 's' + 'k_live_' + rnd(32),
  slack: () => 'xo' + 'xb-' + rnd(12, '0123456789') + '-' + rnd(24),
  anthropic: () => 's' + 'k-ant-' + rnd(40),
  google: () => 'AI' + 'za' + rnd(35),
  awsId: () => 'AK' + 'IA' + rnd(16, UP),
  awsSecret: () => rnd(30) + '/' + rnd(9),
  cloudflare: () => rnd(40, B62 + '_-'),
};
const AWS_DOC_ID = 'AKIA' + 'IOSFODNN7EXAMPLE';
const AWS_DOC_SECRET = 'wJalrXUtnFEMI/K7MDENG/' + 'bPxRfiCYEXAMPLEKEY';
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'sa-cred-'));
const cred = (rec) => rec.findings.filter((f) => f.rule === 'hardcoded-credential');
const scored = (rec) => cred(rec).filter((f) => f.severity !== 'info');
function noLeak(rec, ...values) {
  const text = JSON.stringify(rec) + canonicalScanRecord(rec);
  for (const v of values) assert.equal(text.includes(v), false, 'a credential value was copied into the scan record');
}

test('rules lineage is scan-rules/4 and the token shapes are the SAME data the incident redactor uses', () => {
  assert.equal(SCAN_RULES_VERSION, 'scan-rules/4');
  assert.deepEqual(REDACT_SHAPES, CREDENTIAL_SHAPES, 'one source of truth: shield-packs/credential-shapes.json');
  const r = createRedactor();
  const g = tok.github();
  assert.equal(r.text(`x ${g} y`).includes(g), false, 'the redactor still redacts the shared shapes');
});

test('the s1 demo shapes in JS source score high (warn); AWS documented example keys are info, never scored', () => {
  const g = tok.github(), cf = tok.cloudflare();
  const text = `// SYNTHETIC planted credentials\nexport const CLOUDFLARE_API_TOKEN = '${cf}';\nexport const AWS_ACCESS_KEY_ID = '${AWS_DOC_ID}';\nexport const AWS_SECRET_ACCESS_KEY = '${AWS_DOC_SECRET}';\nexport const GITHUB_TOKEN = '${g}';\n`;
  const rec = scanSourceText(text, 'planted-config.js', '0'.repeat(64), { pathHint: '/w/src/planted-config.js' });
  assert.equal(rec.verdict, 'warn');
  const hi = scored(rec);
  assert.deepEqual(hi.map((f) => f.location).sort(), ['planted-config.js:2', 'planted-config.js:5']);
  assert.ok(hi.every((f) => f.severity === 'high'));
  const aws = cred(rec).filter((f) => f.location === 'planted-config.js:3' || f.location === 'planted-config.js:4');
  assert.equal(aws.length, 2);
  assert.ok(aws.every((f) => f.severity === 'info' && /documented provider example key/.test(f.detail)));
  noLeak(rec, g, cf);
});

test('a real-shaped AWS key pair scores high; an access key id alone is medium', () => {
  const id = tok.awsId(), sec = tok.awsSecret();
  const pair = scanSourceText(`aws_access_key_id = "${id}"\naws_secret_access_key = "${sec}"\n`, 'settings.py', '0'.repeat(64), { pathHint: '/app/settings.py' });
  assert.deepEqual(scored(pair).map((f) => f.severity), ['high', 'high']);
  const alone = scanSourceText(`KEY_ID = "${id}"\n`, 'settings.py', '0'.repeat(64), { pathHint: '/app/settings.py' });
  assert.deepEqual(scored(alone).map((f) => f.severity), ['medium']);
  noLeak(pair, id, sec);
});

test('each provider shape: GitHub, Stripe live+test, Slack, sk-ant, PEM high; Google, JWT medium; publishable pk_ info', () => {
  const pem = `REMOVED`;
  const jwt = ['eyJhbGciOiJIUzI1NiJ9', Buffer.from(JSON.stringify({ sub: rnd(12) })).toString('base64url'), rnd(43)].join('.');
  const cases = [[tok.github(), 'high'], [tok.stripeLive(), 'high'], [tok.stripeTest(), 'high'], [tok.slack(), 'high'], [tok.anthropic(), 'high'], [tok.google(), 'medium'], [jwt, 'medium']];
  for (const [v, sev] of cases) {
    const rec = scanSourceText(`const v = '${v}';\n`, 'app.js', '0'.repeat(64), { pathHint: '/srv/app.js' });
    assert.deepEqual(scored(rec).map((f) => f.severity), [sev], v.slice(0, 6));
    noLeak(rec, v);
  }
  const p = scanSourceText(`const KEY = \`${pem}\`;\n`, 'keys.js', '0'.repeat(64), { pathHint: '/srv/keys.js' });
  assert.ok(scored(p).some((f) => f.severity === 'high' && /PEM private key/.test(f.detail)));
  const pub = scanSourceText(`const pk = '${'p' + 'k_live_' + rnd(32)}';\n`, 'checkout.js', '0'.repeat(64), { pathHint: '/srv/checkout.js' });
  assert.deepEqual(scored(pub), [], 'publishable keys are meant to ship to browsers');
});

test('config formats through scanFile (data lane included): each scores high and the value never appears', async () => {
  const d = tmp();
  try {
    const files = {
      'deploy.env': (x) => `# deploy\nCLOUDFLARE_API_TOKEN=${x}\n`,
      'config.json': (x) => `{"service": {"apiToken": "${x}"}}\n`,
      'config.yaml': (x) => `service:\n  client_secret: ${x}\n`,
      'settings.toml': (x) => `[cf]\napi_key = "${x}"\n`,
      'app.ini': (x) => `[auth]\nwebhook_secret=${x}\n`,
      'settings.py': (x) => `CF_API_TOKEN = "${x}"\n`,
      'config.js': (x) => `module.exports = { cfApiToken: "${x}" };\n`,
    };
    for (const [name, mk] of Object.entries(files)) {
      const val = tok.cloudflare(); const f = path.join(d, name); fs.writeFileSync(f, mk(val));
      const { record } = await scanFile(f, { policy: DEFAULT_POLICY, storeDir: d });
      assert.equal(record.verdict, 'warn', `${name}: ${JSON.stringify(record.findings.map((x) => [x.rule, x.severity]))}`);
      assert.deepEqual(scored(record).map((x) => x.severity), ['high'], name);
      noLeak(record, val);
    }
  } finally { fs.rmSync(d, { recursive: true, force: true }); }
});

test('data files with no credential keep the unchanged canonical data record (same verdict, no findings)', async () => {
  const d = tmp();
  try {
    const f = path.join(d, 'settings.json'); fs.writeFileSync(f, '{"port": 8080, "token_ttl": 3600, "tokenizer": "bpe", "password_min_length": 12}\n');
    const { cls, record } = await scanFile(f, { policy: DEFAULT_POLICY, storeDir: d });
    assert.equal(cls, 'data'); assert.equal(record.verdict, 'not-applicable'); assert.deepEqual(record.findings, []);
    const e = path.join(d, '.env'); fs.writeFileSync(e, 'NODE_ENV=production\nAPI_TOKEN=${API_TOKEN}\nSECRET=changeme-please-1234\nDB_PASSWORD=<your-password-here>\n');
    const r2 = (await scanFile(e, { policy: DEFAULT_POLICY, storeDir: d })).record;
    assert.equal(r2.verdict, 'not-applicable', JSON.stringify(r2.findings));
  } finally { fs.rmSync(d, { recursive: true, force: true }); }
});

test('placeholders are judged on the VALUE only: example / xxxx / <your-key> / ${VAR} / process.env are never scored', () => {
  const vals = ['sk_live_' + 'EXAMPLE' + rnd(20), 'gh' + 'p_' + 'x'.repeat(36), '<your-api-token-goes-here>', '${CLOUDFLARE_API_TOKEN}', 'your_api_key_' + rnd(20), 'REPLACE_ME_' + rnd(20)];
  for (const v of vals) {
    const rec = scanSourceText(`const API_TOKEN = '${v}';\n`, 'cfg.js', '0'.repeat(64), { pathHint: '/srv/cfg.js' });
    assert.deepEqual(scored(rec), [], v);
  }
  const ref = scanSourceText('const API_TOKEN = process.env.API_TOKEN;\nTOKEN = os.environ["TOKEN"]\n', 'cfg.js', '0'.repeat(64), { pathHint: '/srv/cfg.js' });
  assert.deepEqual(cred(ref), []);
  // The placeholder mark must be IN the value: naming the variable "example" or commenting "example" hides nothing.
  const g = tok.github();
  const evade = scanSourceText(`// example only, placeholder, not real\nconst EXAMPLE_TOKEN = '${g}'; // xxxx <your-key>\n`, 'cfg.js', '0'.repeat(64), { pathHint: '/srv/cfg.js' });
  assert.deepEqual(scored(evade).map((f) => f.severity), ['high']);
});

test('.env.example templates and test fixtures named as such are capped at low — recorded, visible, not dropped', async () => {
  const g = tok.github(), cf = tok.cloudflare();
  for (const p of ['/proj/.env.example', '/proj/test/fixtures/creds.js', '/proj/src/auth.test.js', '/proj/config.sample', '/proj/__tests__/a.js']) {
    const rec = scanSourceText(`const GITHUB_TOKEN = '${g}';\nCF_API_TOKEN="${cf}"\n`, path.basename(p), '0'.repeat(64), { pathHint: p });
    const s = scored(rec);
    assert.equal(s.length, 2, p);
    assert.ok(s.every((f) => f.severity === 'low' && /capped high -> low/.test(f.detail)), p);
    assert.equal(rec.verdict, 'pass', p);
  }
  // Renaming does not hide a DEPLOYABLE copy: the same text in src/ scores high.
  const live = scanSourceText(`const GITHUB_TOKEN = '${g}';\n`, 'creds.js', '0'.repeat(64), { pathHint: '/proj/src/creds.js' });
  assert.equal(scored(live)[0].severity, 'high');
  // "fixture"/"test" in the token or variable name is not a path: not capped.
  const named = scanSourceText(`const TEST_FIXTURE_TOKEN = '${g}';\n`, 'config.js', '0'.repeat(64), { pathHint: '/proj/config.js' });
  assert.equal(scored(named)[0].severity, 'high');
});

test('adversarial: split / concatenated tokens (JS +, multi-line +, Python implicit concat, array join) are reassembled', () => {
  const g = tok.github(), s = tok.stripeLive(), sl = tok.slack(), a = tok.anthropic();
  const cases = [
    [`const t = '${g.slice(0, 4)}' + '${g.slice(4, 20)}' + '${g.slice(20)}';\n`, 'a.js'],
    [`const t = "${s.slice(0, 8)}" +\n  "${s.slice(8)}";\n`, 'b.js'],
    [`T = ("${sl.slice(0, 5)}" "${sl.slice(5)}")\n`, 'c.py'],
    [`const t = ['${a.slice(0, 7)}', '${a.slice(7, 30)}', '${a.slice(30)}'].join('');\n`, 'd.js'],
  ];
  for (const [text, name] of cases) {
    const rec = scanSourceText(text, name, '0'.repeat(64), { pathHint: `/srv/${name}` });
    assert.ok(scored(rec).some((f) => f.severity === 'high' && /collapsed/.test(f.detail)), `${name}: ${JSON.stringify(cred(rec))}`);
    noLeak(rec, g, s, sl, a);
  }
});

test('array-join normaliser is linear: adjacent literals with no .join (Python implicit concat in a list) cannot hang the scan', async () => {
  // 2026-11-20: gate Run 1 hung for 9 h on node-gyp's MSVSSettings_test.py — the array-join pattern re-paired the quotes of
  // adjacent literals ("a " "b") and backtracked exponentially. scanSourceText is synchronous, so no watchdog could fire.
  // Same shape, synthetic: run inside a vm timeout so a regression fails here instead of hanging the suite.
  const vm = await import('node:vm');
  const rows = Array.from({ length: 40 }, (_, i) => `    "Warning: while converting Tool/Setting${i} to "\n    "MSBuild, index value (${i}) not in expected range [0, 4)",`);
  const text = `def test_x(self):\n  self._ExpectedWarnings(\n    [\n${rows.join('\n')}\n    ])\n` + `  x = ["a " "b", 'c d' 'e'] + ["f" "g" "h" "i" "j" "k" "l" "m" "n" "o" "p" "q" "r" "s" "t" "u"]\n`;
  const t0 = Date.now();
  vm.runInNewContext('f()', { f: () => scanSourceText(text, 'MSVSSettings_test.py', '0'.repeat(64), { pathHint: '/srv/MSVSSettings_test.py' }) }, { timeout: 5000 });
  assert.ok(Date.now() - t0 < 5000);
});

test('adversarial: base64-wrapped tokens (atob / Buffer.from / bare) are decoded and scored', () => {
  const g = tok.github(), s = tok.stripeLive();
  const b = (x) => Buffer.from(x).toString('base64');
  for (const text of [`const t = atob('${b(g)}');\n`, `const t = Buffer.from("${b(`token=${s}`)}", 'base64').toString();\n`, `blob: ${b(JSON.stringify({ key: g }))}\n`]) {
    const rec = scanSourceText(text, 'loader.js', '0'.repeat(64), { pathHint: '/srv/loader.js' });
    assert.ok(scored(rec).some((f) => f.severity === 'high' && /base64-decoded/.test(f.detail)), text.slice(0, 30));
    noLeak(rec, g, s);
  }
});

test('adversarial: a token inside a comment is still a leaked token (JS //, block comment, Python #, YAML #)', () => {
  const g = tok.github();
  for (const [text, name] of [[`// old: ${g}\n`, 'x.js'], [`/*\n * token ${g}\n */\n`, 'y.js'], [`# GITHUB_TOKEN = "${g}"\n`, 'z.py'], [`# token: ${g}\nkey: value\n`, 'w.yaml']]) {
    const rec = scanSourceText(text, name, '0'.repeat(64), { pathHint: `/srv/${name}` });
    assert.deepEqual(scored(rec).map((f) => f.severity), ['high'], name);
  }
});

test('low-entropy bodies and repeated characters are not generated tokens (info, not scored)', () => {
  for (const v of ['gh' + 'p_' + 'ab'.repeat(18), 's' + 'k_live_' + '0'.repeat(32)]) {
    const rec = scanSourceText(`const t = '${v}';\n`, 'x.js', '0'.repeat(64), { pathHint: '/srv/x.js' });
    assert.deepEqual(scored(rec), [], v.slice(0, 8));
  }
  assert.ok(shannonEntropy(tok.cloudflare()) > 4.0, "a generated 40-char token clears the 3.5 bits/char floor with margin");
});

test('ordinary code is not a credential: names ending elsewhere, comparisons, type annotations, hashes named as hashes', () => {
  const text = [
    "const tokenizer = 'bpe-0123456789abcdefABCDEF';", "if (token === 'Bearer') {}", 'function f(password: string) {}',
    "const TOKEN_URL = 'https://example.invalid/oauth/token';", "const integrity = 'sha512-' + 'q'.repeat(10);",
    "const max_tokens = 4096;", "password_hash = '$2b$12$' + salt", "const passwordField = document.getElementById('pw');",
  ].join('\n');
  const rec = scanSourceText(text, 'ui.ts', '0'.repeat(64), { pathHint: '/srv/ui.ts' });
  assert.deepEqual(scored(rec), [], JSON.stringify(cred(rec)));
});

test('credentialFindings never returns the value in excerpt or detail', () => {
  const vals = [tok.github(), tok.cloudflare(), tok.stripeTest()];
  const f = credentialFindings(`A=${vals[0]}\nCF_API_TOKEN=${vals[1]}\nSTRIPE_SECRET_KEY=${vals[2]}\n`, 'deploy.env', { pathHint: '/srv/deploy.env' });
  assert.equal(f.filter((x) => x.severity === 'high').length, 3);
  for (const x of f) for (const v of vals) { assert.equal(x.excerpt.includes(v), false); assert.equal(x.detail.includes(v), false); }
});
