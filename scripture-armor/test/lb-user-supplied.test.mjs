// User-supplied adapter: absolute path + user sha256 pin, Armor scan gate, re-hash at run time, never moves user files.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { registerUserSupplied, resolveUserSupplied, USER_SUPPLIED_LABEL, USER_SUPPLIED_ONLY } from '../lb-user-supplied.mjs';

const tmp = () => fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'lb-us-')));
const sha = (p) => createHash('sha256').update(fs.readFileSync(p)).digest('hex');
const stub = (verdict, findings = []) => async () => ({ cls: 'source', record: { verdict, findings, analysis_confidence: 'full', engine: { name: 'lexical', version: 't', rules: 'r' } } });

test('nmap/Burp and the other non-shippable tools are user-supplied only, each with its exact reason', () => {
  for (const t of ['nmap', 'burpsuite', 'metasploit', 'searchsploit', 'responder', 'setoolkit', 'beef-xss', 'evil-winrm', 'bbot', 'netexec', 'wapiti', 'whatweb']) assert.ok(USER_SUPPLIED_ONLY[t], t);
  assert.match(USER_SUPPLIED_ONLY.nmap, /OEM/); assert.match(USER_SUPPLIED_ONLY.burpsuite, /never redistributable/);
});

test('registration: absolute path + matching pin + passing scan admits; run time re-hashes', async () => {
  const d = tmp(); const f = path.join(d, 'nmap'); fs.writeFileSync(f, '#!/bin/sh\necho nmap\n', { mode: 0o755 }); const reg = path.join(d, 'reg.json');
  const r = await registerUserSupplied({ tool: 'nmap', file: f, sha256: sha(f), registryFile: reg, scanFileImpl: stub('pass') });
  assert.equal(r.status, 'admitted'); assert.equal(r.label, USER_SUPPLIED_LABEL);
  const ok = resolveUserSupplied('nmap', reg); assert.equal(ok.ok, true); assert.equal(ok.packaged, false); assert.equal(ok.native, false);
  fs.appendFileSync(f, '# changed\n');
  assert.match(resolveUserSupplied('nmap', reg).reason, /changed since registration/);
  assert.match(resolveUserSupplied('burpsuite', reg).reason, /not registered/);
});

test('registration refusals: relative path, missing pin, wrong pin, scan findings (file left in place)', async () => {
  const d = tmp(); const f = path.join(d, 'tool'); fs.writeFileSync(f, 'x', { mode: 0o755 }); const reg = path.join(d, 'reg.json');
  await assert.rejects(registerUserSupplied({ tool: 'nmap', file: 'tool', sha256: sha(f), registryFile: reg }), /absolute/);
  await assert.rejects(registerUserSupplied({ tool: 'nmap', file: f, registryFile: reg }), /sha256 pin/);
  assert.equal((await registerUserSupplied({ tool: 'nmap', file: f, sha256: 'a'.repeat(64), registryFile: reg, scanFileImpl: stub('pass') })).status, 'refused');
  const w = await registerUserSupplied({ tool: 'nmap', file: f, sha256: sha(f), registryFile: reg, scanFileImpl: stub('warn', [{ rule: 'dangerous-import', severity: 'high', location: 'import: socket' }]) });
  assert.equal(w.status, 'refused'); assert.match(w.note, /NOT moved/); assert.equal(fs.existsSync(f), true);
  assert.match(resolveUserSupplied('nmap', reg).reason, /refused/);
});
