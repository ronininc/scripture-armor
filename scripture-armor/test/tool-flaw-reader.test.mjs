// The reader every named tool shares: a check is a description of one flaw, and
// these are the ways it can say what is wrong and what makes it safe.
import test from 'node:test';
import assert from 'node:assert/strict';
import { fileView, kindOf, readChecks, wordsOf } from '../tools/ronin/tool-flaws/reader.mjs';
import CASES from './fixtures/flaw-reader-cases.mjs';

// Milliseconds of work, not of waiting: other tests may run at the same time.
const worked = () => { const { user, system } = process.cpuUsage(); return (user + system) / 1000; };
const check = (c) => ({ cls: 'demo', severity: 'high', detail: 'What is wrong.', fix: 'What to do.', ...c });
const lines = (c, name, text, opts) => readChecks([check(c)], fileView(name, Array.isArray(text) ? text.join('\n') : text), opts).map((f) => f.line);

test('a finding says what, where, how bad and what to do', () => {
  assert.deepEqual(readChecks([check({ in: ['yaml'], re: /privileged:\s*true/ })], fileView('a.yaml', 'x: 1\nprivileged: true\n')), [{ cls: 'demo', severity: 'high', confidence: 'medium', line: 2, detail: 'What is wrong.', fix: 'What to do.' }]);
});
test('files are known by name, and by content where the name says nothing', () => {
  for (const [name, kind] of [['a.js', 'js'], ['a.ps1', 'ps'], ['Token.sol', 'sol'], ['web.config', 'xml'], ['AndroidManifest.xml', 'xml'], ['q.sql', 'sql'], ['x.reg', 'reg'], ['run.cmd', 'bat'], ['s.graphql', 'graphql'], ['fw.ino', 'c'], ['Jenkinsfile', 'java'], ['build.gradle', 'java'], ['Vagrantfile', 'rb'], ['etc/bind/named.conf', 'bind'], ['etc/exports', 'conf'], ['x.service', 'conf'], ['README.md', 'doc'], ['notes.txt', 'doc'], ['requirements.txt', 'pyreq'], ['.ssh/config', 'conf'], ['.bashrc', 'sh'], ['Dockerfile', 'docker']]) assert.equal(kindOf(name), kind, name);
  assert.equal(kindOf('core-sw1.cfg', 'hostname core-sw1\n!\ninterface GigabitEthernet0/1\n switchport mode access\n'), 'netconf');
});
test('it reads only the kinds and names a check asks for, and prose only when asked', () => {
  const re = /allow_all/;
  assert.deepEqual(lines({ in: ['py'], re }, 'a.js', 'allow_all'), []); assert.deepEqual(lines({ file: /(?:^|\/)exports$/, re }, 'etc/exports', 'allow_all'), [1]);
  assert.deepEqual(lines({ in: ['*'], re }, 'README.md', 'allow_all'), []); assert.deepEqual(lines({ in: ['doc'], re }, 'README.md', 'allow_all'), [1]);
});
test('comments are not code, in every kind that has them', () => {
  const re = /BADSET/;
  for (const [name, text] of [['a.js', '// BADSET\n/* BADSET\nBADSET */'], ['a.ps1', '# BADSET\n<# BADSET\nBADSET #>'], ['a.xml', '<!-- BADSET\nBADSET -->'], ['a.sql', '-- BADSET\n/* BADSET */'], ['a.bat', 'REM BADSET\n:: BADSET'], ['a.reg', '; BADSET'], ['php.ini', '; BADSET\n# BADSET'], ['a.sol', '// BADSET'], ['named.conf', '// BADSET\n# BADSET\n/* BADSET */'], ['a.yaml', '# BADSET'], ['sw.ios', '! BADSET'], ['a.lua', '-- BADSET'], ['a.graphql', '# BADSET']]) {
    assert.deepEqual(lines({ in: ['*'], re }, name, text), [], name); assert.deepEqual(lines({ in: ['*'], re }, name, `${text}\nBADSET`), [text.split('\n').length + 1], `${name}, after the comment`);
  }
  assert.deepEqual(lines({ in: ['js'], re: /https?:\/\/evil/ }, 'a.js', 'get("http://evil")'), [1], 'an address is not a comment');
});
test('a Python text is a description only when it stands alone; what follows a longer text is read', () => {
  const re = /BADSET/, at = (text) => lines({ in: ['py'], re }, 'a.py', text);
  assert.deepEqual(at('QUERY = \"\"\"\nSELECT 1\n\"\"\"\nBADSET = 1\n'), [4], 'the closing quotes at the start of a line open nothing');
  assert.deepEqual(at('def f():\n    \"\"\"BADSET\n    BADSET\"\"\"\n    return BADSET\n'), [4]); assert.deepEqual(at("'''BADSET'''\nx = 1\n"), []);
  const call = 'db.execute(\n    \"\"\"\n    BADSET\n    \"\"\" % name\n)\n'; assert.deepEqual(at(call), [3], 'inside a call it is a value'); assert.deepEqual(lines({ in: ['py'], re: /execute\(/, need: /BADSET[\s\S]*%/ }, 'a.py', call), [1]);
  assert.deepEqual(at('x = {\n    # it\'s (\n    "a": 1,\n}\n\"\"\"BADSET\"\"\"\nBADSET\n'), [6]); assert.deepEqual(at('p = r\"\"\"a\\\"\"\"b\"\"\"\nBADSET\n'), [2]);
});
test('a name without an ending, and a line that goes on, are read for what they are', () => {
  for (const [name, kind] of [['etc/selinux/config', 'conf'], ['home/.aws/config', 'conf'], ['.kube/config', 'yaml'], ['web.config', 'xml'], ['.git/config', 'conf'], ['bin/service', 'text'], ['src/r', 'text'], ['bin/sh', 'text'], ['Gemfile', 'rb'], ['app/Dockerfile', 'docker'], ['etc/ssh/sshd_config', 'conf'], ['Makefile', 'make'], ['.env', 'conf']]) assert.equal(kindOf(name), kind, name);
  assert.deepEqual(lines({ in: ['c'], re: /IOCTL_KILL/, need: /METHOD_NEITHER/ }, 'a.h', '#define IOCTL_KILL \\\n  CTL_CODE(1, 2, METHOD_NEITHER, 0)\n'), [1]);
  const long = 'A'.repeat(4900), re = /-enc\s+A{40}/; assert.deepEqual(lines({ in: ['bat'], re }, 'a.bat', `@echo off\nrun -enc ${long}`), [2]); assert.deepEqual(lines({ in: ['js'], re }, 'a.min.js', `run -enc ${long}`), []);
  assert.deepEqual(lines({ in: ['json'], re: /^\s*"enabled":\s*false/m }, 'a.json', '{"a": 1, "enabled": false}\n'), [1]);
});
test('comments are not code in project, installer, page and policy files either', () => {
  for (const [name, text] of [['a.vcxproj', '<!-- <x>BADSET</x>\nBADSET -->'], ['a.wxs', '<!-- BADSET -->'], ['a.aspx', '<%-- BADSET\nBADSET --%>'], ['a.vb', "' BADSET\nREM BADSET"], ['a.iss', '; BADSET'], ['a.nsi', '; BADSET\n# BADSET'], ['a.mof', '// BADSET\n/* BADSET */'], ['a.vmx', '# BADSET'], ['a.pp', '# BADSET'], ['a.bat', '@rem BADSET\n@REM\tBADSET\nrem\tBADSET']]) {
    const c = { file: /./, re: /BADSET/ }; assert.deepEqual(lines(c, name, text), [], name); assert.deepEqual(lines(c, name, `${text}\nBADSET`), [text.split('\n').length + 1], `${name}, after the comment`);
  }
});
test('an item of a list holds only itself, and a loop with "do" on its own line holds its body', () => {
  const b = { in: ['yaml'], re: /^\s*-\s*service:/, block: { has: /bad/ } };
  assert.deepEqual(lines(b, 'a.yaml', ['- service:', '    name: a', '- service:', '    name: bad']), [3]); assert.deepEqual(lines({ in: ['yaml'], re: /^items:/, block: { has: /bad/ } }, 'a.yaml', ['items:', '- a', '- bad', 'other: 1']), [1]);
  assert.deepEqual(lines({ in: ['sh'], re: /^while\b/, block: { has: /bad/ } }, 'a.sh', ['while true', 'do', '  bad', 'done']), [1]); assert.deepEqual(lines({ in: ['sh'], re: /^while\b/, block: { has: /bad/ } }, 'a.sh', ['while true', 'do', '  good', 'done', 'bad']), []);
});
test('lists of Python packages, settings with comments in JSON, commands inside YAML, and the first line that says what a file is', () => {
  for (const [name, kind] of [['requirements.txt', 'pyreq'], ['requirements-dev.txt', 'pyreq'], ['requirements/base.txt', 'pyreq'], ['constraints.txt', 'pyreq'], ['notes/requirements.md', 'doc'], ['wrangler.jsonc', 'json'], ['app.json5', 'json'], ['notes.txt', 'doc']]) assert.equal(kindOf(name), kind, name);
  const j = { in: ['json'], re: /"open":\s*true/ }; assert.deepEqual(lines(j, 'a.jsonc', '{\n  // "open": true\n  "url": "https://a.example/", /* "open": true */\n  "open": true\n}\n'), [4]); assert.deepEqual(lines(j, 'tsconfig.json', '{\n  "note": "a // b", "open": true\n}\n'), [2]);
  assert.deepEqual(lines({ in: ['yaml'], re: /aws iam attach-role-policy/, need: /AdministratorAccess/ }, 'deploy.yml', 'steps:\n  - run: |\n      aws iam attach-role-policy \\\n        --role-name ci \\\n        --policy-arn arn:aws:iam::aws:policy/AdministratorAccess\n'), [3]);
  assert.deepEqual(lines({ in: ['yaml'], re: /^ssh_pwauth:\s*true/, fileHas: /^#cloud-config/ }, 'user-data.yaml', '#cloud-config\nssh_pwauth: true\n'), [2]); assert.deepEqual(lines({ in: ['sh'], re: /^echo/, fileHas: /^#!\/bin\/bash/ }, 'a.sh', '#!/bin/bash\n# echo no\necho hi\n'), [3]);
  assert.deepEqual(lines({ in: ['yaml'], re: /BADSET/ }, 'a.yaml', '# BADSET\nx: 1\n'), [], 'an ordinary comment on the first line is still one');
});
test('the same statement can clear it or complete it, also over several lines', () => {
  const c = { in: ['ps'], re: /Set-ADUser\b/, need: /-DoesNotRequirePreAuth\s+\$true/i, not: /-WhatIf/ };
  assert.deepEqual(lines(c, 'a.ps1', ['Set-ADUser bob `', '  -DoesNotRequirePreAuth $true']), [1]); assert.deepEqual(lines(c, 'a.ps1', 'Set-ADUser bob -Enabled $true'), []); assert.deepEqual(lines(c, 'a.ps1', 'Set-ADUser bob -DoesNotRequirePreAuth $true -WhatIf'), []);
  assert.deepEqual(lines({ in: ['js'], re: /new BrowserWindow\(/, need: /nodeIntegration:\s*true/ }, 'm.js', ['new BrowserWindow({', '  webPreferences: {', '    nodeIntegration: true,', '  },', '});']), [1]);
  assert.deepEqual(lines({ in: ['xml'], re: /<activity\b/, need: /exported="true"/, not: /permission=/ }, 'AndroidManifest.xml', ['<activity', '  android:name=".Pay"', '  android:exported="true">']), [1]);
  assert.deepEqual(lines({ in: ['sql'], re: /GRANT ALL/i, need: /TO PUBLIC/i }, 'a.sql', ['GRANT ALL', '  ON accounts', '  TO PUBLIC;']), [1]);
  assert.deepEqual(lines({ in: ['sh'], re: /curl\b/, need: /\|\s*sh/ }, 'a.sh', ['curl -fsSL https://x.example/i.sh \\', '  | sh']), [1]);
});
test('lines around it, and the rest of the file, can clear it or complete it', () => {
  const near = { in: ['py'], re: /pickle\.load/, near: { before: 3, after: 1, lacks: /verify_signature/ } };
  assert.deepEqual(lines(near, 'a.py', ['verify_signature(p)', 'm = pickle.load(p)']), []); assert.deepEqual(lines(near, 'a.py', ['verify_signature(p)', '', '', '', 'm = pickle.load(p)']), [5]);
  assert.deepEqual(lines({ in: ['py'], re: /pickle\.load/, near: { before: 1, after: 0, has: /download/ } }, 'a.py', ['p = download(u)', 'm = pickle.load(p)']), [2]);
  const whole = { in: ['js'], re: /new ApolloServer\(/, fileLacks: /depthLimit/, fileHas: /graphql/ };
  assert.deepEqual(lines(whole, 'a.js', ['import "graphql"', 'new ApolloServer({})']), [2]); assert.deepEqual(lines(whole, 'a.js', ['import "graphql"', 'new ApolloServer({})', 'depthLimit(5)']), []); assert.deepEqual(lines(whole, 'a.js', 'new ApolloServer({})'), []);
});
test('a block with something missing or present: braces, indentation, sections, tags, switch settings', () => {
  const zone = { in: ['bind'], re: /^\s*zone\s/, block: { lacks: /allow-transfer/ } };
  assert.deepEqual(lines(zone, 'named.conf', ['zone "a.example" {', '  type master;', '};', 'zone "b.example" {', '  type master;', '  allow-transfer { none; };', '};']), [1]);
  const pod = { in: ['yaml'], re: /^\s*-?\s*securityContext:\s*$/, block: { has: /privileged:\s*true/ } };
  assert.deepEqual(lines(pod, 'd.yaml', ['spec:', '  securityContext:', '    runAsUser: 1000', '  containers:', '    - name: a', '      securityContext:', '        privileged: true']), [6]);
  const item = { in: ['yaml'], re: /^\s*-\s*name:\s*\w+/, block: { lacks: /limits:/ } };
  assert.deepEqual(lines(item, 'd.yaml', ['containers:', '  - name: one', '    limits: 1', '  - name: two', '    image: x']), [4]);
  const peer = { in: ['conf'], re: /^\s*\[peer\.\w+\]/, block: { lacks: /secret\s*=/ } };
  assert.deepEqual(lines(peer, 'sip.conf', ['[peer.a]', 'secret = x', '[peer.b]', 'host = dynamic']), [3]);
  assert.deepEqual(lines({ in: ['netconf'], re: /^interface\s/, block: { has: /switchport mode dynamic/ } }, 'sw.ios', ['interface Gi0/1', ' switchport mode dynamic auto', '!', 'interface Gi0/2', ' switchport mode access']), [1]);
  assert.deepEqual(lines({ in: ['xml'], re: /<domain-config\b/, block: { lacks: /<pin-set/ } }, 'network_security_config.xml', ['<domain-config>', '  <domain>a.example</domain>', '</domain-config>', '<domain-config>', '  <pin-set/>', '</domain-config>']), [1]);
});
test('one check reports a line once, and a file at most twenty times', () => {
  assert.equal(lines({ in: ['conf'], re: /bad/ }, 'a.conf', Array(500).fill('bad')).length, 20);
});
test('odd or hostile input cannot stall it', () => {
  const t0 = worked(), c = [check({ in: ['*'], re: /a\s*=\s*b/, near: { before: 5, after: 5, lacks: /zz/ }, block: { lacks: /yy/ } })];
  for (const ch of ['(', '{', '"', "'", '"\\', '<a ', '`', '`${', ' ', '\\\n', '- a:\n', '[x]\n', '/*', '<!--', 'a=b{', '#if 0\n', '<<A\n', '"""', '{{', '%(', 'r#"', 'a=b,\n']) for (const name of ['a.js', 'a.xml', 'a.html', 'a.yaml', 'a.ps1', 'a.sql', 'a.sh', 'a.conf', 'named.conf', 'a.py', 'a.rb', 'a.php', 'a.pl', 'a.c', 'a.rs', 'a.tf']) readChecks(c, fileView(name, ch.repeat(6000)));
  for (const ch of ['(', '{', '"', '<a ', '\\\n', '- a:\n', '[x]\n', '/*', '<!--', 'a=b{']) for (const name of ['a.js', 'a.xml', 'a.yaml', 'a.sh']) readChecks(c, fileView(name, ch.repeat(30000)));
  assert.ok(worked() - t0 < 10000, `${Math.round(worked() - t0)} ms of work`);
});
test('what a pattern cannot match without is read from the pattern itself; when unsure, nothing', () => {
  const all = (...parts) => ({ all: parts }), any = (...parts) => ({ any: parts });
  for (const [re, words] of [
    [/privileged:\s*true/, all('privileged', 'true')], [/\bGRANT\s+ALL\b/i, all('grant', 'all')], [/(?:allow|permit)\s*=\s*\*/, any('allow', 'permit')], [/Set-ADUser\b/, all('set', 'aduser')], [/[Tt]rue/, 'true'], [/^\s*(?:x-)?frame(?:s|d)?/, 'frame'], [/(?:sudo\s+)?setenforce\s+0/, 'setenforce'],
    [/(?=.*secret)tok[a-z]+/, 'tok'], [/(?<!no)verify/, 'verify'], [/colou?rful/, all('colo', 'rful')], [/ab+c{2,}def/, 'def'], [/(?:(?:md|sha)5sum|crc32)\(/, any('5sum', 'crc32')], [/(?:drop\s+table|(?:alter|add)\s+role)x/, any(all('drop', 'table'), all(any('alter', 'add'), 'role'))], [/(\w+)=\1xyz/, 'xyz'], [/\u0041bcd/, 'bcd'], [/a|bcd/, null], [/\w+\s*=\s*\d/, null], [/(?:secret)?/, null], [/(?:secret){0,3}x/, null], [/[abc]{3}/, null], [/fo?o/, null], [/é(?:tat)/, 'tat'], [/pass\.word/, all('pass', 'word')], [/(?i:alpha)=\d/, 'alpha'], [/(?<key>beta)[^\]]*x/, 'beta'], [/[\]a]gamma\{delt/, all('gamma', 'delt')],
  ]) assert.deepEqual(wordsOf(re), words, String(re));
});
test('skipping by words is quick and never hides a finding', () => {
  const c = [{ in: ['*'], re: /Set-ADUser\b/i, need: /-DoesNotRequirePreAuth\s+\$true/i }, { in: ['*'], re: /^\s*(?:privileged|allowPrivilegeEscalation):\s*[Tt]rue/, fileHas: /kind:\s*(?:Pod|Deployment)/ }, { in: ['*'], re: /\w+\s*=\s*0777/ }].map(check);
  for (const [name, text] of [['a.ps1', 'set-aduser bob `\n  -doesnotrequirepreauth $TRUE'], ['p.yaml', 'kind: Pod\nspec:\n  privileged: True'], ['a.py', 'mode=0777\n'], ['b.ps1', 'Get-ADUser bob']]) assert.deepEqual(readChecks(c, fileView(name, text)), readChecks(c, fileView(name, text), { skip: false }), name);
  // The word can be on any line of the statement, and the first twenty hits stay the first twenty.
  const wide = [check({ in: ['js'], re: /open\([\s\S]*insecure/ }), check({ in: ['js'], re: /\bset\w*\(/, need: /insecure/ })], call = 'open(\n  a,\n  { insecure: true },\n);\nsetIt({\n  insecure,\n});\nother();\n';
  assert.deepEqual(readChecks(wide, fileView('a.js', call)).map((f) => f.line), [1, 5]); assert.deepEqual(readChecks(wide, fileView('a.js', call.repeat(60))), readChecks(wide, fileView('a.js', call.repeat(60)), { skip: false }));
  const common = Array.from({ length: 1000 }, (_, i) => check({ in: ['*'], re: new RegExp(`(?:second|first)\\w*\\s*=\\s*rare_${i}_x`) })), long = 'const value = compute(first, second);\n'.repeat(20000) + 'first = rare_7_x\n', t1 = Date.now();
  assert.deepEqual(readChecks(common, fileView('a.js', long)).map((f) => f.line), [20001]); assert.ok(Date.now() - t1 < 3000, `${Date.now() - t1} ms`);
  const many = Array.from({ length: 1000 }, (_, i) => check({ in: ['*'], re: new RegExp(`\\bsetting_${i}_x\\s*=\\s*(?:on|true)`) })), text = 'const value = compute(first, second); // ordinary line\n'.repeat(20000), t0 = Date.now();
  assert.deepEqual(readChecks(many, fileView('a.js', text)), []); assert.ok(Date.now() - t0 < 3000, `${Date.now() - t0} ms`);
});
test('forms of real files that were read wrong once are read right', () => {
  const wrong = CASES.flatMap(([title, file, text, c, want]) => { const got = lines(c, file, text); return JSON.stringify(got) === JSON.stringify(want) ? [] : [`${title} (${file}): wanted ${JSON.stringify(want)}, got ${JSON.stringify(got)}`]; });
  assert.deepEqual(wrong, []); assert.ok(CASES.length > 380);
});
