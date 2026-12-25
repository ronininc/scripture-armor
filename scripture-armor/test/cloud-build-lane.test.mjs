import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const ROOT=path.resolve(new URL('../..',import.meta.url).pathname);

test('cloud macOS build pins private runtime assets and exports only the app archive',()=>{
  const workflow=fs.readFileSync(path.join(ROOT,'.github/workflows/build-armor-macos-app.yml'),'utf8');
  assert.match(workflow,/runs-on: \$\{\{ inputs\.machine \|\| 'macos-26' \}\}/);
  assert.match(workflow,/candidate\/1\.2\.9-ui-cloud-build/);
  assert.match(workflow,/787975523/);
  assert.match(workflow,/2003a2a34afde473f4b23b80983973beff0af6595e982609d94593c1fe03ece9/);
  assert.match(workflow,/787975520/);
  assert.match(workflow,/65c2e36db4fbd04336a0a7c16a248c855a42a9c88e64aac95c595e7de789ef53/);
  assert.match(workflow,/Scripture-Armor-cloud-app\.zip/);
  assert.doesNotMatch(workflow,/SIGN_IDENTITY|notarytool|keychain|password/i);
});

test('owner-Mac signing seam refuses non-Developer-ID identities and audits every Mach-O',()=>{
  const source=fs.readFileSync(path.join(ROOT,'scripture-armor/mac/sign-cloud-built-app.sh'),'utf8');
  assert.match(source,/Developer ID Application:/);
  assert.match(source,/--refresh-manifest/);
  assert.match(source,/node "\$ARMOR\/build-standalone\.mjs"/);
  assert.doesNotMatch(source,/\$APP\/Contents\/Resources\/armor\/build-standalone\.mjs/);
  assert.match(source,/codesign --verify --deep --strict/);
  assert.match(source,/test "\$AUDITED" = "\$SIGNED"/);
  assert.match(source,/secure timestamp missing/);
  assert.match(source,/hardened runtime missing/);
});
