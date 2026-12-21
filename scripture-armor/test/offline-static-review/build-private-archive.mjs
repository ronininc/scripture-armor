#!/usr/bin/env node
import {createHash} from 'node:crypto';
import {closeSync, constants, fstatSync, mkdirSync, openSync, readFileSync, realpathSync, writeFileSync} from 'node:fs';
import {dirname, resolve} from 'node:path';
import {fileURLToPath, pathToFileURL} from 'node:url';

import {checkOfflineAnalyzerArchive, OFFLINE_ANALYZER_MEMBERS} from './release-policy.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const source = resolve(here, '../../offline-static-review');
export const RUNTIME = Object.freeze(['sandbox-review.mjs', 'sandbox-review-static-worker.mjs']);
export const MEMBERS = OFFLINE_ANALYZER_MEMBERS;

const fixture = Buffer.from('DEBUG=true\n"verify_tls": false\nSAFE_SYNTHETIC=value\n', 'utf8');
const ownerCheck = Buffer.from(`import assert from 'node:assert/strict';
import {readFile,writeFile} from 'node:fs/promises';
import {fileURLToPath} from 'node:url';
import {reviewUploadedFile} from './sandbox-review.mjs';

const saveReport = process.argv.length === 3 && process.argv[2] === '--report';
if (process.argv.length !== 2 && !saveReport) {
  console.error('refused: use --report for the fixed local report; no paths or targets are accepted');
  process.exit(2);
}
const fixture = await readFile(fileURLToPath(new URL('./synthetic-fixture.txt', import.meta.url)));
const result = await reviewUploadedFile(fixture, 'synthetic-fixture.txt');
assert.equal(result.targetExecuted, false);
assert.equal(result.commandAuthority, false);
assert.equal(result.isolation.network, false);
assert.deepEqual(result.findings, [
  {rule:'DEBUG_ENABLED', line:1},
  {rule:'TLS_VERIFY_DISABLED', line:2},
]);
const report = {
  schema:'scripture-armor.synthetic-offline-review-report/1',
  fixture:'synthetic-fixture.txt',
  contentSha256:result.contentSha256,
  status:result.status,
  sandbox:result.sandbox,
  findings:result.findings,
  limitations:result.limitations,
  targetExecuted:result.targetExecuted,
  commandAuthority:result.commandAuthority,
  isolation:result.isolation,
};
if (saveReport) {
  const name = 'synthetic-review-report.json';
  const out = fileURLToPath(new URL('./synthetic-review-report.json', import.meta.url));
  await writeFile(out, JSON.stringify(report, null, 2) + '\\n', {encoding:'utf8',mode:0o600,flag:'wx'});
  console.log(JSON.stringify({schema:'scripture-armor.synthetic-offline-review-receipt/1',report:name,
    contentSha256:report.contentSha256,status:report.status}));
} else {
  console.log(JSON.stringify({schema:result.schema,status:result.status,sandbox:result.sandbox,
    findings:result.findings,targetExecuted:result.targetExecuted,commandAuthority:result.commandAuthority}));
}
`, 'utf8');
const readme = Buffer.from(`# Private synthetic offline analyzer check

This non-installing archive contains exactly the existing two-file analyzer runtime closure,
one fixed synthetic fixture, this documentation, a SHA-256 manifest, and a checked owner entry.

From an extracted copy, run the check (prints results without writing):

    node owner-check.mjs

To save results beside the extracted files at the fixed path synthetic-review-report.json:

    node owner-check.mjs --report

The entry accepts only the optional --report flag and reaches the worker through \`sandbox-review.mjs\`, which
launches the fixed worker inside the existing macOS Seatbelt profile. It cannot select another
input, target, worker, policy, read root, export transport, or destination. The report is created
once with owner-only permissions; an existing path or symlink is refused. Runtime files are
non-executable.

This checks only the bundled synthetic text. It does not install, enable, register, wire, sign,
deploy, fetch, submit, export, or verify an installer/release. It is not evidence that any real
input is vulnerability-free. Archives, binaries, unsupported formats, and production inputs are
not tested.
`, 'utf8');

function sha(bytes) { return createHash('sha256').update(bytes).digest('hex'); }
function octal(value, width) { return `${value.toString(8).padStart(width - 1, '0')}\0`; }
function tarHeader(name, size) {
  const header = Buffer.alloc(512);
  header.write(name, 0, 100, 'utf8');
  header.write(octal(0o444, 8), 100, 8, 'ascii');
  header.write(octal(0, 8), 108, 8, 'ascii');
  header.write(octal(0, 8), 116, 8, 'ascii');
  header.write(octal(size, 12), 124, 12, 'ascii');
  header.write(octal(0, 12), 136, 12, 'ascii');
  header.fill(0x20, 148, 156);
  header.write('0', 156, 1, 'ascii');
  header.write('ustar\0', 257, 6, 'ascii');
  header.write('00', 263, 2, 'ascii');
  header.write('root', 265, 4, 'ascii');
  header.write('wheel', 297, 5, 'ascii');
  const checksum = header.reduce((sum, byte) => sum + byte, 0);
  header.write(`${checksum.toString(8).padStart(6, '0')}\0 `, 148, 8, 'ascii');
  return header;
}

function readRuntime(name) {
  if (!RUNTIME.includes(name) || realpathSync(source) !== source)
    throw Error('Analyzer source directory must resolve without symlinks.');
  const fd = openSync(resolve(source, name), constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.nlink !== 1 || stat.size > 256 * 1024)
      throw Error('Analyzer runtime must be a bounded, regular source file.');
    return readFileSync(fd);
  } finally {
    closeSync(fd);
  }
}

export function privateArchiveBytes() {
  const files = new Map([
    ['sandbox-review.mjs', readRuntime('sandbox-review.mjs')],
    ['sandbox-review-static-worker.mjs', readRuntime('sandbox-review-static-worker.mjs')],
    ['synthetic-fixture.txt', fixture],
    ['owner-check.mjs', ownerCheck],
    ['README.md', readme],
  ]);
  const manifest = [...files].map(([name, bytes]) => `${sha(bytes)}  ${name}\n`).join('');
  files.set('MANIFEST.sha256', Buffer.from(manifest, 'ascii'));
  const chunks = [];
  for (const name of MEMBERS) {
    const bytes = files.get(name);
    chunks.push(tarHeader(name, bytes.length), bytes);
    const padding = (512 - bytes.length % 512) % 512;
    if (padding) chunks.push(Buffer.alloc(padding));
  }
  chunks.push(Buffer.alloc(1024));
  const archive = Buffer.concat(chunks);
  checkOfflineAnalyzerArchive(archive);
  return archive;
}

export function buildPrivateArchive(output) {
  const archive = privateArchiveBytes();
  const target = resolve(output);
  mkdirSync(dirname(target), {recursive:true});
  // Never overwrite an existing archive or follow an existing output symlink.
  writeFileSync(target, archive, {mode:0o600,flag:'wx'});
  return {path:target, sha256:sha(archive), bytes:archive.length};
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  if (process.argv.length !== 3) throw new Error('usage: node build-private-archive.mjs OUTPUT.tar');
  console.log(JSON.stringify(buildPrivateArchive(process.argv[2])));
}
