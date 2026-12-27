#!/usr/bin/env node
// Build the local Gitleaks binary for macOS arm64 and check that the MCP
// server's armor_status reports it ready.
//   node tools/blackhat-gitleaks/build-macos.mjs [--output <path>]
// On macOS arm64 this also runs `gitleaks version` to prove the binary runs.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const SOURCE = path.join(ROOT, 'black-hat-quantum', 'colosseum-g', 'colosseum-g-002-gitleaks');
const outputIndex = process.argv.indexOf('--output');
const outputArg = outputIndex >= 0 ? process.argv[outputIndex + 1] : null;
const output = path.resolve(ROOT, outputArg || 'tools/blackhat-gitleaks/bin/gitleaks');

function fail(message) {
  console.error(`build-macos: ${message}`);
  process.exit(1);
}

if (!fs.existsSync(path.join(SOURCE, 'go.mod'))) {
  fail(`Gitleaks source room not found at ${SOURCE}. Clone ronininc/black-hat-quantum into the repo root first.`);
}

function run(bin, args, options = {}) {
  return spawnSync(bin, args, { encoding: 'utf8', timeout: 300_000, ...options });
}

function findGo() {
  const candidates = [];
  if (process.env.GO_BIN) candidates.push(process.env.GO_BIN);
  candidates.push('go', path.join(ROOT, 'tools', 'go-toolchain', 'go', 'bin', 'go'));
  if (process.env.GOROOT) candidates.push(path.join(process.env.GOROOT, 'bin', 'go'));
  for (const bin of candidates) {
    const res = run(bin, ['version']);
    if (res.status === 0) return { bin, version: String(res.stdout).trim() };
  }
  return null;
}

const go = findGo();
if (!go) fail('Go 1.24.11 or newer was not found. Install Go, or set GO_BIN to its full path.');
console.log(`Go: ${go.version}`);

fs.mkdirSync(path.dirname(output), { recursive: true });
const env = {
  ...process.env,
  CGO_ENABLED: '0',
  GOOS: 'darwin',
  GOARCH: 'arm64',
  GOTOOLCHAIN: 'local',
  GOFLAGS: process.env.GOFLAGS || '-mod=readonly',
  GOPATH: process.env.GOPATH || path.join(ROOT, 'tools', 'go-toolchain', 'gopath'),
  GOCACHE: process.env.GOCACHE || path.join(ROOT, 'tools', 'go-toolchain', 'gocache'),
  GOMODCACHE: process.env.GOMODCACHE || path.join(ROOT, 'tools', 'go-toolchain', 'gomodcache'),
};
const LDFLAGS = '-X=github.com/zricethezav/gitleaks/v8/version.Version=v8.28.0';
const build = run(go.bin, ['build', '-trimpath', '-ldflags', LDFLAGS, '-o', output, '.'], { cwd: SOURCE, env });
if (build.status !== 0) fail(`go build failed:\n${build.error?.message || build.stderr || build.stdout}`);

const bytes = fs.readFileSync(output);
// Mach-O 64-bit little-endian magic, then CPU_TYPE_ARM64 (0x0100000c).
if (bytes.subarray(0, 8).toString('hex') !== 'cffaedfe0c000001') {
  fail(`Output is not a Mach-O 64-bit arm64 binary: ${output}`);
}
const sha256 = crypto.createHash('sha256').update(bytes).digest('hex');
console.log(`Built: ${output} (${bytes.length} bytes, sha256 ${sha256})`);
console.log('Format: Mach-O 64-bit arm64');

let ranVersion = null;
if (process.platform === 'darwin' && process.arch === 'arm64') {
  const check = run(output, ['version'], { cwd: ROOT });
  if (check.status !== 0) fail(`Built binary did not run: ${check.error?.message || check.stderr || check.stdout}`);
  ranVersion = String(check.stdout).trim();
  if (!ranVersion.includes('v8.28.0')) fail(`Unexpected Gitleaks version: ${ranVersion}`);
  console.log(`Run check: ${ranVersion}`);
} else {
  console.log(`Run check skipped: host is ${process.platform} ${process.arch}, not macOS arm64. Run this script on your Mac to test the binary.`);
}

const server = path.join(ROOT, 'tools', 'armor-bughunt-mcp', 'server.mjs');
const { armorStatus } = await import(pathToFileURL(server).href);
const status = await armorStatus({}, { gitleaksBin: output });
if (!status.gitleaks?.ready) fail(`armor_status does not report Gitleaks ready: ${JSON.stringify(status.gitleaks)}`);
console.log(`armor_status: gitleaks.ready=true`);
console.log(`  binary: ${status.gitleaks.path}`);
console.log(`  config: ${status.gitleaks.config}`);
