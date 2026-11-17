#!/usr/bin/env node
// Build the vault pin helper: /usr/bin/swiftc, then an AD-HOC signature with the hardened runtime
// (codesign -s - --options runtime). Never signs with a real identity (the Developer ID signature and the
// keychain-access-groups entitlement are owner decisions; see vault/F4-APPROVAL-OPTIONS.md).
//   node vault/keychain-pin/build-helper.mjs [--out <path>] [--define NAME]   (prints JSON: path, cdhash)
// --define is for tests only (a deliberately different build = different cdhash).
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const HELPER_SOURCE = path.join(HERE, 'sa-vault-pin-helper.swift');
export const DEFAULT_OUT = path.join(HERE, 'sa-vault-pin-helper');

function codesignInfo(bin) { return spawnSync('/usr/bin/codesign', ['-dvvv', bin], { encoding: 'utf8' }).stderr; }

/** Build (if the source or define changed) and ad-hoc sign. -> { path, cdhash, flags, rebuilt } */
export function buildHelper({ out = DEFAULT_OUT, source = HELPER_SOURCE, define = null, force = false } = {}) {
  if (process.platform !== 'darwin') throw new Error('the vault pin helper is macOS only');
  const src = fs.readFileSync(source);
  const stamp = crypto.createHash('sha256').update(src).update(String(define)).digest('hex');
  const stampFile = `${out}.stamp`;
  let rebuilt = false;
  if (force || !fs.existsSync(out) || (fs.existsSync(stampFile) ? fs.readFileSync(stampFile, 'utf8').trim() : '') !== stamp) {
    fs.mkdirSync(path.dirname(out), { recursive: true });
    const tmp = `${out}.build-${process.pid}`;
    execFileSync('/usr/bin/swiftc', ['-O', '-target', `${process.arch === 'arm64' ? 'arm64' : 'x86_64'}-apple-macos26.0`, ...(define ? ['-D', define] : []), '-o', tmp, source], { stdio: ['ignore', 'ignore', 'pipe'] });
    execFileSync('/usr/bin/codesign', ['--force', '-s', '-', '--options', 'runtime', '--identifier', 'org.ronininc.scripture-armor.vault-pin-helper', tmp], { stdio: ['ignore', 'ignore', 'pipe'] });
    fs.renameSync(tmp, out);
    fs.writeFileSync(stampFile, `${stamp}\n`);
    rebuilt = true;
  }
  const info = codesignInfo(out);
  const cdhash = (info.match(/^CDHash=([0-9a-f]+)/m) || [])[1] || null;
  const flags = (info.match(/^CodeDirectory .*flags=(0x[0-9a-f]+\([^)]*\))/m) || [])[1] || null;
  return { path: out, cdhash, flags, rebuilt, signature: /Signature=adhoc/.test(info) ? 'adhoc' : 'other' };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const a = process.argv.slice(2);
  const opt = (n) => { const i = a.indexOf(n); return i >= 0 ? a[i + 1] : null; };
  console.log(JSON.stringify(buildHelper({ out: opt('--out') ? path.resolve(opt('--out')) : DEFAULT_OUT, define: opt('--define'), force: a.includes('--force') })));
}
