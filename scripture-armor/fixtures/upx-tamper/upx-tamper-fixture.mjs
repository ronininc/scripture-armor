// Ronin-authored UPX tamper fixture generator (owner ruling 2026-12-08).
//
// Replaces the third-party atomic-red-team T1027.002 artifact
// test_upx_header_changed (a UPX-packed program whose l_info magic was
// overwritten so `upx -d` refuses it). That file is a real, deliberately
// broken Mach-O: codesign cannot sign it, so it cannot ship in a signed
// app. This module ships no binary at all — it BUILDS the byte layout
// on demand, in memory or into a scratch path the caller names:
//
//   - a Mach-O 64-bit header (magic 0xfeedfacf, no load commands),
//   - a UPX l_info record (checksum, "UPX!" magic, loader size, version,
//     format) where a packed Mach-O carries it,
//   - an opaque filler body standing in for compressed data,
//   - a trailing UPX pack header with a valid checksum (sum of bytes 4..30
//     mod 251), the shape scan.mjs upxMachOHeaderEvidence() verifies.
//
// variant 'packed' is the untampered layout; 'header-changed' overwrites
// the l_info magic with a different 4-byte tag — the same tampering class
// the atomic test exercises. It is a data fixture, never executable code,
// so it is license-clean (all bytes are produced here) and nothing in it
// needs a signature. Written into a bundle-external scratch dir only.
import fs from 'node:fs';
import path from 'node:path';

export const UPX_FIXTURE_VERSION = 13;
export const UPX_FIXTURE_FORMAT = 34; // UPX_F_MACH_AMD64 in upstream numbering
export const TAMPER_TAG = 'RNIN';

export function buildUpxFixture({ variant = 'packed', bodyBytes = 2048, tag = TAMPER_TAG } = {}) {
  if (!['packed', 'header-changed'].includes(variant)) throw new Error('unknown UPX fixture variant: ' + variant);
  if (typeof tag !== 'string' || Buffer.byteLength(tag) !== 4 || tag === 'UPX!') throw new Error('tamper tag must be 4 bytes and not UPX!');
  const header = Buffer.alloc(32);
  header.writeUInt32LE(0xfeedfacf, 0);      // MH_MAGIC_64
  header.writeUInt32LE(0x01000007, 4);      // CPU_TYPE_X86_64
  header.writeUInt32LE(3, 8);               // CPU_SUBTYPE_X86_64_ALL
  header.writeUInt32LE(2, 12);              // MH_EXECUTE; ncmds/sizeofcmds stay 0
  const lInfoAt = 64;
  const lInfo = Buffer.alloc(12);
  lInfo.writeUInt32LE(0x52304e49, 0);       // l_checksum (arbitrary, Ronin-chosen)
  lInfo.write(variant === 'packed' ? 'UPX!' : tag, 4, 'latin1');
  lInfo.writeUInt16LE(0x0400, 8);           // l_lsize
  lInfo[10] = UPX_FIXTURE_VERSION;
  lInfo[11] = UPX_FIXTURE_FORMAT;
  // Deterministic, non-UPX filler (a xorshift stream) standing in for packed data.
  const body = Buffer.alloc(bodyBytes);
  let x = 0x2545f491;
  for (let i = 0; i < body.length; i++) { x ^= x << 13; x >>>= 0; x ^= x >>> 17; x ^= x << 5; x >>>= 0; body[i] = x & 0xff; }
  // Never let the filler contain a stray magic.
  for (let i = body.indexOf('UPX!'); i >= 0; i = body.indexOf('UPX!')) body[i] ^= 0x20;
  const pack = Buffer.alloc(32);
  pack.write('UPX!', 0, 'latin1');
  pack[4] = UPX_FIXTURE_VERSION; pack[5] = UPX_FIXTURE_FORMAT; pack[6] = 8; pack[7] = 3; // method, level
  pack.writeUInt32LE(bodyBytes * 4, 16);    // u_len
  pack.writeUInt32LE(bodyBytes, 20);        // c_len
  pack.writeUInt32LE(bodyBytes * 8, 24);    // original file size
  let sum = 0; for (let i = 4; i < 31; i++) sum += pack[i];
  pack[31] = sum % 251;
  const gap = Buffer.alloc(lInfoAt - header.length);
  return Buffer.concat([header, gap, lInfo, body, pack]);
}

// Write a fixture to an explicit destination outside any app bundle.
export function writeUpxFixture(dest, options) {
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  fs.writeFileSync(dest, buildUpxFixture(options), { flag: 'wx', mode: 0o644 });
  return dest;
}
