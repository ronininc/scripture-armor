// lb-user-supplied.mjs — USER-SUPPLIED TOOL ADAPTER (NOT PACKAGED BY ARMOR) (2026-11-17).
//
// For tools Armor may not or cannot ship natively (nmap without an Nmap OEM licence, Burp Suite (proprietary),
// Metasploit (x86_64-only macOS installer), responder, SET, BeEF, evil-winrm, searchsploit/Exploit-DB, bbot, netexec,
// wapiti, whatweb ...): the USER installs the tool themselves and registers ONE absolute path plus the sha256 they pin.
// Armor never downloads, installs, copies or redistributes it. Registration is still gated:
//   * the path must be absolute and resolve to a regular file (the resolved real path is what is pinned);
//   * the bytes must equal the user's sha256 pin;
//   * Scripture Armor's own scan (lb-supply-gate armorScan) must pass — any finding / scanner error refuses the
//     registration (the user's file is left exactly where it is; nothing is moved or deleted). An owner-signed
//     acknowledgement (same format and key as the supply gate) is the only release path.
// At run time resolveUserSupplied() re-hashes the file and refuses if it changed. Every record and every report is
// labelled 'USER-SUPPLIED — NOT PACKAGED BY ARMOR'.
import fs from 'node:fs';
import path from 'node:path';
import { armorScan, decide, sha256File, OWNER_ACK_KEY_FILE } from './lb-supply-gate.mjs';

export const USER_SUPPLIED_LABEL = 'USER-SUPPLIED — NOT PACKAGED BY ARMOR';
export const USER_SUPPLIED_SCHEMA = 'scripture-armor.lb-user-supplied/1';
const HEX64 = /^[a-f0-9]{64}$/;
/** Tools that may only ever be user-supplied on macOS (with the exact reason Armor does not ship them). */
export const USER_SUPPLIED_ONLY = Object.freeze({
  nmap: 'Nmap Public Source License (NPSL 0.95): redistribution inside a proprietary product needs an Nmap OEM licence — Armor holds none',
  burpsuite: 'PortSwigger proprietary licence: never redistributable',
  metasploit: 'the official macOS installer (metasploit-framework .pkg) is x86_64-only (Rosetta) and installs into /opt; Armor never runs installers; BSD-3 framework plus mixed third-party licences',
  searchsploit: 'Exploit-DB archive (~1 GB of exploit code under per-file/OffSec terms) — size and content terms rule out bundling',
  responder: 'LAN poisoning tool (GPL-3.0): needs raw sockets/root and Linux-oriented Python deps; out of the native boundary',
  setoolkit: 'social-engineering toolkit: interactive, Linux-oriented, mixed licences',
  'beef-xss': 'Ruby server application (GPL-2.0 with derived-work interpretation) needing a Ruby + gems runtime and a browser hook server',
  'evil-winrm': 'Ruby gem (LGPL-3.0) needing Ruby >= 2.3 + winrm gems; macOS system Ruby is 2.6 (deprecated) and gems would be installed into the user environment',
  bbot: 'Python application (AGPL-3.0) with large dependency set and module installers that fetch tools at run time',
  netexec: 'Python application (BSD-2) with impacket and native dependencies; no official macOS build',
  wapiti: 'Python application (GPL-2.0+) with many dependencies; no official macOS build',
  whatweb: 'Ruby application (GPL-2.0+) needing Ruby gems; no official macOS build',
});

function load(file) { try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch { return { schema: USER_SUPPLIED_SCHEMA, label: USER_SUPPLIED_LABEL, tools: {} }; } }
function save(file, reg) { const tmp = `${file}.tmp-${process.pid}`; fs.writeFileSync(tmp, `${JSON.stringify(reg, null, 2)}\n`, { mode: 0o600 }); fs.renameSync(tmp, file); }

/** Register a user-installed tool: path + user sha256 pin, scanned by Armor. Returns the record (status admitted|refused). */
export async function registerUserSupplied({ tool, file, sha256, registryFile, policy, storeDir, ack = null, scanFileImpl = null }) {
  if (!/^[a-z0-9][a-z0-9-]{0,40}$/.test(tool ?? '')) throw new Error('user-supplied: invalid tool name');
  if (!file || !path.isAbsolute(file)) throw new Error('user-supplied: the tool path must be absolute (no PATH lookup)');
  if (!HEX64.test(sha256 ?? '')) throw new Error('user-supplied: a sha256 pin chosen by the user is required');
  const real = fs.realpathSync(file); const st = fs.statSync(real);
  if (!st.isFile()) throw new Error(`user-supplied: ${real} is not a regular file`);
  const got = sha256File(real);
  const base = { label: USER_SUPPLIED_LABEL, tool, path: file, realPath: real, pinnedSha256: sha256, size: st.size, registeredAt: new Date().toISOString(), why: USER_SUPPLIED_ONLY[tool] ?? 'user chose to supply this tool' };
  let record;
  if (got !== sha256) record = { ...base, status: 'refused', reasons: [`bytes (${got}) do not match the user's sha256 pin`] };
  else {
    const scan = await armorScan(real, { policy, storeDir, executable: (st.mode & 0o111) !== 0, ...(scanFileImpl ? { scanFileImpl } : {}) });
    const entry = { tool, origin: { sha256: got }, checksum: { status: 'verified', checksumSource: 'user sha256 pin' }, signatures: [{ kind: 'user-pin', status: 'none-published' }], extraction: { problems: [] }, scans: [{ path: path.basename(real), sha256: got, scan }] };
    let ownerKeyPem = null; try { ownerKeyPem = fs.readFileSync(OWNER_ACK_KEY_FILE, 'utf8'); } catch {}
    const d = decide(entry, { ack, ownerKeyPem });
    record = { ...base, status: d.status === 'quarantined' ? 'refused' : d.status, reasons: d.reasons, scan, ...(d.ownerAck ? { ownerAck: d.ownerAck } : {}),
      note: d.status === 'quarantined' ? 'refused by the Armor scan; the user\'s file was NOT moved, modified or deleted' : 'no findings by Armor scan at or above the gate threshold' };
  }
  const reg = load(registryFile); reg.tools[tool] = record; save(registryFile, reg);
  return record;
}

/** Resolve a registered user-supplied tool at run time: re-hash; refuse if changed, unregistered or refused. */
export function resolveUserSupplied(tool, registryFile) {
  const rec = load(registryFile).tools[tool];
  if (!rec) return { ok: false, label: USER_SUPPLIED_LABEL, reason: `${tool} is not registered as a user-supplied tool` };
  if (!['admitted', 'owner-released'].includes(rec.status)) return { ok: false, label: USER_SUPPLIED_LABEL, reason: `${tool} registration was refused: ${(rec.reasons ?? []).slice(0, 3).join('; ')}` };
  let now; try { now = sha256File(rec.realPath); } catch (e) { return { ok: false, label: USER_SUPPLIED_LABEL, reason: `${rec.realPath} is unreadable: ${e.message}` }; }
  if (now !== rec.pinnedSha256) return { ok: false, label: USER_SUPPLIED_LABEL, reason: `${rec.realPath} changed since registration (sha256 ${now.slice(0, 12)}…); re-register and re-scan` };
  return { ok: true, label: USER_SUPPLIED_LABEL, path: rec.realPath, sha256: now, native: false, packaged: false };
}
