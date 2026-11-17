// non-native.mjs — record, in littlebrother/supply/inventory.json, every LB tool that has NO native darwin-arm64
// supply path (USER-SUPPLIED adapter only) and the linux-arm64 MANAGED ISOLATED LINUX FALLBACK evidence for all 30 tools
// (from littlebrother/fallback/images.json). Nothing here is downloaded, executed or packaged (2026-11-17).
//
//   node littlebrother/supply/non-native.mjs [--inventory <file>]
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { recordInventory, INVENTORY_FILE } from '../../lb-supply-gate.mjs';
import { USER_SUPPLIED_ONLY, USER_SUPPLIED_LABEL } from '../../lb-user-supplied.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const LICENCE = {
  nmap: { spdx: 'NPSL-0.95 (Nmap Public Source License)', obligations: 'NPSL: free use/redistribution only under NPSL terms; redistribution inside proprietary software (Armor is UNLICENSED/proprietary) requires an Nmap OEM licence from Nmap Software LLC. Not shipped.' },
  burpsuite: { spdx: 'LicenseRef-PortSwigger-proprietary', obligations: 'Proprietary EULA: never redistributed. The user must install and license Burp themselves.' },
  metasploit: { spdx: 'BSD-3-Clause (framework) + mixed third-party (modules/payloads/gems under various licences)', obligations: 'BSD-3: notices; third-party module and gem licences vary per file. Official macOS installer is x86_64-only. Not shipped.' },
  searchsploit: { spdx: 'GPL-2.0-or-later (searchsploit script); Exploit-DB content under per-entry/OffSec terms', obligations: 'Script: GPL-2.0 (ship licence + source). Database: per-entry terms, ~1 GB — not shipped.' },
  responder: { spdx: 'GPL-3.0-only', obligations: 'GPL-3.0: licence + corresponding source; not shipped (LAN poisoning, needs root/raw sockets).' },
  setoolkit: { spdx: 'BSD-3-Clause (SET) + mixed (Debian: GPL-2+/Other/UNKNOWN)', obligations: 'Mixed; not shipped.' },
  'beef-xss': { spdx: 'GPL-2.0 (BeEF states a derived-work interpretation; commercial licence sold)', obligations: 'GPL-2.0: licence + source; derived-work interpretation needs legal review. Not shipped.' },
  'evil-winrm': { spdx: 'LGPL-3.0-only', obligations: 'LGPL-3.0: licence + source of the library/gem, allow relinking/replacement. Not shipped.' },
  bbot: { spdx: 'AGPL-3.0-only', obligations: 'AGPL-3.0: licence + corresponding source, including to network users of a modified version. Not shipped.' },
  netexec: { spdx: 'BSD-2-Clause', obligations: 'BSD-2: notices (plus impacket Apache-1.1-style licence and other deps). Not shipped natively: no official macOS build.' },
  wapiti: { spdx: 'GPL-2.0-or-later', obligations: 'GPL-2.0+: licence + source. Not shipped natively.' },
  whatweb: { spdx: 'GPL-2.0-or-later', obligations: 'GPL-2.0+: licence + source. Not shipped natively.' },
};

/** Armor's own components (listed separately; they are Armor, not third-party supply, so the supply gate does not apply). */
const ARMOR_OWN = {
  rea: { what: 'REA static reader (Armor\'s own lexical/behaviour rules: ../lib/rea.mjs + rea-rules.mjs, shield-rea.mjs)', licence: 'Scripture Armor (UNLICENSED, owner\'s own code)' },
  'lb-module': { what: 'Little Brother governed module (littlebrother/lib: littlebrother.mjs, methods-public.mjs, audit-log.mjs; lb-engine/lb-host/lb-scope/lb-toolkit)', licence: 'Scripture Armor (UNLICENSED, owner\'s own code)' },
};

export function recordNonNative(inventoryFile = INVENTORY_FILE) {
  for (const [tool, a] of Object.entries(ARMOR_OWN)) {
    recordInventory(tool, 'all', { tool, platform: 'all (Node)', kind: 'armor-own-code', recordedAt: new Date().toISOString(), what: a.what, licence: { spdx: 'LicenseRef-ScriptureArmor-UNLICENSED' }, obligations: a.licence,
      origin: { kind: 'this repository' }, checksum: { status: 'n/a — pinned per file in BUNDLE.json by build-standalone' }, signatures: [], scans: [],
      gate: { status: 'not-applicable', reasons: ['Armor\'s own code: covered by BUNDLE.json pins and Armor\'s own test suite, not by the third-party supply gate'] },
      quarantine: { status: 'n/a' }, behaviour: { result: 'pass', evidence: 'covered by Armor\'s own suites (test/lb-*.test.mjs: 70 tests incl. this gate, 69 pass + 1 todo on 2026-11-17); not re-run as a supply artifact' } }, inventoryFile);
  }
  const images = JSON.parse(fs.readFileSync(path.join(HERE, '..', 'fallback', 'images.json'), 'utf8'));
  const at = new Date().toISOString();
  for (const [tool, why] of Object.entries(USER_SUPPLIED_ONLY)) {
    recordInventory(tool, 'darwin-arm64', {
      tool, platform: 'darwin-arm64', kind: 'user-supplied-only', recordedAt: at, label: USER_SUPPLIED_LABEL,
      limitation: why, licence: LICENCE[tool] ?? null, obligations: LICENCE[tool]?.obligations ?? null,
      origin: null, checksum: { status: 'n/a — Armor downloads nothing for this tool' }, signatures: [], scans: [],
      gate: { status: 'not-packaged', reasons: ['user-supplied only: the user installs it; lb-user-supplied.mjs pins the user-chosen path + sha256 and runs the Armor scan before first use'] },
      quarantine: { status: 'n/a' }, behaviour: { result: 'not-available', evidence: 'nothing native exists to test; see the linux-arm64 fallback record for container evidence' },
    }, inventoryFile);
  }
  for (const t of images.tools) {
    const name = { 'testssl.sh': 'testssl-sh', 'httpx-projectdiscovery': 'httpx' }[t.name] ?? t.name;
    recordInventory(name, 'linux-arm64', {
      tool: name, platform: 'linux-arm64', kind: 'managed-isolated-linux-fallback', label: 'MANAGED ISOLATED LINUX FALLBACK — NOT NATIVE', recordedAt: at,
      version: t.version, image: { key: t.image, ref: images.images[t.image]?.ref, name: images.images[t.image]?.name }, package: t.package ?? null,
      licence: { text: t.licence, class: t.licenceClass }, origin: { kind: 'pre-existing local container image (Kali/Debian packages, apt-signed upstream)', note: 'the image was NOT fetched through the supply gate; it is used only through lb-container-fallback.mjs (opt-in, --network none, fixture targets only) and never packaged' },
      checksum: { status: 'n/a (image pinned by content id)', ref: images.images[t.image]?.ref }, signatures: [], scans: [],
      gate: { status: 'not-gated-fallback-only', reasons: ['container fallback images are pre-existing on the build Mac and are never packaged; they have not been through lb-supply-gate'] },
      quarantine: { status: 'n/a' },
      behaviour: { result: t.execution?.status === 'ran' ? 'pass' : t.execution?.status === 'help-only' ? 'partial' : 'blocked', evidence: `${t.execution?.status} (exit ${t.execution?.exit}): ${String(t.execution?.evidence ?? '').slice(0, 200)}`, sandbox: 'docker --network none --read-only --cap-drop ALL --user 65534:65534; fixture on the container loopback (littlebrother/fallback/probe-*.sh, 2026-11-17 run)' },
    }, inventoryFile);
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const a = process.argv.slice(2); const i = a.indexOf('--inventory');
  recordNonNative(i >= 0 ? path.resolve(a[i + 1]) : INVENTORY_FILE);
  console.log('recorded user-supplied-only (darwin-arm64) and linux-arm64 fallback entries');
}
