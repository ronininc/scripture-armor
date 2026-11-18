// Little Brother supply recipes (2026-11-17): exactly which official artifact, checksum source, signature and
// licence obligations apply to each tool, per platform. Consumed by lb-supply-run.mjs; every artifact goes through
// lb-supply-gate.mjs. Versions = the latest official release on 2026-11-17 unless noted.
import { behaviourFor } from './behaviour.mjs';

const GH = (repo, tag, name) => `https://github.com/${repo}/releases/download/${tag}/${name}`;
const ARCHIVE = (repo, tag) => `https://github.com/${repo}/archive/refs/tags/${tag}.tar.gz`;
const P = 'darwin-arm64';

const MIT_GO = (tool) => ({
  spdx: 'MIT', class: 'permissive',
  obligations: `MIT: ship ${tool}'s copyright + licence text (LICENSE.md from the release archive). It is a statically linked Go binary: the third-party Go modules' notices (MIT/BSD/Apache-2.0, and MPL-2.0 modules whose source must be made available — link the exact module versions from go.sum of the tag) must also ship; generate them from the tag's go.sum before release. No source-offer obligation for the MIT code itself.`,
});

const projectdiscovery = (tool, version, approxMB) => ({
  tool, version, platform: P, kind: 'upstream-binary-release', displayName: `${tool} (ProjectDiscovery)`,
  upstream: `https://github.com/projectdiscovery/${tool}`,
  artifact: { url: GH(`projectdiscovery/${tool}`, `v${version}`, `${tool}_${version}_macOS_arm64.zip`), name: `${tool}_${version}_macOS_arm64.zip`, extract: 'zip', approxMB },
  checksum: { type: 'file', url: GH(`projectdiscovery/${tool}`, `v${version}`, tool === 'katana' ? `katana-${version}-checksums.txt` : `${tool}_${version}_checksums.txt`), name: tool === 'katana' ? `katana-${version}-checksums.txt` : `${tool}_${version}_checksums.txt` },
  signatures: [{ type: 'gh-attestation', repo: `projectdiscovery/${tool}` }],
  licence: MIT_GO(tool), obligations: MIT_GO(tool).obligations, binaries: [tool], behaviour: behaviourFor(tool),
});


// ---- Portable runtimes (2026-11-17, owner request: official Node + a verified Python for every desktop OS/arch) ----------
// Node: v26.13.1 = the current Active LTS ("Lithium") and a security release (nodejs.org/dist/index.json, 2026-11-10);
// Armor's engines field is ">=24" and it needs node:sqlite + ML-KEM/ML-DSA in node:crypto (Node 24+). v27 is alpha only.
// v26.4.0 (the version first gated) predates fifteen later 26.x releases, three of them security releases.
export const NODE_VERSION = '26.13.1';
const NODE_KEYS = ['5BE8A3F6C8A5C01D106C0AD820B1A390B168D356', 'DD792F5973C6DE52C432CBDAC77ABFA00DDBF2B7', 'CC68F5A3106FF448322E48ED27F5E38D5B0A215F', '890C08DB8579162FEE0DF9DB8BEAB4DFCF555EF4', 'C82FA3AE1CBEDC6BE46B9360C43CEC45C17AB93C', '108F52B48DB57BB0CC439B2997B01419BD92F80A', '655F3B5C1FB3FA8D1A0CA6BDE4A7D232B936D2FD', 'A363A499291CBBC940DD62E41F10027AF002F8B0'];
/** Gate platform id -> official Node distribution file (nodejs.org naming). */
export const NODE_PLATFORMS = [
  { platform: 'darwin-arm64', file: `node-v${NODE_VERSION}-darwin-arm64.tar.xz`, extract: 'tar', approxMB: 30, bin: 'bin/node' },
  { platform: 'darwin-x64', file: `node-v${NODE_VERSION}-darwin-x64.tar.xz`, extract: 'tar', approxMB: 32, bin: 'bin/node' },
  { platform: 'linux-x64', file: `node-v${NODE_VERSION}-linux-x64.tar.xz`, extract: 'tar', approxMB: 32, bin: 'bin/node' },
  { platform: 'linux-arm64', file: `node-v${NODE_VERSION}-linux-arm64.tar.xz`, extract: 'tar', approxMB: 31, bin: 'bin/node' },
  { platform: 'win-x64', file: `node-v${NODE_VERSION}-win-x64.zip`, extract: 'zip', approxMB: 36, bin: 'node.exe' },
];
function nodeRecipe(p) {
  const dist = `https://nodejs.org/dist/v${NODE_VERSION}/`;
  return {
    tool: 'node', displayName: 'Node.js runtime', version: NODE_VERSION, platform: p.platform, kind: 'runtime',
    upstream: 'https://nodejs.org',
    artifact: { url: `${dist}${p.file}`, name: p.file, extract: p.extract, approxMB: p.approxMB },
    checksum: { type: 'file', url: `${dist}SHASUMS256.txt`, name: 'SHASUMS256.txt' },
    signatures: [{ type: 'openpgp', of: 'checksum', sigUrl: `${dist}SHASUMS256.txt.sig`,
      keyUrls: NODE_KEYS.map((fpr) => `https://raw.githubusercontent.com/nodejs/release-keys/HEAD/keys/${fpr}.asc`),
      expectFingerprints: NODE_KEYS,
      keyListSource: 'nodejs/node README "Release keys" (8 active releasers) + nodejs/release-keys keys/<fpr>.asc' }],
    licence: { spdx: 'MIT', class: 'permissive', thirdParty: 'node LICENSE lists bundled V8 (BSD-3), OpenSSL (Apache-2.0), ICU (Unicode), libuv (MIT), llhttp, nghttp2, zlib, brotli, sqlite (public domain), npm (Artistic-2.0) ...' },
    obligations: 'MIT + bundled components: ship node\'s LICENSE file (it aggregates every bundled component\'s licence). Armor ships ONLY the node binary + LICENSE (npm/corepack are not shipped), so npm\'s Artistic-2.0 does not apply to the shipped set. No source obligation.',
    binaries: [p.bin], shipSubset: [p.bin, 'LICENSE'],
    notes: [`Portable runtime for Armor on ${p.platform}: official nodejs.org bytes (statically linked libuv/OpenSSL/ICU/sqlite; links only OS libraries), SHASUMS256.txt + OpenPGP signature by a Node release key`],
  };
}

// Python: CPython 3.15.2 (latest stable, python.org 2026-11) from python-build-standalone release 20261110 —
// relocatable "install_only_stripped" builds (python.org's macOS/Linux builds are not relocatable; see PORTABLE-RUNTIMES.md).
export const PYTHON_VERSION = '3.15.2';
export const PBS_TAG = '20261110';
export const PYTHON_PLATFORMS = [
  { platform: 'darwin-arm64', triple: 'aarch64-apple-darwin', approxMB: 28, bin: 'python/bin/python3' },
  { platform: 'darwin-x64', triple: 'x86_64-apple-darwin', approxMB: 28, bin: 'python/bin/python3' },
  { platform: 'linux-x64', triple: 'x86_64-unknown-linux-gnu', approxMB: 37, bin: 'python/bin/python3' },
  { platform: 'linux-arm64', triple: 'aarch64-unknown-linux-gnu', approxMB: 31, bin: 'python/bin/python3' },
  { platform: 'win-x64', triple: 'x86_64-pc-windows-msvc', approxMB: 24, bin: 'python/python.exe' },
];
function pythonRecipe(p) {
  const name = `cpython-${PYTHON_VERSION}+${PBS_TAG}-${p.triple}-install_only_stripped.tar.gz`;
  return {
    tool: 'python-runtime', displayName: 'CPython (python-build-standalone)', version: `${PYTHON_VERSION}+${PBS_TAG}`, platform: p.platform, kind: 'runtime',
    upstream: 'https://github.com/astral-sh/python-build-standalone',
    artifact: { url: GH('astral-sh/python-build-standalone', PBS_TAG, name.replace('+', '%2B')), name, extract: 'tar', approxMB: p.approxMB },
    checksum: { type: 'file', url: GH('astral-sh/python-build-standalone', PBS_TAG, 'SHA256SUMS'), name: 'SHA256SUMS' },
    signatures: [{ type: 'gh-attestation', repo: 'astral-sh/python-build-standalone' }],
    licence: { spdx: 'PSF-2.0', class: 'permissive', thirdParty: 'OpenSSL (Apache-2.0), SQLite (public domain), libffi/xz/zlib/bzip2/zstd/mpdecimal (permissive), Tcl/Tk (BSD-style), ncurses (MIT-X11), libedit (BSD) — see python/share/licenses or the PSF LICENSE.txt' },
    obligations: 'PSF-2.0: retain the PSF licence and copyright notice; ship the bundled libraries\' notices. No source obligation. pip vendors certifi (MPL-2.0): ship without pip, or ship certifi\'s source files unmodified.',
    binaries: [p.bin],
    notes: ['Portable Python for the card: no host Python, no Homebrew. Decision basis: relocatable build (python.org macOS/Linux installers are not relocatable), SHA256SUMS + GitHub SLSA build-provenance attestation by the release workflow'],
  };
}

export const RECIPES = [
  projectdiscovery('nuclei', '3.11.1', 44),
  projectdiscovery('subfinder', '2.17.0', 10),
  projectdiscovery('httpx', '1.12.0', 19),
  projectdiscovery('katana', '1.8.0', 32),
  {
    tool: 'ffuf', version: '2.3.0', platform: P, kind: 'upstream-binary-release', upstream: 'https://github.com/ffuf/ffuf',
    artifact: { url: GH('ffuf/ffuf', 'v2.3.0', 'ffuf_2.3.0_macOS_arm64.tar.gz'), name: 'ffuf_2.3.0_macOS_arm64.tar.gz', extract: 'tar', approxMB: 4 },
    checksum: { type: 'file', url: GH('ffuf/ffuf', 'v2.3.0', 'ffuf_2.3.0_checksums.txt'), name: 'ffuf_2.3.0_checksums.txt' },
    signatures: [
      { type: 'gh-attestation', repo: 'ffuf/ffuf' },
      // goreleaser signs the checksum file; the signing key is the maintainer's GitHub-published key (github.com/joohoi.gpg).
      { type: 'openpgp', of: 'checksum', sigUrl: GH('ffuf/ffuf', 'v2.3.0', 'ffuf_2.3.0_checksums.txt.sig'), keyUrls: ['https://github.com/joohoi.gpg', 'https://keys.openpgp.org/vks/v1/by-fingerprint/D4060D6A12CE425E19693F3EF860001E7E0108E9', 'https://keyserver.ubuntu.com/pks/lookup?op=get&search=0xD4060D6A12CE425E19693F3EF860001E7E0108E9'], expectFingerprints: ['D4060D6A12CE425E19693F3EF860001E7E0108E9'], keyListSource: 'signing fingerprint D4060D6A12CE425E19693F3EF860001E7E0108E9 is named in ffuf/ffuf .github/workflows/release.yml; the maintainer\'s GitHub keys (github.com/joohoi.gpg) and two public keyservers were tried for the public key' },
    ],
    licence: { spdx: 'MIT', class: 'permissive' }, obligations: MIT_GO('ffuf').obligations, binaries: ['ffuf'], behaviour: behaviourFor('ffuf'),
  },
  {
    tool: 'gobuster', version: '3.8.2', platform: P, kind: 'upstream-binary-release', upstream: 'https://github.com/OJ/gobuster',
    artifact: { url: GH('OJ/gobuster', 'v3.8.2', 'gobuster_Darwin_arm64.tar.gz'), name: 'gobuster_Darwin_arm64.tar.gz', extract: 'tar', approxMB: 4 },
    checksum: { type: 'file', url: GH('OJ/gobuster', 'v3.8.2', 'gobuster_3.8.2_checksums.txt'), name: 'gobuster_3.8.2_checksums.txt' },
    signatures: [{ type: 'gh-attestation', repo: 'OJ/gobuster' }],
    licence: { spdx: 'Apache-2.0', class: 'permissive' },
    obligations: 'Apache-2.0: ship the LICENSE text and any NOTICE file unchanged; state changes if modified. Go module notices (as for the other Go tools) must ship. No source obligation.',
    binaries: ['gobuster'], behaviour: behaviourFor('gobuster'),
  },
  {
    tool: 'dalfox', version: '3.3.0', platform: P, kind: 'upstream-binary-release', upstream: 'https://github.com/hahwul/dalfox',
    artifact: { url: GH('hahwul/dalfox', 'v3.3.0', 'dalfox-v3.3.0-macos-aarch64.tar.gz'), name: 'dalfox-v3.3.0-macos-aarch64.tar.gz', extract: 'tar', approxMB: 7 },
    checksum: { type: 'file', url: GH('hahwul/dalfox', 'v3.3.0', 'dalfox-v3.3.0-macos-aarch64.tar.gz.sha256'), name: 'dalfox-v3.3.0-macos-aarch64.tar.gz.sha256' },
    signatures: [{ type: 'gh-attestation', repo: 'hahwul/dalfox' }],
    licence: { spdx: 'MIT', class: 'permissive' },
    obligations: 'MIT: ship LICENSE. dalfox v3 is Rust: the statically linked crates\' licences (dalfox.cdx.xml SBOM on the release lists them) must ship as notices.',
    binaries: ['dalfox'], behaviour: behaviourFor('dalfox'),
  },
  {
    tool: 'clamav', version: '1.5.4', platform: P, kind: 'upstream-binary-release', upstream: 'https://github.com/Cisco-Talos/clamav',
    artifact: { url: GH('Cisco-Talos/clamav', 'clamav-1.5.4', 'clamav-1.5.4.macos.universal.pkg'), name: 'clamav-1.5.4.macos.universal.pkg', extract: 'pkg', approxMB: 167 },
    checksum: { type: 'github-digest', repo: 'Cisco-Talos/clamav', tag: 'clamav-1.5.4' },
    signatures: [
      { type: 'pkg' },
      { type: 'openpgp', of: 'artifact', sigUrl: GH('Cisco-Talos/clamav', 'clamav-1.5.4', 'clamav-1.5.4.macos.universal.pkg.sig'), keyUrls: ['https://raw.githubusercontent.com/Cisco-Talos/clamav-documentation/main/src/manual/cisco-talos.gpg'], keyListSource: 'docs.clamav.net "Verifying ClamAV.net Downloads with GPG" (Cisco-Talos/clamav-documentation)' },
    ],
    licence: { spdx: 'GPL-2.0-only', class: 'copyleft', thirdParty: 'statically linked: OpenSSL (Apache-2.0), libcurl (curl), zlib, bzip2, libxml2 (MIT), PCRE2 (BSD-3), json-c (MIT), ncurses (MIT-X11), libmspack (LGPL-2.1), UnRAR (unRAR licence: may not be used to re-create the RAR compression algorithm), Rust crates' },
    obligations: 'GPL-2.0: ship COPYING + every third-party licence in the pkg (COPYING/ directory); accompany the binaries with the complete corresponding source (clamav-1.5.4.tar.gz from the same release, which includes libclamav, libclammspack (LGPL-2.1) and libclamunrar) or a written offer valid 3 years; same for any modification. The pkg is NOT installed — only its payload is extracted. NO SIGNATURE DATABASE is shipped: the ClamAV databases (main/daily/bytecode .cvd) are distributed by Cisco-Talos separately under their own terms and must be fetched by the user with freshclam (rate-limited, mirror terms) or supplied by the user; Armor must not redistribute them.',
    binaries: ['clamscan'], behaviour: behaviourFor('clamav'), scanExtra: [/\.dylib$/],
    missingDependencies: ['ClamAV signature database (freshclam download or user-supplied; never bundled)'],
  },
  {
    tool: 'exiftool', version: '13.64', platform: P, kind: 'upstream-source-release', upstream: 'https://exiftool.org',
    // exiftool.org links the release to its SourceForge project; the trust anchor is exiftool.org/checksums.txt (SHA2-256).
    artifact: { url: 'https://sourceforge.net/projects/exiftool/files/Image-ExifTool-13.64.tar.gz/download', name: 'Image-ExifTool-13.64.tar.gz', extract: 'tar', approxMB: 8 },
    checksum: { type: 'file', url: 'https://exiftool.org/checksums.txt', name: 'checksums.txt' },
    signatures: [{ type: 'none', kind: 'publisher-signature', detail: 'exiftool.org publishes checksums.txt (SHA1/SHA2-256/MD5) only; no OpenPGP signature or attestation exists for the Perl distribution' }],
    licence: { spdx: 'Artistic-1.0-Perl OR GPL-1.0-or-later', class: 'perl-terms' },
    obligations: '"Same terms as Perl itself": Artistic-1.0 or GPL-1.0+. Redistributing the unmodified Perl distribution with its README/licence statement satisfies both (the program IS its source). Modified copies must be documented/renamed (Artistic) or carry source (GPL). Runs on the system /usr/bin/perl (Apple, 5.34) — Perl itself is NOT shipped.',
    scanAll: true, binaries: ['exiftool'], behaviour: behaviourFor('exiftool'),
    missingDependencies: ['uses the macOS system perl (/usr/bin/perl 5.34); Apple marks scripting runtimes deprecated — a future macOS may drop it'],
  },
  {
    tool: 'testssl-sh', displayName: 'testssl.sh', version: '3.2.5', platform: P, kind: 'upstream-source-tag', upstream: 'https://github.com/testssl/testssl.sh',
    artifact: { url: ARCHIVE('testssl/testssl.sh', 'v3.2.5'), name: 'testssl.sh-v3.2.5.tar.gz', extract: 'tar', approxMB: 10 },
    checksum: { type: 'git-tree', repo: 'testssl/testssl.sh', tag: 'v3.2.5' },
    signatures: [{ type: 'git-tag', repo: 'testssl/testssl.sh', tag: 'v3.2.5' }],
    licence: { spdx: 'GPL-2.0-only', class: 'copyleft' },
    obligations: 'GPL-2.0: the script is its own source; ship LICENSE and keep copyright headers; modifications must stay GPL-2.0 with source. The tag archive also contains prebuilt Linux OpenSSL binaries under bin/ (not for macOS) — those are NOT shipped. Uses the system /bin/bash (3.2) and an OpenSSL/LibreSSL binary at runtime (macOS /usr/bin/openssl is LibreSSL: reduced cipher coverage).',
    scanAll: true, binaries: ['testssl.sh'], behaviour: behaviourFor('testssl-sh'),
    missingDependencies: ['system bash 3.2 + /usr/bin/openssl (LibreSSL 3.3) — testssl.sh warns about LibreSSL coverage; a full OpenSSL build is not shipped'],
  },
  {
    tool: 'sqlmap', version: '1.10.11', platform: P, kind: 'upstream-source-release', upstream: 'https://github.com/sqlmapproject/sqlmap',
    artifact: { url: 'https://files.pythonhosted.org/packages/47/db/8a61684d95050ba8b89388d7d8f3851b289e8be1c762118c7a7114a2c2bb/sqlmap-1.10.11.tar.gz', name: 'sqlmap-1.10.11.tar.gz', extract: 'tar', approxMB: 7 },
    checksum: { type: 'pypi', project: 'sqlmap' },
    signatures: [{ type: 'none', kind: 'pypi-attestation', detail: 'PyPI lists no PEP 740 attestation for sqlmap 1.10.11 (checked via the PyPI integrity API by the operator); sdist is unsigned' }],
    licence: { spdx: 'GPL-2.0-or-later', class: 'copyleft', note: 'sqlmap states its own interpretation: software using/integrating sqlmap is a derivative work and must be GPL unless a commercial licence is bought; thirdparty/ carries BSD/MIT/LGPL/PSF components (doc/THIRD-PARTY.md)' },
    obligations: 'GPL-2.0+: ship LICENSE + doc/THIRD-PARTY.md, keep notices; it is distributed as source (satisfies the source obligation for sqlmap itself). Per sqlmap\'s licence interpretation, integrating it into proprietary Armor requires an owner/legal decision or a commercial licence from the sqlmap authors. Needs a Python 3 runtime (see python-runtime).',
    scanAll: true, binaries: ['sqlmap'], behaviour: behaviourFor('sqlmap'),
    missingDependencies: ['Python 3 runtime (python-runtime recipe or user-supplied)'],
  },
  {
    tool: 'ssh-audit', version: '3.9.0', platform: P, kind: 'upstream-source-release', upstream: 'https://github.com/jtesta/ssh-audit',
    artifact: { url: GH('jtesta/ssh-audit', 'v3.9.0', 'v3.9.0.tar.gz'), name: 'v3.9.0.tar.gz', extract: 'tar', approxMB: 1 },
    checksum: { type: 'github-digest', repo: 'jtesta/ssh-audit', tag: 'v3.9.0' },
    signatures: [
      { type: 'gh-attestation', repo: 'jtesta/ssh-audit' },
      { type: 'openpgp', of: 'artifact', sigUrl: GH('jtesta/ssh-audit', 'v3.9.0', 'v3.9.0.tar.gz.sig'), keyUrls: [GH('jtesta/ssh-audit', 'v3.9.0', 'jtesta_2026-2029.asc'), GH('jtesta/ssh-audit', 'v3.9.0', 'jtesta_2020-2025.asc')], keyListSource: 'keys published as assets of the same release (jtesta_2026-2029.asc is itself signed by the 2020-2025 key)' },
    ],
    licence: { spdx: 'MIT', class: 'permissive' },
    obligations: 'MIT: ship LICENSE. Needs a Python 3 runtime (see python-runtime).',
    scanAll: true, binaries: ['ssh-audit'], behaviour: behaviourFor('ssh-audit'),
    missingDependencies: ['Python 3 runtime (python-runtime recipe or user-supplied)'],
  },
  {
    tool: 'nikto', version: '2.6.1', platform: P, kind: 'upstream-source-tag', upstream: 'https://github.com/sullo/nikto',
    artifact: { url: ARCHIVE('sullo/nikto', '2.6.1'), name: 'nikto-2.6.1.tar.gz', extract: 'tar', approxMB: 2 },
    checksum: { type: 'git-tree', repo: 'sullo/nikto', tag: '2.6.1' },
    signatures: [{ type: 'git-tag', repo: 'sullo/nikto', tag: '2.6.1' }],
    licence: { spdx: 'GPL-2.0-only (code); databases under separate CIRT.net terms', class: 'copyleft+restricted-data' },
    obligations: 'GPL-2.0 for the Perl code (ship COPYING + COPYING.LibWhisker; it is its own source). The databases are NOT GPL: program/databases/db_* (2.6.1) state "(c) 2001 Chris Sullo, All Rights Reserved. This file may only be distributed and used with the full Nikto package. This file may not be used with any software product without written permission from Chris Sullo (sullo@cirt.net)" — shipping or driving them from Armor needs that written permission. Runs on the system /usr/bin/perl; HTTPS needs Net::SSLeay, which macOS system perl does not ship.',
    notes: ['Armor scan coverage gap: the 32 program/plugins/*.plugin files are Perl without a shebang or a known extension, so Armor\'s classifier filed them as data (not lexically analysed)'],
    scanAll: true, binaries: ['nikto'], behaviour: behaviourFor('nikto'),
    missingDependencies: ['Net::SSLeay / IO::Socket::SSL for HTTPS targets (not in macOS system perl)'],
  },
  {
    tool: 'yara', version: '4.6.0', platform: P, kind: 'source-build', upstream: 'https://github.com/VirusTotal/yara',
    artifact: { url: ARCHIVE('VirusTotal/yara', 'v4.6.0'), name: 'yara-4.6.0.tar.gz', extract: 'tar', approxMB: 2 },
    checksum: { type: 'git-tree', repo: 'VirusTotal/yara', tag: 'v4.6.0' },
    signatures: [{ type: 'git-tag', repo: 'VirusTotal/yara', tag: 'v4.6.0' }],
    licence: { spdx: 'BSD-3-Clause', class: 'permissive' }, obligations: 'BSD-3-Clause: ship COPYING; no endorsement. If built with OpenSSL/jansson/libmagic, their licences ship too.',
    scanAll: true, binaries: ['yara'], build: 'autotools (bootstrap.sh needs autoconf/automake/libtool) — only after the source tree is admitted',
    missingDependencies: ['autoconf, automake (bootstrap.sh); libtoolize — absent on this Mac (Apple /usr/bin/libtool is not GNU libtool)'],
  },
  {
    tool: 'john', version: '1.9.0-jumbo-1', platform: P, kind: 'source-build', upstream: 'https://www.openwall.com/john/',
    artifact: { url: 'https://www.openwall.com/john/k/john-1.9.0-jumbo-1.tar.xz', name: 'john-1.9.0-jumbo-1.tar.xz', extract: 'tar', approxMB: 34 },
    checksum: { type: 'signature' },
    signatures: [{ type: 'openpgp', of: 'artifact', sigUrl: 'https://www.openwall.com/john/k/john-1.9.0-jumbo-1.tar.xz.sign', keyUrls: ['https://www.openwall.com/signatures/openwall-offline-signatures.asc'], expectFingerprints: ['297AD21CF86C948081520C1805C027FD4BDC136E'], keyListSource: 'www.openwall.com/signatures/ (fingerprint 297A D21C F86C 9480 8152 0C18 05C0 27FD 4BDC 136E)' }],
    licence: { spdx: 'GPL-2.0-or-later (core) + mixed jumbo licences', class: 'copyleft' },
    obligations: 'GPL-2.0+: ship doc/LICENSE + doc/COPYING; jumbo files carry relaxed/BSD/public-domain notices (doc/LICENSE.mpi etc.) that must be kept; corresponding source (this tarball) must accompany binaries or a written offer. Linking OpenSSL needs the GPL OpenSSL exception stated in doc/LICENSE.',
    scanAll: true, binaries: ['john'], build: 'src/configure && make — only after the source tree is admitted',
    notes: ['1.9.0-jumbo-1 (2019) is the latest SIGNED release; Kali ships a 2026 git snapshot that has no signed release artifact'],
  },
  {
    tool: 'hydra', version: '9.7', platform: P, kind: 'source-build', upstream: 'https://github.com/vanhauser-thc/thc-hydra',
    artifact: { url: ARCHIVE('vanhauser-thc/thc-hydra', 'v9.7'), name: 'thc-hydra-9.7.tar.gz', extract: 'tar', approxMB: 1 },
    checksum: { type: 'git-tree', repo: 'vanhauser-thc/thc-hydra', tag: 'v9.7' },
    signatures: [{ type: 'git-tag', repo: 'vanhauser-thc/thc-hydra', tag: 'v9.7' }],
    licence: { spdx: 'AGPL-3.0-only WITH OpenSSL-exception', class: 'network-copyleft' },
    obligations: 'AGPL-3.0 (+ OpenSSL linking exception): ship LICENSE; corresponding source must accompany binaries or be offered; AGPL §13: if users interact with a modified hydra over a network, that source must be offered to them too. Bundling in proprietary Armor is aggregation only if hydra stays a separate program — owner/legal decision recorded as required.',
    scanAll: true, binaries: ['hydra'], build: './configure && make — only after the source tree is admitted',
    missingDependencies: ['optional protocol libs (libssh, mysql, postgres, freerdp...) absent; a minimal build would cover fewer protocols'],
  },
  {
    tool: 'hashcat', version: '8.0.0', platform: P, kind: 'source-build', upstream: 'https://hashcat.net/hashcat/',
    // The GitHub/hashcat.net 7z is the Linux+Windows BINARY release (1,500 prebuilt .so/.dll/ELF/PE modules, no macOS
    // binary); macOS needs a source build, so the gate takes the signed SOURCE tarball from hashcat.net.
    artifact: { url: 'https://hashcat.net/files/hashcat-8.0.0.tar.gz', name: 'hashcat-8.0.0.tar.gz', extract: 'tar', approxMB: 25 },
    checksum: { type: 'signature' },
    signatures: [{ type: 'openpgp', of: 'artifact', sigUrl: 'https://hashcat.net/files/hashcat-8.0.0.tar.gz.asc', keyUrls: ['https://keyserver.ubuntu.com/pks/lookup?op=get&search=0xA70833229D040B4199CC00523C17DA8B8A16544F'], expectFingerprints: ['A70833229D040B4199CC00523C17DA8B8A16544F'], keyListSource: 'fingerprint published on hashcat.net/hashcat/ ("A708 3322 9D04 0B41 99CC 0052 3C17 DA8B 8A16 544F"); key fetched from keyserver.ubuntu.com (keys.openpgp.org serves it without a user ID, which OpenPGP.js cannot verify against)' }],
    licence: { spdx: 'MIT', class: 'permissive' }, obligations: 'MIT: ship docs/license.txt; bundled deps (deps/: LZMA SDK public domain, zlib, xxHash BSD-2, unrar licence for the optional unrar module) keep their notices.',
    scanAll: true, binaries: ['hashcat'], build: 'make (Metal backend on macOS) — only after the source tree is admitted',
    notes: ['A first attempt gated the 8.0.0 .7z binary release; it holds ~1,500 prebuilt Linux/Windows modules (no macOS binary) and was stopped after 3 Ghidra scans and discarded — the source tarball is the relevant artifact for darwin-arm64'],
  },
  {
    tool: 'binwalk', version: '3.1.0', platform: P, kind: 'source-build', upstream: 'https://github.com/ReFirmLabs/binwalk',
    artifact: { url: ARCHIVE('ReFirmLabs/binwalk', 'v3.1.0'), name: 'binwalk-3.1.0.tar.gz', extract: 'tar', approxMB: 2 },
    checksum: { type: 'git-tree', repo: 'ReFirmLabs/binwalk', tag: 'v3.1.0' },
    signatures: [{ type: 'git-tag', repo: 'ReFirmLabs/binwalk', tag: 'v3.1.0' }],
    licence: { spdx: 'MIT', class: 'permissive' }, obligations: 'MIT: ship LICENSE + the licences of every statically linked crate (cargo about / Cargo.lock).',
    scanAll: true, binaries: ['binwalk'], build: 'cargo build --release --locked (crates.io dependencies, checksum-pinned by Cargo.lock) — only after the source tree is admitted',
    missingDependencies: ['binwalk v3 extraction relies on external extractors (7z, sasquatch, jefferson, unblob tools...) for most formats; signature identification works without them'],
  },
  ...NODE_PLATFORMS.map(nodeRecipe),
  {
    tool: 'ghidra', displayName: 'Ghidra (Armor binary-scan engine)', version: '12.2', platform: 'all (Java) + darwin-arm64 natives', kind: 'armor-engine',
    upstream: 'https://github.com/NationalSecurityAgency/ghidra',
    artifact: { url: GH('NationalSecurityAgency/ghidra', 'Ghidra_12.2_build', 'ghidra_12.2_PUBLIC_20261016.zip'), name: 'ghidra_12.2_PUBLIC_20261016.zip', extract: 'zip', approxMB: 570,
      // ~1.3 GB unpacked would take the shared 8 GB Mac below the 5 GB free floor: unpack only what the gate must scan
      // (native executables/libraries under */os/*, launch scripts, Python/shell scripts) plus every licence/notice file.
      // The full per-file provenance comparison reads the verified zip in place (compare-bundle.mjs --official-zip).
      extractInclude: ['*/os/*', '*/support/*', '*/ghidraRun', '*.sh', '*.py', '*.bat', '*LICENSE*', '*NOTICE*', '*/licenses/*', '*/GPL/*'],
      extractWhy: 'disk floor: natives + scripts + notices only; per-file provenance of the whole release is checked from the zip in place' },
    checksum: { type: 'github-digest', repo: 'NationalSecurityAgency/ghidra', tag: 'Ghidra_12.2_build', alsoReleaseNotes: true },
    signatures: [{ type: 'gh-attestation', repo: 'NationalSecurityAgency/ghidra' }],
    licence: { spdx: 'Apache-2.0 (+ GPL-3.0 components under GPL/)', class: 'permissive+gpl-components' },
    obligations: 'Apache-2.0: ship LICENSE, NOTICE and licenses/ (third-party jars: BSD/MIT/EPL/LGPL…). The GPL/ directory (e.g. DemanglerGnu, GPL-3.0) ships its source in the distribution; keep it, or provide source on request. Armor already ships a pruned, re-signed copy.',
    scanNativesOnly: true, binaries: [],
  },
  {
    tool: 'temurin-jdk', displayName: 'Eclipse Temurin JDK (Ghidra runtime)', version: '25.0.5+8', platform: P, kind: 'armor-engine',
    upstream: 'https://adoptium.net',
    artifact: { url: GH('adoptium/temurin25-binaries', 'jdk-25.0.5%2B8', 'OpenJDK25U-jdk_aarch64_mac_hotspot_25.0.5_8.tar.gz'), name: 'OpenJDK25U-jdk_aarch64_mac_hotspot_25.0.5_8.tar.gz', extract: 'tar', approxMB: 200 },
    checksum: { type: 'file', url: GH('adoptium/temurin25-binaries', 'jdk-25.0.5%2B8', 'OpenJDK25U-jdk_aarch64_mac_hotspot_25.0.5_8.tar.gz.sha256.txt'), name: 'OpenJDK25U-jdk_aarch64_mac_hotspot_25.0.5_8.tar.gz.sha256.txt' },
    signatures: [
      { type: 'openpgp', of: 'artifact', sigUrl: GH('adoptium/temurin25-binaries', 'jdk-25.0.5%2B8', 'OpenJDK25U-jdk_aarch64_mac_hotspot_25.0.5_8.tar.gz.sig'), keyUrls: ['https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x3B04D753C9050D9A5D343F39843C48A565F8F04B'], expectFingerprints: ['3B04D753C9050D9A5D343F39843C48A565F8F04B'], keyListSource: 'adoptium/temurin-build sbin/common/downloaders.sh pins 3B04D753C9050D9A5D343F39843C48A565F8F04B from keyserver.ubuntu.com' },
    ],
    licence: { spdx: 'GPL-2.0-only WITH Classpath-exception-2.0', class: 'copyleft-with-exception' },
    obligations: 'GPL-2.0 + Classpath Exception: ship legal/ (all module notices, incl. third-party) and the LICENSE; accompany with corresponding source or a written offer — Adoptium publishes it (OpenJDK25U-jdk-sources_25.0.5_8.tar.gz in the same release).',
    binaries: [],
  },
  ...PYTHON_PLATFORMS.map(pythonRecipe),
];
