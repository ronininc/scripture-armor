// lib/twin-scan.mjs — strictly sequential defensive posture scan for a digital twin.
//
// Stage order is fixed: hardware → firmware → software. Each stage receives the
// prior stage's structured summary so cross-layer risks are visible in sequence.
// Authorized static analysis only: files are read as data. Nothing in the twin
// is executed, no network is opened, Ghidra is never invoked, and third-party
// binaries are never decompiled. Secret values are redacted from evidence.
//
// Reuses the repository's static primitives:
//   lib/rea.mjs            intake screening of the software layer
//   scan-langs.mjs         language-scoped source, manifest, and secret rules
// sandbox-review.mjs remains the macOS Seatbelt file-review lane; this chain
// does not launch it, spawn workers, or execute twin payloads.

import { createHash } from 'node:crypto';
import {
  existsSync, lstatSync, readdirSync, readFileSync, realpathSync, statSync,
} from 'node:fs';
import {
  basename, dirname, extname, isAbsolute, join, relative, resolve, sep,
} from 'node:path';
import { inspect as reaInspect } from './rea.mjs';
import {
  composeAndClean, createLineScanner, detectLangs, htmlFindings, manifestFindings,
  multilineFindings,
} from '../scan-langs.mjs';
import { emitFindingReports } from '../scripture-armor/finding-reports.mjs';

export const TWIN_SCHEMA = 'scripture-armor.digital-twin/1';
export const REPORT_SCHEMA = 'scripture-armor.twin-scan/1';
export const STAGE_ORDER = Object.freeze(['hardware', 'firmware', 'software']);

export const USAGE = `Defensive digital-twin posture scan (static, sequential).

Usage:
  node twin-scan.mjs <twin-dir-or-manifest> [--json] [--findings-dir <dir>]
  node twin-scan.mjs --help

The scan always runs in this order:
  1. hardware   SoC/CPU/board/peripheral inventory, Secure Boot / SIP / TPM /
                IOMMU / DMA protection, debug interfaces (JTAG/UART/SWD),
                isolation and privilege posture
  2. firmware   signature and hash status, rollback / unsigned-update flags,
                bootloader / UEFI / BMC / embedded config, weak crypto and
                hardcoded-credential indicators in firmware metadata
  3. software   source, dependency/SBOM manifests, runtime/service configs,
                and lib/rea.mjs intake screening

Each stage receives the prior stage summary. The report is a single JSON
object with stage receipts, per-stage verdicts, unified findings, and an
overall verdict.

Containment: static reads only. No target execution, no network egress, no
Ghidra, no decompilation, no exploit generation, no secret printing.

Exit: 0 pass · 1 warn or fail · 2 refused or usage error
`;

const MAX_FILES = 4000;
const MAX_FILE_BYTES = 1_500_000;
const MAX_JSON_BYTES = 1_000_000;
const SKIP_DIRS = new Set(['.git', 'node_modules', '__pycache__', '.venv', 'venv', '.next', 'coverage']);
const TEXT_EXT = new Set([
  '', '.json', '.jsonc', '.yml', '.yaml', '.toml', '.cfg', '.conf', '.ini', '.config',
  '.txt', '.md', '.mjs', '.js', '.cjs', '.ts', '.tsx', '.jsx', '.py', '.sh', '.bash',
  '.zsh', '.rb', '.go', '.rs', '.c', '.h', '.cc', '.cpp', '.xml', '.plist', '.service',
  '.socket', '.timer', '.mount', '.env', '.properties', '.dts', '.dtsi',
]);
const FIRMWARE_BIN_EXT = new Set(['.bin', '.img', '.rom', '.fd', '.efi', '.cap', '.fw', '.hex']);
const MANIFEST_NAMES = ['twin.json', 'digital-twin.json'];
const HARDWARE_NAMES = ['hardware.json', 'posture.json', 'board.json'];
const FIRMWARE_NAMES = ['firmware.json', 'manifest.json'];

const SEV_RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

class TwinScanError extends Error {
  constructor(reason, extra = {}) {
    super(reason);
    this.reason = reason;
    this.extra = extra;
  }
}

function sha256(buf) {
  return createHash('sha256').update(buf).digest('hex');
}

function canonical(value) {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (value && typeof value === 'object') {
    return `{${Object.keys(value).sort().map((k) => `${JSON.stringify(k)}:${canonical(value[k])}`).join(',')}}`;
  }
  return JSON.stringify(value);
}

function receiptOf(stage, payload) {
  return sha256(canonical({ stage, payload }));
}

function nowIso() {
  return new Date().toISOString();
}

function redactEvidence(text) {
  return String(text ?? '')
    .replace(/-----BEGIN [^-]+-----[\s\S]*?-----END [^-]+-----/g, '[redacted-key]')
    .replace(/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, '[redacted-aws-key]')
    .replace(/\bgh[pousr]_[A-Za-z0-9]{20,}\b/g, '[redacted-token]')
    .replace(/\b(?:sk|rk)_live_[A-Za-z0-9]{8,}\b/g, '[redacted-token]')
    .replace(/\b(password|passwd|pwd|secret|token|api[_-]?key|passphrase)\s*[:=]\s*([^\s,;]+)/gi, '$1=[redacted]')
    .replace(/[A-Za-z0-9_+/=-]{24,}/g, (m) => `${m.slice(0, 4)}…[redacted ${m.length}]`)
    .slice(0, 400);
}

function finding({ stage, ruleId, severity, evidence, remediation, file = null, line = null }) {
  return {
    stage,
    ruleId,
    severity,
    evidence: redactEvidence(evidence),
    remediation,
    ...(file ? { file } : {}),
    ...(line ? { line } : {}),
  };
}

function sortFindings(list) {
  return [...list].sort((a, b) => {
    const stage = STAGE_ORDER.indexOf(a.stage) - STAGE_ORDER.indexOf(b.stage);
    if (stage) return stage;
    const sev = (SEV_RANK[b.severity] ?? 0) - (SEV_RANK[a.severity] ?? 0);
    if (sev) return sev;
    const rule = String(a.ruleId).localeCompare(String(b.ruleId));
    if (rule) return rule;
    return String(a.evidence).localeCompare(String(b.evidence));
  });
}

function verdictFromFindings(findings) {
  if (findings.some((f) => f.severity === 'critical' || f.severity === 'high')) return 'fail';
  if (findings.some((f) => f.severity === 'medium' || f.severity === 'low')) return 'warn';
  return 'pass';
}

function worse(a, b) {
  const rank = { pass: 0, warn: 1, fail: 2, refused: 3 };
  return (rank[a] ?? 0) >= (rank[b] ?? 0) ? a : b;
}

function truthy(v) {
  if (v === true || v === 1) return true;
  if (typeof v === 'string') return /^(true|yes|on|enabled|locked|enforced|active|present)$/i.test(v.trim());
  return false;
}

function falsy(v) {
  if (v === false || v === 0) return true;
  if (typeof v === 'string') return /^(false|no|off|disabled|unlocked|open|exposed|absent)$/i.test(v.trim());
  return false;
}

function debugExposed(v) {
  if (v === true || v === 1) return true;
  if (v === false || v === 0 || v == null) return false;
  if (typeof v === 'string') return /^(true|yes|on|enabled|open|exposed|unlocked|unfused)$/i.test(v.trim());
  if (typeof v === 'object') {
    if ('exposed' in v) return debugExposed(v.exposed);
    if ('enabled' in v) return debugExposed(v.enabled);
    if ('state' in v) return debugExposed(v.state);
  }
  return false;
}

function debugDeclared(v) {
  return v !== undefined && v !== null && v !== '';
}

function containedPath(rootReal, candidate) {
  let real;
  try { real = realpathSync(candidate); } catch { return false; }
  return real === rootReal || real.startsWith(rootReal + sep);
}

function refuseSymlink(p, label) {
  let st;
  try { st = lstatSync(p); } catch (e) {
    throw new TwinScanError(`${label} is missing or unreadable (${e.code || e.message})`);
  }
  if (st.isSymbolicLink()) throw new TwinScanError(`${label} is a symlink; refusing to follow it`);
  return st;
}

function readBounded(file, max = MAX_FILE_BYTES) {
  const st = refuseSymlink(file, file);
  if (!st.isFile()) throw new TwinScanError(`${file} is not a regular file`);
  if (st.size > max) throw new TwinScanError(`${file} exceeds the ${max}-byte read limit`);
  return readFileSync(file);
}

function readJsonFile(file, label) {
  const buf = readBounded(file, MAX_JSON_BYTES);
  let parsed;
  try { parsed = JSON.parse(buf.toString('utf8')); } catch (e) {
    throw new TwinScanError(`${label} is not valid JSON (${e.message})`);
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new TwinScanError(`${label} must be a JSON object`);
  }
  return parsed;
}

function isAppBundle(p) {
  return p.split(/[\\/]/).some((part) => part.endsWith('.app'));
}

function* walkFiles(root, budget) {
  const stack = [root];
  while (stack.length && budget.files < MAX_FILES) {
    const dir = stack.pop();
    let entries = [];
    try { entries = readdirSync(dir, { withFileTypes: true }); } catch { continue; }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const e of entries) {
      const p = join(dir, e.name);
      if (isAppBundle(p)) continue;
      if (e.isSymbolicLink()) continue;
      if (e.isDirectory()) {
        if (!SKIP_DIRS.has(e.name) && !e.name.endsWith('.app')) stack.push(p);
      } else if (e.isFile()) {
        budget.files += 1;
        yield p;
        if (budget.files >= MAX_FILES) return;
      }
    }
  }
}

function firstExisting(root, names) {
  for (const n of names) {
    const p = join(root, n);
    if (existsSync(p)) return p;
  }
  return null;
}

function resolveUnder(rootReal, rel, label) {
  if (typeof rel !== 'string' || !rel.trim()) throw new TwinScanError(`${label} path is empty`);
  if (isAbsolute(rel) || rel.split(/[\\/]/).includes('..') || rel.includes('\0')) {
    throw new TwinScanError(`${label} path escapes the twin root`);
  }
  const abs = resolve(rootReal, rel);
  if (!existsSync(abs)) throw new TwinScanError(`${label} is missing: ${rel}`);
  refuseSymlink(abs, label);
  if (!containedPath(rootReal, abs)) throw new TwinScanError(`${label} resolves outside the twin root`);
  return abs;
}

function refusedReport(reason, target = null) {
  return {
    schema: REPORT_SCHEMA,
    twinId: null,
    target,
    stageOrder: [...STAGE_ORDER],
    stages: [],
    findings: [finding({
      stage: 'hardware',
      ruleId: 'twin.input-refused',
      severity: 'critical',
      evidence: reason,
      remediation: 'Provide a readable twin directory or twin.json manifest with hardware, firmware, and software layers.',
    })],
    verdict: 'refused',
    reason,
    containment: containmentFlags(),
  };
}

function containmentFlags() {
  return {
    authorizedStaticAnalysis: true,
    targetExecuted: false,
    networkEgress: false,
    ghidraInvoked: false,
    decompiled: false,
    exploitGenerated: false,
    secretsPrinted: false,
    hostAttack: false,
  };
}

/** Load and validate a twin directory or manifest. Throws TwinScanError. */
export function loadTwin(target) {
  if (target == null || String(target).trim() === '') {
    throw new TwinScanError('missing twin path');
  }
  const abs = resolve(String(target));
  if (!existsSync(abs)) throw new TwinScanError(`twin path does not exist: ${abs}`);
  const st = refuseSymlink(abs, 'twin path');
  let root;
  let manifestPath = null;
  let manifest = null;

  if (st.isFile()) {
    if (!/\.json$/i.test(abs)) throw new TwinScanError('manifest must be a .json file');
    manifestPath = abs;
    root = dirname(abs);
    manifest = readJsonFile(abs, 'twin manifest');
  } else if (st.isDirectory()) {
    root = abs;
    const found = firstExisting(root, MANIFEST_NAMES);
    if (found) {
      manifestPath = found;
      manifest = readJsonFile(found, 'twin manifest');
    }
  } else {
    throw new TwinScanError('twin path must be a directory or a JSON manifest');
  }

  const rootReal = realpathSync(root);
  if (manifest) {
    if (manifest.schema && manifest.schema !== TWIN_SCHEMA) {
      throw new TwinScanError(`unsupported twin schema: ${manifest.schema}`);
    }
  }

  const hardwareManifest = manifest?.hardware?.manifest
    ? resolveUnder(rootReal, manifest.hardware.manifest, 'hardware manifest')
    : (firstExisting(join(rootReal, 'hardware'), HARDWARE_NAMES)
      || firstExisting(rootReal, HARDWARE_NAMES.map((n) => n)));
  const firmwareManifest = manifest?.firmware?.manifest
    ? resolveUnder(rootReal, manifest.firmware.manifest, 'firmware manifest')
    : (firstExisting(join(rootReal, 'firmware'), FIRMWARE_NAMES)
      || firstExisting(rootReal, ['firmware.json']));
  const softwareRoot = manifest?.software?.root
    ? resolveUnder(rootReal, manifest.software.root, 'software root')
    : (existsSync(join(rootReal, 'software')) ? join(rootReal, 'software') : null);

  if (!hardwareManifest) throw new TwinScanError('hardware layer is missing (expected hardware/hardware.json or twin.hardware.manifest)');
  if (!firmwareManifest) throw new TwinScanError('firmware layer is missing (expected firmware/firmware.json or twin.firmware.manifest)');
  if (!softwareRoot) throw new TwinScanError('software layer is missing (expected software/ or twin.software.root)');

  refuseSymlink(hardwareManifest, 'hardware manifest');
  refuseSymlink(firmwareManifest, 'firmware manifest');
  const swSt = refuseSymlink(softwareRoot, 'software root');
  if (!swSt.isDirectory()) throw new TwinScanError('software root must be a directory');
  if (!containedPath(rootReal, hardwareManifest) || !containedPath(rootReal, firmwareManifest) || !containedPath(rootReal, softwareRoot)) {
    throw new TwinScanError('a twin layer resolves outside the twin root');
  }

  const hardwareDir = dirname(hardwareManifest);
  const firmwareDir = dirname(firmwareManifest);

  return {
    root: rootReal,
    manifestPath,
    manifest: manifest || { schema: TWIN_SCHEMA, id: basename(rootReal) },
    twinId: manifest?.id || manifest?.name || basename(rootReal),
    hardwareManifest,
    hardwareDir,
    firmwareManifest,
    firmwareDir,
    softwareRoot: realpathSync(softwareRoot),
    hardware: readJsonFile(hardwareManifest, 'hardware manifest'),
    firmware: readJsonFile(firmwareManifest, 'firmware manifest'),
  };
}

function postureValue(obj, keys) {
  for (const k of keys) {
    if (obj && Object.prototype.hasOwnProperty.call(obj, k)) return obj[k];
  }
  return undefined;
}

function nested(obj, path) {
  let cur = obj;
  for (const p of path) {
    if (!cur || typeof cur !== 'object') return undefined;
    cur = cur[p];
  }
  return cur;
}

function scanHardware(twin) {
  const findings = [];
  const hw = twin.hardware;
  const inventory = {
    soc: hw.soc ?? hw.SoC ?? null,
    cpu: hw.cpu ?? hw.CPU ?? null,
    board: hw.board ?? hw.boardId ?? null,
    peripherals: Array.isArray(hw.peripherals) ? [...hw.peripherals].map(String).sort() : [],
  };

  if (!inventory.soc) {
    findings.push(finding({
      stage: 'hardware', ruleId: 'hardware.inventory-soc-missing', severity: 'medium',
      evidence: `${relative(twin.root, twin.hardwareManifest)}: SoC identity is not declared`,
      remediation: 'Declare the SoC in the hardware descriptor so the twin inventory is complete.',
      file: relative(twin.root, twin.hardwareManifest),
    }));
  }
  if (!inventory.cpu) {
    findings.push(finding({
      stage: 'hardware', ruleId: 'hardware.inventory-cpu-missing', severity: 'low',
      evidence: `${relative(twin.root, twin.hardwareManifest)}: CPU identity is not declared`,
      remediation: 'Declare the CPU architecture or model in the hardware descriptor.',
      file: relative(twin.root, twin.hardwareManifest),
    }));
  }
  if (!inventory.board) {
    findings.push(finding({
      stage: 'hardware', ruleId: 'hardware.inventory-board-missing', severity: 'low',
      evidence: `${relative(twin.root, twin.hardwareManifest)}: board identity is not declared`,
      remediation: 'Declare the board name or identifier in the hardware descriptor.',
      file: relative(twin.root, twin.hardwareManifest),
    }));
  }
  if (!inventory.peripherals.length) {
    findings.push(finding({
      stage: 'hardware', ruleId: 'hardware.inventory-peripherals-missing', severity: 'low',
      evidence: `${relative(twin.root, twin.hardwareManifest)}: peripheral inventory is empty`,
      remediation: 'List attached peripherals so exposed buses and debug ports can be reviewed.',
      file: relative(twin.root, twin.hardwareManifest),
    }));
  }

  const checks = [
    ['secureBoot', ['secureBoot', 'secure_boot', 'SecureBoot'], 'hardware.secure-boot-disabled', 'high',
      'Secure Boot is disabled or unset', 'Enable Secure Boot and record the enforcing state in the hardware posture spec.'],
    ['sip', ['sip', 'SIP', 'systemIntegrityProtection'], 'hardware.sip-disabled', 'high',
      'System Integrity Protection (SIP) is disabled or unset', 'Enable SIP (or the platform equivalent) and record it in the posture spec.'],
    ['iommu', ['iommu', 'IOMMU', 'smmu'], 'hardware.iommu-disabled', 'high',
      'IOMMU/SMMU is disabled or unset', 'Enable the IOMMU so DMA from peripherals is translated and isolated.'],
    ['dmaProtection', ['dmaProtection', 'dma_protection', 'kernelDmaProtection'], 'hardware.dma-protection-disabled', 'high',
      'DMA protection is disabled or unset', 'Enable kernel DMA protection / VT-d / AMD-Vi equivalent on the twin.'],
  ];

  const posture = {};
  for (const [name, keys, ruleId, severity, evidence, remediation] of checks) {
    const v = postureValue(hw, keys) ?? nested(hw, ['posture', name]) ?? nested(hw, ['security', name]);
    posture[name] = v === undefined ? 'unknown' : v;
    if (v === undefined || falsy(v) || v === 'unknown') {
      findings.push(finding({
        stage: 'hardware', ruleId: v === undefined || v === 'unknown' ? `${ruleId.replace('-disabled', '-unknown')}` : ruleId,
        severity: v === undefined ? 'medium' : severity,
        evidence: `${relative(twin.root, twin.hardwareManifest)}: ${evidence} (value: ${v === undefined ? 'missing' : JSON.stringify(v)})`,
        remediation,
        file: relative(twin.root, twin.hardwareManifest),
      }));
    } else if (!truthy(v) && typeof v !== 'object') {
      findings.push(finding({
        stage: 'hardware', ruleId, severity,
        evidence: `${relative(twin.root, twin.hardwareManifest)}: ${evidence} (value: ${JSON.stringify(v)})`,
        remediation,
        file: relative(twin.root, twin.hardwareManifest),
      }));
    }
  }

  const tpm = hw.tpm ?? nested(hw, ['posture', 'tpm']) ?? nested(hw, ['security', 'tpm']);
  posture.tpm = tpm ?? 'unknown';
  const tpmOk = tpm === true || (tpm && typeof tpm === 'object' && truthy(tpm.present) && truthy(tpm.enabled ?? tpm.activated ?? true) && !falsy(tpm.enabled));
  if (!tpmOk) {
    findings.push(finding({
      stage: 'hardware', ruleId: tpm === undefined ? 'hardware.tpm-unknown' : 'hardware.tpm-unavailable',
      severity: tpm === undefined ? 'medium' : 'high',
      evidence: `${relative(twin.root, twin.hardwareManifest)}: TPM is missing, disabled, or undeclared`,
      remediation: 'Provide an enabled TPM (or platform equivalent) and record present/enabled state.',
      file: relative(twin.root, twin.hardwareManifest),
    }));
  }

  const debug = hw.debug ?? hw.debugInterfaces ?? nested(hw, ['posture', 'debug']) ?? {};
  const debugState = {};
  const exposedDebug = [];
  for (const iface of ['jtag', 'uart', 'swd']) {
    const raw = debug[iface] ?? debug[iface.toUpperCase()] ?? hw[iface];
    debugState[iface] = raw === undefined ? 'unknown' : raw;
    if (!debugDeclared(raw)) {
      findings.push(finding({
        stage: 'hardware', ruleId: `hardware.debug-${iface}-unknown`, severity: 'medium',
        evidence: `${relative(twin.root, twin.hardwareManifest)}: ${iface.toUpperCase()} debug interface state is undeclared`,
        remediation: `Declare ${iface.toUpperCase()} as disabled or locked in production posture.`,
        file: relative(twin.root, twin.hardwareManifest),
      }));
    } else if (debugExposed(raw)) {
      exposedDebug.push(iface);
      findings.push(finding({
        stage: 'hardware', ruleId: `hardware.debug-${iface}-exposed`, severity: 'high',
        evidence: `${relative(twin.root, twin.hardwareManifest)}: ${iface.toUpperCase()} debug interface is exposed`,
        remediation: `Disable, fuse-lock, or authenticate ${iface.toUpperCase()} on production hardware.`,
        file: relative(twin.root, twin.hardwareManifest),
      }));
    }
  }

  const isolation = hw.isolation ?? nested(hw, ['posture', 'isolation']) ?? {};
  const privilegeSeparation = isolation.privilegeSeparation ?? isolation.privilege_separation ?? hw.privilegeSeparation;
  const memoryProtection = isolation.memoryProtection ?? isolation.memory_protection ?? hw.memoryProtection;
  posture.isolation = { privilegeSeparation: privilegeSeparation ?? 'unknown', memoryProtection: memoryProtection ?? 'unknown' };
  if (!truthy(privilegeSeparation)) {
    findings.push(finding({
      stage: 'hardware', ruleId: privilegeSeparation === undefined ? 'hardware.privilege-separation-unknown' : 'hardware.privilege-separation-weak',
      severity: privilegeSeparation === undefined ? 'medium' : 'high',
      evidence: `${relative(twin.root, twin.hardwareManifest)}: privilege separation is missing or disabled`,
      remediation: 'Enable privilege separation (user/kernel, TEE, or equivalent) and record it.',
      file: relative(twin.root, twin.hardwareManifest),
    }));
  }
  if (!truthy(memoryProtection)) {
    findings.push(finding({
      stage: 'hardware', ruleId: memoryProtection === undefined ? 'hardware.memory-protection-unknown' : 'hardware.memory-protection-weak',
      severity: memoryProtection === undefined ? 'medium' : 'high',
      evidence: `${relative(twin.root, twin.hardwareManifest)}: memory protection is missing or disabled`,
      remediation: 'Enable MPU/MMU memory protection and record it in the isolation posture.',
      file: relative(twin.root, twin.hardwareManifest),
    }));
  }

  // Additional hardware text descriptors (still static).
  const budget = { files: 0 };
  if (existsSync(twin.hardwareDir) && statSync(twin.hardwareDir).isDirectory()) {
    for (const file of walkFiles(twin.hardwareDir, budget)) {
      if (file === twin.hardwareManifest) continue;
      const ext = extname(file).toLowerCase();
      if (!TEXT_EXT.has(ext) && ext !== '') continue;
      let text;
      try { text = readBounded(file).toString('utf8'); } catch { continue; }
      if (text.includes('\0')) continue;
      scanHardwareText(text, relative(twin.root, file), findings);
    }
  }

  const summary = {
    inventory,
    posture,
    debug: debugState,
    exposedDebug,
    isolationWeak: !truthy(privilegeSeparation) || !truthy(memoryProtection),
    protectionsWeak: findings.some((f) => /secure-boot|sip-|tpm-|iommu-|dma-protection/.test(f.ruleId) && (f.severity === 'high' || f.severity === 'medium')),
    filesRead: budget.files + 1,
  };
  return { findings, summary };
}

function scanHardwareText(text, file, findings) {
  const lines = text.split(/\r?\n/);
  lines.forEach((line, i) => {
    if (/\b(jtag|swd)\b[^\n]{0,40}\b(enable[d]?|exposed|unlocked|open)\b/i.test(line)
      && !/\b(disable[d]?|locked|fused)\b/i.test(line)) {
      findings.push(finding({
        stage: 'hardware', ruleId: 'hardware.debug-text-exposed', severity: 'high',
        evidence: `${file}:${i + 1}: debug interface described as enabled or unlocked`,
        remediation: 'Lock debug interfaces in the hardware descriptor and board config.',
        file, line: i + 1,
      }));
    }
    if (/\b(secure[ _-]?boot|iommu|dma[ _-]?prot)\b[^\n]{0,40}\b(disable[d]?|off|false)\b/i.test(line)) {
      findings.push(finding({
        stage: 'hardware', ruleId: 'hardware.protection-text-disabled', severity: 'high',
        evidence: `${file}:${i + 1}: a hardware protection is described as disabled`,
        remediation: 'Enable the named protection and update the posture spec.',
        file, line: i + 1,
      }));
    }
  });
}

function firmwareImages(fw) {
  if (Array.isArray(fw.images)) return fw.images;
  if (Array.isArray(fw.firmware)) return fw.firmware;
  if (fw.image && typeof fw.image === 'object') return [fw.image];
  return [];
}

function algWeak(alg) {
  return typeof alg === 'string' && /^(md5|sha1|sha-1|md4|des|3des|rc4|des-cbc)$/i.test(alg.trim());
}

function scanFirmware(twin, hardwareSummary) {
  const findings = [];
  const fw = twin.firmware;
  const images = firmwareImages(fw);
  const unsignedImages = [];
  const weakCrypto = [];
  let rollbackDisabled = false;
  let unsignedUpdates = false;

  if (!images.length) {
    findings.push(finding({
      stage: 'firmware', ruleId: 'firmware.images-missing', severity: 'high',
      evidence: `${relative(twin.root, twin.firmwareManifest)}: no firmware images are declared`,
      remediation: 'Declare each firmware image with signature, hash, and rollback status.',
      file: relative(twin.root, twin.firmwareManifest),
    }));
  }

  for (const [idx, image] of images.entries()) {
    if (!image || typeof image !== 'object') {
      findings.push(finding({
        stage: 'firmware', ruleId: 'firmware.image-invalid', severity: 'high',
        evidence: `images[${idx}] is not an object`,
        remediation: 'Replace the entry with a firmware image descriptor object.',
        file: relative(twin.root, twin.firmwareManifest),
      }));
      continue;
    }
    const name = image.name || image.id || `image-${idx}`;
    const signed = image.signed ?? image.signaturePresent;
    const sigOk = image.signatureVerified ?? image.signature_verified ?? image.verified;
    const hashVerified = image.hashVerified ?? image.hash_verified ?? image.hash?.verified;
    const alg = image.hash?.alg ?? image.hashAlg ?? image.digestAlg ?? image.signatureAlg;
    const rollback = image.rollbackProtection ?? image.rollback_protection ?? fw.rollbackProtection;
    const allowUnsigned = image.allowUnsignedUpdates ?? image.allow_unsigned_updates ?? fw.allowUnsignedUpdates;

    if (!truthy(signed) || !truthy(sigOk)) {
      unsignedImages.push(name);
      findings.push(finding({
        stage: 'firmware', ruleId: 'firmware.signature-unverified', severity: 'high',
        evidence: `${name}: signature is missing or not verified (signed=${JSON.stringify(signed)}, verified=${JSON.stringify(sigOk)})`,
        remediation: 'Require a verified signature on every firmware image before it is admitted.',
        file: relative(twin.root, twin.firmwareManifest),
      }));
    }
    if (hashVerified !== undefined && !truthy(hashVerified)) {
      findings.push(finding({
        stage: 'firmware', ruleId: 'firmware.hash-unverified', severity: 'high',
        evidence: `${name}: declared hash is not verified`,
        remediation: 'Verify the image hash against the signed manifest.',
        file: relative(twin.root, twin.firmwareManifest),
      }));
    }
    if (algWeak(alg)) {
      weakCrypto.push(String(alg));
      findings.push(finding({
        stage: 'firmware', ruleId: 'firmware.weak-crypto', severity: 'high',
        evidence: `${name}: weak digest or signature algorithm declared (${alg})`,
        remediation: 'Use SHA-256 or stronger, and a modern signature algorithm.',
        file: relative(twin.root, twin.firmwareManifest),
      }));
    }
    if (rollback !== undefined && !truthy(rollback)) {
      rollbackDisabled = true;
      findings.push(finding({
        stage: 'firmware', ruleId: 'firmware.rollback-disabled', severity: 'high',
        evidence: `${name}: rollback protection is disabled`,
        remediation: 'Enable anti-rollback so older unsigned or vulnerable images cannot be restored.',
        file: relative(twin.root, twin.firmwareManifest),
      }));
    }
    if (truthy(allowUnsigned)) {
      unsignedUpdates = true;
      findings.push(finding({
        stage: 'firmware', ruleId: 'firmware.unsigned-updates-allowed', severity: 'critical',
        evidence: `${name}: unsigned firmware updates are allowed`,
        remediation: 'Reject unsigned updates in the bootloader and update policy.',
        file: relative(twin.root, twin.firmwareManifest),
      }));
    }

    if (typeof image.path === 'string' && image.path) {
      try {
        const abs = resolveUnder(twin.root, image.path, `firmware image ${name}`);
        if (isAppBundle(abs)) {
          findings.push(finding({
            stage: 'firmware', ruleId: 'firmware.app-bundle-skipped', severity: 'medium',
            evidence: `${name}: signed .app bundle skipped`,
            remediation: 'Keep signed application bundles out of the firmware twin layer.',
            file: image.path,
          }));
        } else {
          const buf = readBounded(abs, 16 * 1024 * 1024);
          const digest = sha256(buf);
          const declared = image.hash?.value ?? image.sha256 ?? image.hash;
          if (typeof declared === 'string' && /^[0-9a-f]{64}$/i.test(declared) && declared.toLowerCase() !== digest) {
            findings.push(finding({
              stage: 'firmware', ruleId: 'firmware.hash-mismatch', severity: 'critical',
              evidence: `${name}: on-disk SHA-256 does not match the declared hash`,
              remediation: 'Replace the image or correct the signed manifest; do not boot a mismatched image.',
              file: image.path,
            }));
          }
        }
      } catch (e) {
        findings.push(finding({
          stage: 'firmware', ruleId: 'firmware.image-unreadable', severity: 'high',
          evidence: `${name}: ${e.reason || e.message}`,
          remediation: 'Keep firmware image paths inside the twin root as regular files.',
          file: relative(twin.root, twin.firmwareManifest),
        }));
      }
    }
  }

  const boot = fw.bootloader ?? fw.boot ?? {};
  if (truthy(boot.unsignedBoot) || falsy(boot.locked) || truthy(boot.unlock)) {
    findings.push(finding({
      stage: 'firmware', ruleId: 'firmware.bootloader-unlocked', severity: 'high',
      evidence: 'bootloader is unlocked or allows unsigned boot',
      remediation: 'Lock the bootloader and refuse unsigned boot paths.',
      file: relative(twin.root, twin.firmwareManifest),
    }));
  }
  const uefi = fw.uefi ?? {};
  if (uefi && typeof uefi === 'object' && Object.keys(uefi).length) {
    if (falsy(uefi.secureBoot) || truthy(uefi.setupMode)) {
      findings.push(finding({
        stage: 'firmware', ruleId: 'firmware.uefi-secure-boot-off', severity: 'high',
        evidence: `UEFI Secure Boot is off or Setup Mode is active (secureBoot=${JSON.stringify(uefi.secureBoot)}, setupMode=${JSON.stringify(uefi.setupMode)})`,
        remediation: 'Leave Setup Mode, enroll keys, and enable UEFI Secure Boot.',
        file: relative(twin.root, twin.firmwareManifest),
      }));
    }
  }
  const bmc = fw.bmc ?? {};
  if (bmc && typeof bmc === 'object' && Object.keys(bmc).length) {
    if (truthy(bmc.defaultCredentials) || falsy(bmc.tls)) {
      findings.push(finding({
        stage: 'firmware', ruleId: 'firmware.bmc-weak-posture', severity: 'high',
        evidence: `BMC default credentials or TLS-disabled posture (defaultCredentials=${JSON.stringify(bmc.defaultCredentials)}, tls=${JSON.stringify(bmc.tls)})`,
        remediation: 'Rotate BMC credentials and require TLS on the management plane.',
        file: relative(twin.root, twin.firmwareManifest),
      }));
    }
  }

  // Cross-layer: hardware debug + firmware trust, using the hardware summary.
  if (hardwareSummary?.exposedDebug?.length && unsignedImages.length) {
    findings.push(finding({
      stage: 'firmware', ruleId: 'cross.debug-and-unsigned-firmware', severity: 'critical',
      evidence: `exposed debug (${hardwareSummary.exposedDebug.join(', ')}) with unverified firmware (${unsignedImages.join(', ')})`,
      remediation: 'Lock debug interfaces and require verified firmware signatures before software is considered.',
    }));
  }
  if (hardwareSummary?.protectionsWeak && (unsignedImages.length || unsignedUpdates)) {
    findings.push(finding({
      stage: 'firmware', ruleId: 'cross.hardware-protection-and-untrusted-firmware', severity: 'high',
      evidence: 'hardware boot/DMA protections are weak and firmware trust is incomplete',
      remediation: 'Restore Secure Boot / IOMMU / DMA protection and close unsigned firmware paths together.',
    }));
  }

  const budget = { files: 0 };
  const binaries = [];
  if (existsSync(twin.firmwareDir) && statSync(twin.firmwareDir).isDirectory()) {
    for (const file of walkFiles(twin.firmwareDir, budget)) {
      if (file === twin.firmwareManifest) continue;
      const rel = relative(twin.root, file);
      const ext = extname(file).toLowerCase();
      if (FIRMWARE_BIN_EXT.has(ext)) {
        // Inventory + hash only. Never execute, never decompile.
        let digest = null, size = 0;
        try {
          const buf = readBounded(file, 16 * 1024 * 1024);
          digest = sha256(buf);
          size = buf.length;
        } catch { /* recorded as unread */ }
        binaries.push({ file: rel, size, sha256: digest, executed: false, decompiled: false });
        const declared = images.some((img) => img && (img.path === rel || img.path === relative(twin.firmwareDir, file) || img.name === basename(file)));
        if (!declared) {
          findings.push(finding({
            stage: 'firmware', ruleId: 'firmware.binary-undeclared', severity: 'medium',
            evidence: `${rel}: firmware binary present without a signed manifest entry (hashed only, not executed)`,
            remediation: 'Declare the image in firmware.json with signature and hash verification status.',
            file: rel,
          }));
        }
        continue;
      }
      if (!TEXT_EXT.has(ext) && ext !== '') continue;
      let text;
      try { text = readBounded(file).toString('utf8'); } catch { continue; }
      if (text.includes('\0')) continue;
      scanFirmwareText(text, rel, findings, weakCrypto);
    }
  }

  const summary = {
    imageCount: images.length,
    unsignedImages,
    unsigned: unsignedImages.length > 0 || unsignedUpdates,
    unsignedUpdates,
    rollbackDisabled,
    weakCrypto: [...new Set(weakCrypto)].sort(),
    binaries,
    hardwareContext: {
      exposedDebug: hardwareSummary?.exposedDebug ?? [],
      protectionsWeak: !!hardwareSummary?.protectionsWeak,
    },
    filesRead: budget.files + 1,
  };
  return { findings, summary };
}

function scanFirmwareText(text, file, findings, weakCrypto) {
  const lines = text.split(/\r?\n/);
  lines.forEach((line, i) => {
    if (/\b(md5|sha-?1|des|3des|rc4)\b/i.test(line) && /\b(hash|digest|alg|cipher|sign|hmac)\b/i.test(line)) {
      const alg = (line.match(/\b(md5|sha-?1|3des|des|rc4)\b/i) || ['weak'])[0];
      weakCrypto.push(alg.toLowerCase());
      findings.push(finding({
        stage: 'firmware', ruleId: 'firmware.weak-crypto', severity: 'high',
        evidence: `${file}:${i + 1}: weak crypto indicator in firmware metadata`,
        remediation: 'Replace MD5/SHA-1/DES/RC4 with SHA-256 and modern AEAD or signatures.',
        file, line: i + 1,
      }));
    }
    if (/\b(password|passwd|secret|token)\s*[:=]\s*\S+/i.test(line) && !/\$\{|process\.env|REDACTED|\[redacted/i.test(line)) {
      findings.push(finding({
        stage: 'firmware', ruleId: 'firmware.hardcoded-credential', severity: 'high',
        evidence: `${file}:${i + 1}: hardcoded credential indicator in firmware config (value redacted)`,
        remediation: 'Remove embedded secrets from firmware metadata; inject them from a sealed store at provision time.',
        file, line: i + 1,
      }));
    }
    if (/\b(allow[_-]?unsigned|unsigned[_-]?update|skip[_-]?signature)\b[^\n]{0,20}\b(true|yes|1|on)\b/i.test(line)) {
      findings.push(finding({
        stage: 'firmware', ruleId: 'firmware.unsigned-updates-allowed', severity: 'critical',
        evidence: `${file}:${i + 1}: unsigned update flag is enabled`,
        remediation: 'Disable unsigned updates in bootloader and BMC configuration.',
        file, line: i + 1,
      }));
    }
  });
}

function mapSourceSeverity(sev) {
  if (sev === 'critical') return 'critical';
  if (sev === 'high') return 'high';
  if (sev === 'medium') return 'medium';
  if (sev === 'low') return 'low';
  return 'info';
}

function scanSoftwareText(text, name) {
  const langs = detectLangs(name, text.slice(0, 65536));
  const sc = createLineScanner(name, langs);
  text.split('\n').forEach((line, i) => sc.line(line, i + 1));
  if (langs.has('html')) htmlFindings(text, name, sc);
  for (const f of multilineFindings(text, name, langs)) sc.addFinding(f);
  for (const f of manifestFindings(text, name)) sc.addFinding(f);
  return composeAndClean(sc.finish(), name).filter((f) => f.severity !== 'info' && f.rule !== 'source-lane-notice' && f.rule !== 'dependency-inventory');
}

function privilegedEvidence(findings, texts) {
  const hits = [];
  for (const f of findings) {
    if (/privilege|admin|sudo|setuid|capabilities/i.test(`${f.ruleId} ${f.evidence}`)) hits.push(f.ruleId);
  }
  for (const t of texts) {
    if (/\bUser\s*=\s*root\b/.test(t.text) || /\bprivileged\s*[:=]\s*true\b/i.test(t.text) || /\bCAP_SYS_ADMIN\b/.test(t.text) || /\bsudo\s+[a-z/]/i.test(t.text)) {
      hits.push(t.file);
    }
  }
  return [...new Set(hits)];
}

function scanSoftware(twin, hardwareSummary, firmwareSummary) {
  const findings = [];
  const budget = { files: 0 };
  const scannedTexts = [];
  let sourceFiles = 0;
  let manifests = 0;

  for (const file of walkFiles(twin.softwareRoot, budget)) {
    const rel = relative(twin.root, file);
    const ext = extname(file).toLowerCase();
    const base = basename(file).toLowerCase();
    if (isAppBundle(file)) continue;
    let buf;
    try { buf = readBounded(file); } catch { continue; }
    if (buf.includes(0)) continue;
    if (!TEXT_EXT.has(ext) && !['package.json', 'sbom.json', 'bom.json', 'requirements.txt', 'cargo.toml', 'go.mod'].includes(base) && ext !== '') continue;
    const text = buf.toString('utf8');
    scannedTexts.push({ file: rel, text });
    sourceFiles += 1;
    if (['package.json', 'composer.json', 'requirements.txt', 'setup.py', 'cargo.toml', 'sbom.json', 'bom.json'].includes(base)) manifests += 1;

    for (const f of scanSoftwareText(text, rel)) {
      findings.push(finding({
        stage: 'software',
        ruleId: `scan-langs.${f.rule}`,
        severity: mapSourceSeverity(f.severity),
        evidence: `${f.location || rel}: ${f.detail}${f.excerpt ? ` (${redactEvidence(f.excerpt)})` : ''}`,
        remediation: 'Remove or isolate the flagged software construct before admitting the twin software layer.',
        file: rel,
      }));
    }

    if (/\bUser\s*=\s*root\b/.test(text) || /\bprivileged\s*[:=]\s*true\b/i.test(text) || /\bCAP_SYS_ADMIN\b/.test(text)) {
      findings.push(finding({
        stage: 'software', ruleId: 'software.privileged-entry', severity: 'high',
        evidence: `${rel}: service or runtime config grants a privileged entry (root, privileged, or CAP_SYS_ADMIN)`,
        remediation: 'Run the service as an unprivileged user without privileged capabilities.',
        file: rel,
      }));
    }
  }

  // REA intake screening of the software tree. Never runs the inspected code.
  let rea = { verdict: 'rejected', findings: [], scanned: 0, reason: 'software root unreadable' };
  try {
    rea = reaInspect(twin.softwareRoot);
  } catch (e) {
    findings.push(finding({
      stage: 'software', ruleId: 'software.rea-intake-failed', severity: 'high',
      evidence: `REA intake screening failed closed: ${e.message}`,
      remediation: 'Repair the software tree so REA can read it as data.',
    }));
  }
  for (const f of rea.findings || []) {
    const severity = f.fix === null && !f.soft ? 'critical' : (f.soft ? 'low' : 'high');
    findings.push(finding({
      stage: 'software',
      ruleId: `rea.${f.rule}`,
      severity,
      evidence: `${f.file}:${f.line}: ${f.why}`,
      remediation: f.fix ? `REA would sandbox this (${f.fix}); remove the unprompted access.` : 'REA rejects this software; do not admit fetch-and-run or hidden-code paths.',
      file: f.file ? join('software', f.file) : 'software',
      line: f.line,
    }));
  }
  if (rea.verdict === 'rejected' && !(rea.findings || []).length) {
    findings.push(finding({
      stage: 'software', ruleId: 'software.rea-rejected', severity: 'high',
      evidence: rea.reason || rea.summary || 'REA rejected the software layer',
      remediation: 'Provide readable software for intake screening.',
    }));
  }

  const privileged = privilegedEvidence(findings, scannedTexts);
  if (firmwareSummary?.unsigned && privileged.length) {
    findings.push(finding({
      stage: 'software', ruleId: 'cross.unsigned-firmware-and-privileged-software', severity: 'critical',
      evidence: `unsigned or unverified firmware with privileged software entry (${privileged.slice(0, 6).join(', ')})`,
      remediation: 'Verify firmware signatures and drop privileged software entry points together.',
    }));
  }
  if (hardwareSummary?.exposedDebug?.length && firmwareSummary?.unsigned && privileged.length) {
    findings.push(finding({
      stage: 'software', ruleId: 'cross.debug-unsigned-privileged', severity: 'critical',
      evidence: `exposed hardware debug (${hardwareSummary.exposedDebug.join(', ')}), unsigned firmware, and privileged software entry`,
      remediation: 'Close the debug interface, require verified firmware, and remove privileged software entry as one chain.',
    }));
  }

  const summary = {
    sourceFiles,
    manifests,
    reaVerdict: rea.verdict,
    reaScanned: rea.scanned ?? 0,
    privilegedEntries: privileged,
    hardwareContext: {
      exposedDebug: hardwareSummary?.exposedDebug ?? [],
    },
    firmwareContext: {
      unsigned: !!firmwareSummary?.unsigned,
      rollbackDisabled: !!firmwareSummary?.rollbackDisabled,
    },
    filesRead: budget.files,
  };
  return { findings, summary };
}

function stageRecord({ stage, order, startedAt, finishedAt, findings, summary, priorReceipt }) {
  const verdict = verdictFromFindings(findings);
  const receipt = receiptOf(stage, { order, verdict, findings: sortFindings(findings), summary, priorReceipt: priorReceipt || null });
  return {
    stage,
    order,
    startedAt,
    finishedAt,
    receipt,
    priorReceipt: priorReceipt || null,
    verdict,
    summary,
    findings: sortFindings(findings),
  };
}

/**
 * Run the sequential hardware → firmware → software scan.
 * Never throws on bad input: returns a refused report instead.
 * `onStage` is an optional observer used by tests to assert order.
 */
export function scanTwin(target, { onStage } = {}) {
  let twin;
  try {
    twin = loadTwin(target);
  } catch (e) {
    return refusedReport(e.reason || e.message, target == null ? null : String(target));
  }

  const stages = [];
  const observe = (name, payload) => { try { onStage?.(name, payload); } catch { /* observer must not break the scan */ } };

  // Stage 1 — hardware. Firmware and software have not started.
  observe('hardware', { order: 1, prior: null });
  const hwStart = nowIso();
  let hardware;
  try { hardware = scanHardware(twin); } catch (e) {
    return refusedReport(`hardware stage failed closed: ${e.reason || e.message}`, twin.root);
  }
  const hwEnd = nowIso();
  const hwStage = stageRecord({
    stage: 'hardware', order: 1, startedAt: hwStart, finishedAt: hwEnd,
    findings: hardware.findings, summary: hardware.summary, priorReceipt: null,
  });
  stages.push(hwStage);

  // Stage 2 — firmware, with hardware summary.
  observe('firmware', { order: 2, prior: hardware.summary });
  const fwStart = nowIso();
  let firmware;
  try { firmware = scanFirmware(twin, hardware.summary); } catch (e) {
    return refusedReport(`firmware stage failed closed: ${e.reason || e.message}`, twin.root);
  }
  const fwEnd = nowIso();
  const fwStage = stageRecord({
    stage: 'firmware', order: 2, startedAt: fwStart, finishedAt: fwEnd,
    findings: firmware.findings, summary: firmware.summary, priorReceipt: hwStage.receipt,
  });
  stages.push(fwStage);

  // Stage 3 — software, with hardware + firmware summaries.
  observe('software', { order: 3, prior: { hardware: hardware.summary, firmware: firmware.summary } });
  const swStart = nowIso();
  let software;
  try { software = scanSoftware(twin, hardware.summary, firmware.summary); } catch (e) {
    return refusedReport(`software stage failed closed: ${e.reason || e.message}`, twin.root);
  }
  const swEnd = nowIso();
  const swStage = stageRecord({
    stage: 'software', order: 3, startedAt: swStart, finishedAt: swEnd,
    findings: software.findings, summary: software.summary, priorReceipt: fwStage.receipt,
  });
  stages.push(swStage);

  const findings = sortFindings(stages.flatMap((s) => s.findings));
  const verdict = stages.reduce((v, s) => worse(v, s.verdict), 'pass');

  return {
    schema: REPORT_SCHEMA,
    twinId: twin.twinId,
    target: twin.root,
    manifest: twin.manifestPath,
    stageOrder: [...STAGE_ORDER],
    stages,
    findings,
    verdict,
    containment: containmentFlags(),
  };
}

export function cliMain(argv = process.argv.slice(2), { stdout = process.stdout, stderr = process.stderr } = {}) {
  if (!argv.length || argv.includes('--help') || argv.includes('-h')) {
    stdout.write(USAGE);
    return argv.length ? 0 : 2;
  }
  const target = argv.find((a, i) => !a.startsWith('--') && argv[i - 1] !== '--findings-dir');
  if (!target) {
    stderr.write(USAGE);
    return 2;
  }
  const report = scanTwin(target);
  stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  const findingsAt = argv.indexOf('--findings-dir');
  if (findingsAt >= 0 && report.verdict !== 'refused') {
    const outDir = argv[findingsAt + 1];
    if (!outDir) {
      stderr.write('twin-scan: --findings-dir needs a directory\n');
      return 2;
    }
    emitFindingReports(report, outDir, { target: report.target, sourceLabel: 'twin-scan' });
  }
  if (report.verdict === 'refused') return 2;
  if (report.verdict === 'pass') return 0;
  return 1;
}
