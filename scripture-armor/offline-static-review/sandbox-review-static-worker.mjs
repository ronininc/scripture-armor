import {crc32} from 'node:zlib';

// Fixed, report-only worker. Its stdin is data; never import or interpret it as code.
const LIMIT = 16 * 1024 * 1024;
const MAX_TEXT = 1024 * 1024;
const PNG_SIGNATURE = Buffer.from('89504e470d0a1a0a','hex');
const PNG_CHUNKS_LIMIT = 1024;
const PNG_MODE = 'png-structure-v1';
const LICENSE_MODE = 'license-header-v1';
const LICENSE_LIMIT = 20 * 1024;
const ARCHIVE_HEX = ['504b0304','504b0506','504b0708','1f8b','425a68','fd377a585a00',
                     '377abcaf271c','526172211a07','28b52ffd'];
const RULES = [
  ['PRIVATE_KEY_HEADER', /-----BEGIN (?:[A-Z0-9]{1,24} ){0,4}PRIVATE KEY-----/],
  ['TLS_VERIFY_DISABLED', /\b(?:["']?(?:rejectUnauthorized|verify_ssl|verify_tls|verify_certs|ssl_verify|insecure_skip_verify)["']?\s*[:=]\s*(?:false|0)\b|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0(?:["']|\s|$))/i],
  ['DEBUG_ENABLED', /\b["']?(?:debug|app_debug|debug_mode)["']?\s*[:=]\s*["']?(?:true|yes|1)\b/i]
];

// Support ordinary npm v2/v3 installed package keys: node_modules/name or
// node_modules/@scope/name, optionally nested or under a recorded workspace.
const NPM_NAME_PART = /^[A-Za-z0-9][A-Za-z0-9._~-]{0,213}$/u;
const NPM_VERSION = /^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/u;
const record = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const namePart = value => typeof value === 'string' && NPM_NAME_PART.test(value) && value !== 'node_modules';

function nextInstalledPackage(parts, start) {
  if (parts[start] !== 'node_modules') return -1;
  const name = parts[start+1];
  if (name?.startsWith('@')) {
    return namePart(name.slice(1)) && namePart(parts[start+2]) ? start+3 : -1;
  }
  return namePart(name) ? start+2 : -1;
}

function installedMapPath(parts, first) {
  let cursor = first;
  while (cursor < parts.length) {
    cursor = nextInstalledPackage(parts,cursor);
    if (cursor < 0) return false;
  }
  return cursor === parts.length;
}

function registryMapPath(path, linkedWorkspaces) {
  const parts = path.split('/');
  const first = parts.indexOf('node_modules');
  if (first < 0 || parts.length > 80) return false;
  if (first > 0 && !linkedWorkspaces.has(parts.slice(0,first).join('/'))) return false;
  return installedMapPath(parts,first);
}

function declaredWorkspace(workspaces, location) {
  const parent = location.split('/').slice(0,-1).join('/');
  return workspaces.some(pattern => typeof pattern === 'string' &&
    (pattern === location || (parent && pattern === parent + '/*')));
}

function hasPlaintextLockfileRegistry(text) {
  if (text.trimStart()[0] !== '{') return false;
  let data;
  try { data = JSON.parse(text); }
  catch { return false; }
  if (!record(data) || ![2,3].includes(data.lockfileVersion) || !record(data.packages) ||
      !Object.hasOwn(data.packages,'') || !record(data.packages[''])) return false;
  const root = data.packages[''];
  if (typeof data.name !== 'string' || typeof root.name !== 'string' || root.name !== data.name ||
      !/^(?:@[A-Za-z0-9][A-Za-z0-9._~-]{0,213}\/)?[A-Za-z0-9][A-Za-z0-9._~-]{0,213}$/u.test(data.name) ||
      typeof data.version !== 'string' || !NPM_VERSION.test(data.version) || root.version !== data.version) return false;
  const packages = Object.entries(data.packages);
  const linkedWorkspaces = new Set();
  if (Array.isArray(root.workspaces) && root.workspaces.some(value => typeof value === 'string' && value.trim())) {
    for (const [path,entry] of packages) {
      const parts = path.split('/');
      if (nextInstalledPackage(parts,0) !== parts.length || !record(entry) || entry.link !== true ||
          typeof entry.resolved !== 'string' || !entry.resolved.split('/').every(namePart) ||
          !declaredWorkspace(root.workspaces,entry.resolved) || !Object.hasOwn(data.packages,entry.resolved) ||
          !record(data.packages[entry.resolved])) continue;
      linkedWorkspaces.add(entry.resolved);
    }
  }
  return packages.some(([path,entry]) => {
    if (!registryMapPath(path,linkedWorkspaces) || !record(entry) || entry.link === true ||
        typeof entry.version !== 'string' || !NPM_VERSION.test(entry.version) ||
        typeof entry.resolved !== 'string' || !/^http:\/\//i.test(entry.resolved)) return false;
    // URL parses the literal only; it never resolves DNS or opens a socket.
    try { return new URL(entry.resolved).protocol === 'http:'; }
    catch { return false; }
  });
}

// Manifest declaration only; not a cluster dry-run or status check.
function declaresPrivilegedDeployment(text) {
  if (typeof text !== 'string' || Buffer.byteLength(text) > LIMIT || text.trimStart()[0] !== '{') return false;
  let root;
  try { root = JSON.parse(text); } catch { return false; }
  const named = v => record(v) && typeof v.name === 'string' && v.name.trim().length > 0;
  if (!record(root) || root.apiVersion !== 'apps/v1' || root.kind !== 'Deployment' ||
      !named(root.metadata) || !record(root.spec) || !record(root.spec.selector) ||
      !record(root.spec.template) || !record(root.spec.template.spec)) return false;
  const pod = root.spec.template.spec;
  const validContainer = v => named(v) && typeof v.image === 'string' && v.image.trim().length > 0 &&
      (!Object.hasOwn(v,'securityContext') || record(v.securityContext));
  if (!Array.isArray(pod.containers) || pod.containers.length === 0 || !pod.containers.every(validContainer)) return false;
  if (Object.hasOwn(pod,'initContainers') &&
      (!Array.isArray(pod.initContainers) || !pod.initContainers.every(validContainer))) return false;
  return [...pod.containers, ...(pod.initContainers ?? [])].some(v => v.securityContext?.privileged === true);
}

// Prove chunk framing and CRC through IEND, not decodability or full PNG
// conformance. Do not inflate image or ancillary data or read past IEND.
function pngStructure(bytes) {
  let pos = PNG_SIGNATURE.length;
  let color, depth;
  let palette = false, sawImageData = false, imageDataEnded = false, imageData = 0;
  for (let count = 0; count < PNG_CHUNKS_LIMIT && bytes.length - pos >= 12; count++) {
    const length = bytes.readUInt32BE(pos);
    if (length > bytes.length - pos - 12) return null;
    // latin1 preserves high bits; ASCII decoding would accept non-ASCII types.
    const type = bytes.toString('latin1',pos+4,pos+8);
    if (!/^[A-Za-z]{2}[A-Z][A-Za-z]$/u.test(type)) return null;
    const start = pos+8, end = start+length;
    if (crc32(bytes.subarray(pos+4,end)) !== bytes.readUInt32BE(end)) return null;
    if (count === 0) {
      if (type !== 'IHDR' || length !== 13) return null;
      const w = bytes.readUInt32BE(start), h = bytes.readUInt32BE(start+4);
      depth = bytes[start+8];
      color = bytes[start+9];
      const depths = {0:[1,2,4,8,16],2:[8,16],3:[1,2,4,8],4:[8,16],6:[8,16]};
      if (!w || w > 0x7fffffff || !h || h > 0x7fffffff || !depths[color]?.includes(depth) ||
          bytes[start+10] !== 0 || bytes[start+11] !== 0 || bytes[start+12] > 1) return null;
    } else if (type === 'IHDR') {
      return null;
    } else if (type === 'PLTE') {
      if (palette || sawImageData || !length || length % 3 || length > 768 ||
          color === 0 || color === 4 || (color === 3 && length/3 > 2**depth)) return null;
      palette = true;
    } else if (type === 'IDAT') {
      if (imageDataEnded || (color === 3 && !palette)) return null;
      sawImageData = true;
      imageData += length;
    } else if (type === 'IEND') {
      return length === 0 && imageData ? end+4 : null;
    } else {
      if (/^[A-Z]/u.test(type)) return null;
      if (sawImageData) imageDataEnded = true;
    }
    pos = end+4;
  }
  return null;
}

function assess(bytes,mode) {
  const limited = reason => ({reason,findings:[],moreFindings:false});
  const head = bytes.subarray(0,8).toString('hex');
  if (mode === 'container' || ARCHIVE_HEX.some(signature => head.startsWith(signature)) ||
      bytes.subarray(257,262).toString('ascii') === 'ustar')
    return limited('container_not_scanned');
  if (bytes.length > MAX_TEXT) return limited('text_limits_exceeded');
  let text;
  try { text = new TextDecoder('utf-8',{fatal:true}).decode(bytes); }
  catch { return limited('unsupported_text'); }
  if (/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\x9F]/u.test(text)) return limited('unsupported_text');
  const lines = text.split(/\r\n|\r|\n/u);
  if (lines.length > 10000 || lines.some(line => line.length > 8192)) return limited('text_limits_exceeded');
  // Narrow workflow text shape, not a YAML parser. Require a top-level trigger
  // and a block-style jobs map with at least one runnable/reusable job. This
  // avoids treating an empty jobs key in unrelated configuration as a workflow.
  const jobsIndex = lines.findIndex(line => /^(?:jobs|'jobs'|"jobs"):[ 	]*(?:#.*)?$/u.test(line));
  const jobLines = [];
  if (jobsIndex >= 0) {
    for (const line of lines.slice(jobsIndex + 1)) {
      if (/^(?:[A-Za-z_]|['"])[^:]*:/u.test(line)) break;
      jobLines.push(line);
    }
  }
  const workflowShape = lines.some(line => /^(?:on|'on'|"on"):(?:[ 	]|$)/u.test(line)) &&
    jobLines.some(line => /^ {2}[A-Za-z_][A-Za-z0-9_-]*:[ 	]*(?:#.*)?$/u.test(line)) &&
    jobLines.some(line => /^ {4}(?:runs-on|uses):[ 	]+\S/u.test(line));
  const workflowWriteAll = /^(?:permissions|'permissions'|"permissions"):[ 	]+(?:write-all|'write-all'|"write-all")(?:[ 	]+(?:#.*)?|)$/u;
  const findings = [];
  let count = 0;
  // Line 1 anchors the lockfile document; do not expose package names or URLs.
  if (mode === 'npm-lockfile' && hasPlaintextLockfileRegistry(text)) {
    count++;
    findings.push({rule:'NPM_LOCK_PLAINTEXT_DISTRIBUTION',line:1});
  }
  if (declaresPrivilegedDeployment(text)) {
    count++;
    findings.push({rule:'K8S_DEPLOYMENT_PRIVILEGED_CONTAINER',line:1});
  }
  for (let index=0; index<lines.length; index++) {
    if (workflowShape && workflowWriteAll.test(lines[index])) {
      count++;
      if (findings.length < 25) findings.push({rule:'CI_WORKFLOW_WRITE_ALL',line:index+1});
    }
    for (const [rule,pattern] of RULES) {
      if (pattern.test(lines[index])) {
        count++;
        if (findings.length < 25) findings.push({rule,line:index+1});
      }
    }
  }
  return {reason:'narrow_static_checks_only',findings,moreFindings:count>25};
}

function assessPng(bytes) {
  if (!bytes.subarray(0,PNG_SIGNATURE.length).equals(PNG_SIGNATURE)) throw Error();
  const end = bytes.length <= MAX_TEXT ? pngStructure(bytes) : null;
  return {mode:PNG_MODE,reason:end === null ? 'png_structure_not_scanned' : 'png_chunk_framing_only',
    findings:end === null || end === bytes.length ? [] : [{rule:'PNG_BYTES_AFTER_IEND',byteOffset:end}]};
}

// A narrow inventory of opening labels, not a license-text matcher or a
// redistribution decision. Do not inspect the rest of the text for labels.
function assessLicenseHeader(bytes) {
  if (bytes.length > LICENSE_LIMIT) throw Error();
  const text = new TextDecoder('utf-8',{fatal:true}).decode(bytes);
  if (/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\x9F]/u.test(text)) throw Error();
  const opening = [];
  for (const line of text.split(/\r\n|\r|\n/u,16)) {
    if (line.trim()) opening.push(line.trim());
    if (opening.length === 2) break;
  }
  const [first = '',second = ''] = opening;
  const spdx = /^SPDX-License-Identifier:[ \t]+(MIT|Apache-2\.0|AGPL-3\.0-only|GPL-3\.0-only|MPL-2\.0)$/u.exec(first);
  let header = 'unknown';
  if (spdx) header = spdx[1];
  else if (first === 'MIT License') header = 'MIT';
  else if (first === 'Apache License' && second === 'Version 2.0, January 2004') header = 'Apache-2.0';
  else if (first === 'Mozilla Public License Version 2.0') header = 'MPL-2.0';
  // GPL/AGPL headings alone cannot determine "only" vs "or later".
  return {mode:LICENSE_MODE,header};
}

const chunks = [];
let bytes;
let size = 0;
try {
  const mode = process.argv[2];
  if (!['container','auto','npm-lockfile',PNG_MODE,LICENSE_MODE].includes(mode) || process.argv.length !== 3) throw Error();
  for await (const chunk of process.stdin) {
    chunks.push(chunk);
    size += chunk.length;
    if (size > (mode === LICENSE_MODE ? LICENSE_LIMIT : LIMIT)) throw Error();
  }
  if (!size) throw Error();
  bytes = Buffer.concat(chunks,size);
  process.stdout.write(JSON.stringify(mode === PNG_MODE ? assessPng(bytes) :
    mode === LICENSE_MODE ? assessLicenseHeader(bytes) : assess(bytes,mode)));
} catch {
  process.exitCode = 2;
} finally {
  for (const chunk of chunks) chunk.fill(0);
  bytes?.fill(0);
}
