/** Narrow static-only macOS lane. Deny-default Seatbelt pattern adapted from 1.2.5. */
import {spawn} from 'node:child_process';
import {createHash} from 'node:crypto';
import {realpathSync} from 'node:fs';
import {fileURLToPath} from 'node:url';

const LIMIT = 16 * 1024 * 1024;
const RESULT_LIMIT = 8192;
const TIMEOUT_MS = 8000;
const WORKER = fileURLToPath(new URL('./sandbox-review-static-worker.mjs', import.meta.url));
const CONTAINERS = /\.(?:zip|jar|war|apk|docx|xlsx|pptx|epub|gz|bz2|xz|zst|tar|tgz|7z|rar|iso|dmg)$/i;
const REASONS = new Set(['narrow_static_checks_only','unsupported_text','container_not_scanned','text_limits_exceeded']);
const RULES = new Set(['PRIVATE_KEY_HEADER','TLS_VERIFY_DISABLED','DEBUG_ENABLED','CI_WORKFLOW_WRITE_ALL','NPM_LOCK_PLAINTEXT_DISTRIBUTION','K8S_DEPLOYMENT_PRIVILEGED_CONTAINER']);
const REFUSAL = 'OS sandbox review unavailable or invalid; no review receipt was issued.';

const PNG_MODE = 'png-structure-v1';
const LICENSE_MODE = 'license-header-v1';
const LICENSE_LIMIT = 20 * 1024;
const LICENSE_NAMES = new Set(['LICENSE','LICENSE.txt','LICENSE.md','LICENCE','LICENCE.txt','LICENCE.md',
  'COPYING','COPYING.txt','COPYING.md']);
const LICENSE_HEADERS = new Set(['MIT','Apache-2.0','AGPL-3.0-only','GPL-3.0-only','MPL-2.0','unknown']);
const PNG_SIGNATURE = Buffer.from('89504e470d0a1a0a','hex');
const exactKeys = (value, keys) => value !== null && typeof value === 'object' && !Array.isArray(value) &&
  Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value,key));

/** Opt-in worker protocol; never accept an image receipt on the legacy path. */
export function parsePngWorkerResult(stdout, byteLength) {
  const parsed = JSON.parse(stdout);
  if (!Number.isInteger(byteLength) || byteLength < PNG_SIGNATURE.length || byteLength > LIMIT ||
      !exactKeys(parsed,['mode','reason','findings']) || parsed.mode !== PNG_MODE ||
      !['png_chunk_framing_only','png_structure_not_scanned'].includes(parsed.reason) ||
      (parsed.reason === 'png_chunk_framing_only' && (byteLength < 58 || byteLength > 1024*1024)) ||
      !Array.isArray(parsed.findings) ||
      parsed.findings.length > (parsed.reason === 'png_chunk_framing_only' ? 1 : 0)) throw Error(REFUSAL);
  const findings = parsed.findings.map(f => {
    if (!exactKeys(f,['rule','byteOffset']) || f.rule !== 'PNG_BYTES_AFTER_IEND' || !Number.isInteger(f.byteOffset) ||
        f.byteOffset < 58 || f.byteOffset >= byteLength) throw Error(REFUSAL);
    return {rule:'PNG_BYTES_AFTER_IEND',byteOffset:f.byteOffset};
  });
  return {findings,limitations:[parsed.reason]};
}

/** The only public license-mode data is one fixed opening-header token. */
export function parseLicenseHeaderWorkerResult(stdout) {
  const parsed = JSON.parse(stdout);
  if (!exactKeys(parsed,['mode','header']) || parsed.mode !== LICENSE_MODE || !LICENSE_HEADERS.has(parsed.header))
    throw Error(REFUSAL);
  return {schema:'scripture-armor.license-header-review/1',header:parsed.header};
}

export function profile(node, worker) {
  // Only the selected Homebrew runtime's library-format paths are admitted;
  // never allow the Cellar tree, working copy, owner-home, or supplied paths.
  const brew = /^\/(opt\/homebrew|usr\/local)\/Cellar\/node\//.exec(node)?.[1];
  const brewDylibs = brew
    ? `(regex #"^/${brew}/(Cellar/[^/]+/[^/]+|opt/[^/]+)/lib/[^/]+[.]dylib$")`
    : '';
  return `(version 1) (deny default)
(import "dyld-support.sb")
(allow syscall*) (allow mach-bootstrap) (allow system-fcntl)
(allow sysctl-read) (allow process-fork) (allow process-info* (target self))
(allow file-read-metadata)
(allow mach-lookup (global-name "com.apple.system.logger"))
(allow file-read-data (literal ${JSON.stringify(node)}) (literal ${JSON.stringify(worker)})
  (literal "/dev/null") (literal "/dev/random") (literal "/dev/urandom")
  (subpath "/System/Library") (subpath "/usr/lib") (subpath "/private/var/db/dyld") ${brewDylibs})
(allow file-map-executable (literal ${JSON.stringify(node)})
  (subpath "/System/Library") (subpath "/usr/lib") (subpath "/private/var/db/dyld") ${brewDylibs})
(allow process-exec (literal ${JSON.stringify(node)}))
(deny network*)
(deny file-write*)`;
}

export function parseLegacyWorkerResult(stdout, containerHint) {
  const parsed = JSON.parse(stdout);
  if (parsed && Object.hasOwn(parsed,'mode')) throw Error(REFUSAL);
  if (!REASONS.has(parsed?.reason) || !Array.isArray(parsed.findings) || parsed.findings.length > 25 ||
      typeof parsed.moreFindings !== 'boolean' ||
      (parsed.reason === 'narrow_static_checks_only' && containerHint) ||
      (parsed.reason !== 'narrow_static_checks_only' && (parsed.findings.length !== 0 || parsed.moreFindings)))
    throw Error(REFUSAL);
  const findings = parsed.findings.map(f => {
    if (!RULES.has(f?.rule) || !Number.isInteger(f.line) || f.line < 1 || f.line > 10000)
      throw Error(REFUSAL);
    return {rule:f.rule, line:f.line};
  });
  return {findings, limitations:[parsed.reason, ...(parsed.moreFindings ? ['findings_truncated'] : [])]};
}

function runWorker(snapshot, node, worker, mode, signal) {
  return new Promise((resolve,reject) => {
    if (signal?.aborted) return reject(Error(REFUSAL));
    const child = spawn('/usr/bin/sandbox-exec', ['-p',profile(node,worker),node,
      '--max-old-space-size=96','--max-semi-space-size=4',worker,mode],
      {cwd:'/',env:{HOME:'/var/empty',PATH:'/usr/bin:/bin',LANG:'C',OPENSSL_CONF:'/dev/null'},
       stdio:['pipe','pipe','ignore'],detached:true});
    let size = 0;
    const output = [];
    let failed = false;
    const fail = () => {
      failed = true;
      if (child.pid) {
        try { process.kill(-child.pid, 'SIGKILL'); } catch {}
      }
    };
    const timer = setTimeout(fail,TIMEOUT_MS);
    signal?.addEventListener('abort',fail,{once:true});
    child.stdout.on('data', chunk => {
      size += chunk.length;
      if (size > RESULT_LIMIT) fail();
      else output.push(chunk);
    });
    child.stdin.on('error',fail);
    child.on('error',fail);
    child.on('close',(code, signal) => {
      clearTimeout(timer);
      signal?.removeEventListener('abort',fail);
      if (failed || code !== 0 || signal) return reject(Error(REFUSAL));
      try {
        const report = Buffer.concat(output).toString('utf8');
        resolve(mode === PNG_MODE ? parsePngWorkerResult(report,snapshot.length) :
          mode === LICENSE_MODE ? parseLicenseHeaderWorkerResult(report) :
            parseLegacyWorkerResult(report,mode === 'container'));
      }
      catch { reject(Error(REFUSAL)); }
    });
    child.stdin.end(snapshot);
  });
}

/**
 * Only this single, fixed-purpose worker is eligible. No caller-supplied
 * policies. The local-only PNG opt-in returns png-structure-review/1 with
 * a zero-based byte offset; it is not a file-review/1 report and must not
 * be forwarded to its approval or presentation consumers.
 * The local-only license opt-in returns license-header-review/1, only an
 * opening-header inventory token; it conveys no license or legal clearance.
 */
export async function reviewUploadedFile(bytes,name,options={}) {
  if (!Buffer.isBuffer(bytes) || bytes.length < 1 || bytes.length > LIMIT ||
      typeof name !== 'string' || !name || name.length > 256 || /[\0\r\n]/.test(name) ||
      !options || Object.keys(options).some(key => !['readRoots','retentionIdentityDir','signal','mode'].includes(key)) ||
      ('mode' in options && options.mode !== PNG_MODE && options.mode !== LICENSE_MODE) ||
      (options.signal !== undefined && !(options.signal instanceof AbortSignal)) ||
      ('readRoots' in options && (!Array.isArray(options.readRoots) || options.readRoots.length !== 0)) ||
      ('retentionIdentityDir' in options && options.retentionIdentityDir !== null))
    throw Error('Use one nonempty bounded file with no extra read roots or retention.');
  if (process.platform !== 'darwin' || typeof process.getuid !== 'function' || process.getuid() === 0)
    throw Error(REFUSAL);
  const snapshot = Buffer.from(bytes);
  try {
    const node = realpathSync(process.execPath);
    const worker = realpathSync(WORKER);
    // Only fixed grammar selectors cross argv; never user-provided file names or paths.
    const mode = options.mode === PNG_MODE || options.mode === LICENSE_MODE ? options.mode : CONTAINERS.test(name) ? 'container' :
      ['package-lock.json','npm-shrinkwrap.json'].includes(name) ? 'npm-lockfile' : 'auto';
    if (mode === PNG_MODE && (!/\.png$/i.test(name) || !snapshot.subarray(0,PNG_SIGNATURE.length).equals(PNG_SIGNATURE)))
      throw Error(REFUSAL);
    if (mode === LICENSE_MODE) {
      if (!LICENSE_NAMES.has(name) || snapshot.length > LICENSE_LIMIT) throw Error(REFUSAL);
      return await runWorker(snapshot,node,worker,mode,options.signal);
    }
    const contentSha256 = createHash('sha256').update(snapshot).digest('hex');
    const report = await runWorker(snapshot,node,worker,mode,options.signal);
    return {schema:mode === PNG_MODE ? 'scripture-armor.png-structure-review/1' : 'scripture-armor.file-review/1',
      ...(mode === PNG_MODE ? {mode} : {}), status:'limited', sandbox:'macos-seatbelt',
      contentSha256, ...report, targetExecuted:false, commandAuthority:false,
      isolation:{network:false, vault:false, ownerKeysCopied:false, workspaceDestroyedOnReturn:true}};
  } catch {
    throw Error(REFUSAL);
  } finally {
    snapshot.fill(0);
  }
}
