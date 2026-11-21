import {constants} from 'node:fs';
import {open, realpath} from 'node:fs/promises';
import {basename, resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';

const LIMIT = 16 * 1024 * 1024;
async function readBounded(path) {
  if (!constants.O_NOFOLLOW || !constants.O_NONBLOCK) throw Error('Required safe-open flags unavailable.');
  const fh = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  let bytes;
  try {
    const before = await fh.stat({bigint:true});
    if (!before.isFile() || before.size <= 0n || before.size > BigInt(LIMIT))
      throw Error('Use one nonempty regular file up to 16 MiB.');
    bytes = Buffer.alloc(Number(before.size));
    let n = 0;
    while (n < bytes.length) {
      const {bytesRead} = await fh.read(bytes, n, bytes.length - n, n);
      if (!bytesRead) throw Error('Input changed during the read.');
      n += bytesRead;
    }
    const after = await fh.stat({bigint:true});
    if (before.size !== after.size || before.mtimeNs !== after.mtimeNs || before.ctimeNs !== after.ctimeNs)
      throw Error('Input changed during the read.');
    return bytes;
  } catch (e) {
    bytes?.fill(0);
    throw e;
  } finally {
    await fh.close();
  }
}

const [armorRoot, input, ...extra] = process.argv.slice(2);
let bytes;
try {
  if (!armorRoot || !input || extra.length) throw Error('Usage: node armor-file-report.mjs ARMOR_PROJECT_DIR INPUT_FILE');
  const trustedRoot = await realpath(armorRoot);
  const {reviewUploadedFile} = await import(pathToFileURL(resolve(trustedRoot, 'sandbox-review.mjs')));
  if (typeof reviewUploadedFile !== 'function') throw Error('Armor’s review interface is unavailable.');
  bytes = await readBounded(input);
  const digest = createHash('sha256').update(bytes).digest('hex');
  const result = await reviewUploadedFile(bytes, basename(input), {readRoots:[], retentionIdentityDir:null});
  const i = result?.isolation;
  if (result?.schema !== 'scripture-armor.file-review/1' || result.contentSha256 !== digest ||
      result.targetExecuted !== false || result.commandAuthority !== false ||
      i?.network !== false || i?.vault !== false || i?.ownerKeysCopied !== false ||
      i?.workspaceDestroyedOnReturn !== true ||
      !['macos-seatbelt','linux-namespace'].includes(result.sandbox) ||
      !['limited','reviewed_static'].includes(result.status) ||
      !Array.isArray(result.findings) || !Array.isArray(result.limitations))
    throw Error('Armor did not provide the expected review receipt.');
  process.stdout.write(JSON.stringify({
    status: result.status, sha256:digest, byteLength:bytes.length, sandbox:result.sandbox,
    findingCount:result.findings.length, limitationCount:result.limitations.length,
    targetExecuted:false, commandAuthority:false, network:false, vault:false,
    ownerKeysCopied:false, workspaceDestroyedOnReturn:true
  },null,2)+'\n');
  if (result.status === 'limited') process.exitCode = 3;
} catch (e) {
  process.stderr.write('No review receipt issued. No clean verdict.\n');
  process.exitCode = 2;
} finally {
  bytes?.fill(0);
}
