// Purge — the internal purge Armor offers with its findings
// (flagship Part 4, built 2026-11-23; the module did not exist
// before this build — see BUILD-STATE.md Phase 2 notes §2).
//
// Doctrine (standing, owner-ruled):
//   - Purge operates ONLY on the finding set of a completed review:
//     the exact flagged originals, each carrying the SHA-256 the
//     review extracted. Nothing outside the set is touched — not a
//     sibling, not a same-named file elsewhere, not a file the
//     review did not name.
//   - Standing is proven at purge time, not assumed from review
//     time: every target is re-hashed immediately before it is
//     acted on. A file whose bytes changed since the review is NOT
//     purged; it is refused and reported as changed. A target with
//     no recorded hash is refused outright — no hash, no standing.
//   - Dry-run is the default. A live run requires the explicit
//     confirm token, mirroring the shipped ejection lane's
//     PERMANENTLY_REMOVE_REVIEWED_FILE gate.
//   - Every action — taken, refused, or found already absent — is
//     written to an on-disk receipt manifest (path, action,
//     before-hash). The manifest is the record; the function's
//     return value is the same object.
//   - Armor's own state is never a purge target: anything inside
//     the identity dir or its installation sibling is refused.
//   - Quarantine is the default action (reversible by the owner);
//     removal is available only when the caller names it.
//
// Fail-closed throughout: symlinks are never followed to a target,
// directories are never purged, and a file that cannot be verified
// after the action is reported as unverified, never as purged.
//
// Entry points:
//   library:  purgeFlaggedFiles({ targets, identityDir, ... })
//             targetsFromReviewFindings(findings, source)
//   CLI:      node purge.mjs --targets <targets.json> --identity-dir <dir>
//               [--action quarantine|remove] [--live --confirm PURGE_FLAGGED_FILES]
//               [--receipt <manifest.json>]
//             Without --live the CLI is a dry run and changes nothing.

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

export const PURGE_SCHEMA = 'scripture-armor.purge/1';
export const PURGE_CONFIRM_TOKEN = 'PURGE_FLAGGED_FILES';

const HASH_RE = /^[a-f0-9]{64}$/;

export function sha256File(filePath) {
  const hash = crypto.createHash('sha256');
  hash.update(fs.readFileSync(filePath));
  return hash.digest('hex');
}

// Build purge targets from one reviewed file's findings. The review
// flagged ONE original; every finding in it is a reason, and the
// original's path + extracted hash are the standing the purge will
// re-verify. Findings from reviews whose source carries no hash
// produce NO targets — the purge never invents standing.
export function targetsFromReviewFindings(findings, source) {
  if (!Array.isArray(findings) || !findings.length) return [];
  if (!source || typeof source.path !== 'string' || !HASH_RE.test(String(source.contentSha256 || ''))) return [];
  return [{
    path: source.path,
    contentSha256: String(source.contentSha256).toLowerCase(),
    rules: [...new Set(findings.map((f) => f && f.rule).filter(Boolean))],
  }];
}

function stampSlug(date) {
  return date.toISOString().replace(/[:.]/g, '-');
}

// Purge exactly the given targets. Returns the receipt manifest;
// also writes it to receiptPath when one is given.
//
// targets: [{ path, contentSha256, rules? }] — absolute paths only.
// options:
//   identityDir  (required) Armor state dir; targets inside it (or
//                its '.installation' sibling) are refused, and the
//                quarantine lives under it.
//   dryRun       default true. Live requires dryRun:false AND
//                confirm === PURGE_CONFIRM_TOKEN.
//   action       'quarantine' (default) or 'remove'.
//   receiptPath  where to write the manifest JSON (optional).
//   now          injectable clock for proofs.
export async function purgeFlaggedFiles({ targets, identityDir, dryRun = true, confirm = '', action = 'quarantine', receiptPath = null, now = () => new Date() } = {}) {
  const createdAt = now().toISOString();
  const manifest = {
    schema: PURGE_SCHEMA,
    createdAt,
    dryRun: Boolean(dryRun),
    action,
    entries: [],
    summary: { total: 0, purged: 0, refused: 0, absent: 0, wouldPurge: 0 },
  };
  const finish = () => {
    if (receiptPath) {
      fs.mkdirSync(path.dirname(receiptPath), { recursive: true, mode: 0o700 });
      fs.writeFileSync(receiptPath, JSON.stringify(manifest, null, 2) + '\n', { mode: 0o600 });
    }
    return manifest;
  };

  if (!identityDir || typeof identityDir !== 'string') {
    manifest.fatal = 'Purge requires the Armor identity directory.';
    return finish();
  }
  if (action !== 'quarantine' && action !== 'remove') {
    manifest.fatal = `Unknown purge action: ${String(action)}`;
    return finish();
  }
  const live = !dryRun;
  if (live && confirm !== PURGE_CONFIRM_TOKEN) {
    manifest.fatal = 'A live purge requires the owner confirmation token. Nothing was purged.';
    return finish();
  }
  if (!Array.isArray(targets)) {
    manifest.fatal = 'Purge requires a target list from a completed review.';
    return finish();
  }

  const protectedRoots = [path.resolve(identityDir), path.resolve(identityDir + '.installation')];
  const quarantineRoot = path.join(identityDir, 'quarantine', 'purge-' + stampSlug(now()));
  const seen = new Set();
  let quarantineIndex = 0;

  for (const target of targets) {
    const entry = { path: target && target.path, action: 'none', result: 'refused', beforeSha256: null };
    manifest.entries.push(entry);
    manifest.summary.total += 1;
    const refuse = (reason) => { entry.reason = reason; manifest.summary.refused += 1; };

    if (!target || typeof target.path !== 'string' || !path.isAbsolute(target.path)) { refuse('Target path is missing or not absolute; the purge acts only on exact paths from a review.'); continue; }
    if (seen.has(target.path)) { refuse('Duplicate target in the set; the first entry governs.'); continue; }
    seen.add(target.path);
    if (target.rules) entry.rules = target.rules;

    const expected = String(target.contentSha256 || '').toLowerCase();
    if (!HASH_RE.test(expected)) { refuse('The review recorded no content hash for this file; without one, standing cannot be proven and the purge will not act.'); continue; }
    entry.beforeSha256 = expected;

    const resolved = path.resolve(target.path);
    if (protectedRoots.some((root) => resolved === root || resolved.startsWith(root + path.sep))) { refuse('Target is inside Armor\'s own state, which the purge never touches.'); continue; }

    let stat;
    try { stat = fs.lstatSync(resolved); } catch { entry.result = 'already-absent'; manifest.summary.absent += 1; continue; }
    if (stat.isSymbolicLink()) { refuse('Target is a symbolic link; the purge never follows a link to a file.'); continue; }
    if (!stat.isFile()) { refuse('Target is not a regular file; the purge acts on files only.'); continue; }

    let actual;
    try { actual = sha256File(resolved); } catch (error) { refuse('The file could not be read for verification: ' + error.message); continue; }
    if (actual !== expected) {
      entry.result = 'refused-changed';
      entry.actualSha256 = actual;
      entry.reason = 'The file changed since the review extracted it. It was NOT purged; re-review it to establish standing over its current bytes.';
      manifest.summary.refused += 1;
      continue;
    }

    if (!live) {
      entry.action = action;
      entry.result = action === 'quarantine' ? 'would-quarantine' : 'would-remove';
      manifest.summary.wouldPurge += 1;
      continue;
    }

    try {
      if (action === 'quarantine') {
        quarantineIndex += 1;
        fs.mkdirSync(quarantineRoot, { recursive: true, mode: 0o700 });
        const destination = path.join(quarantineRoot, String(quarantineIndex).padStart(3, '0') + '-' + path.basename(resolved));
        try { fs.renameSync(resolved, destination); }
        catch { fs.copyFileSync(resolved, destination, fs.constants.COPYFILE_EXCL); fs.unlinkSync(resolved); }
        // Verify the action, never just the attempt: the original
        // must be gone and the quarantined bytes must be the exact
        // bytes the review flagged.
        if (fs.existsSync(resolved)) { entry.result = 'unverified'; entry.reason = 'The original is still present after the quarantine move; the action is NOT reported as complete.'; manifest.summary.refused += 1; continue; }
        const quarantinedHash = sha256File(destination);
        if (quarantinedHash !== expected) { entry.result = 'unverified'; entry.quarantinePath = destination; entry.actualSha256 = quarantinedHash; entry.reason = 'The quarantined copy does not hash to the reviewed bytes; the action is NOT reported as complete.'; manifest.summary.refused += 1; continue; }
        entry.action = 'quarantine';
        entry.result = 'quarantined';
        entry.quarantinePath = destination;
      } else {
        fs.unlinkSync(resolved);
        if (fs.existsSync(resolved)) { entry.result = 'unverified'; entry.reason = 'The file is still present after removal; the action is NOT reported as complete.'; manifest.summary.refused += 1; continue; }
        entry.action = 'remove';
        entry.result = 'removed';
      }
      manifest.summary.purged += 1;
    } catch (error) {
      entry.result = 'failed';
      entry.reason = 'The purge action failed: ' + error.message;
      manifest.summary.refused += 1;
    }
  }

  return finish();
}

// --- CLI ------------------------------------------------------------
// The seat/proof entry point. Reads a JSON target list, runs the
// purge (dry-run unless --live AND the confirm token are both
// present), writes the manifest to --receipt (default:
// <identity-dir>/purge-receipts/<stamp>.json), and prints it.
async function cli(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--live') args.live = true;
    else if (a.startsWith('--')) { args[a.slice(2)] = argv[i + 1]; i += 1; }
  }
  if (!args.targets || !args['identity-dir']) {
    console.error('usage: node purge.mjs --targets <targets.json> --identity-dir <dir> [--action quarantine|remove] [--live --confirm PURGE_FLAGGED_FILES] [--receipt <manifest.json>]');
    process.exit(2);
  }
  const targets = JSON.parse(fs.readFileSync(args.targets, 'utf8'));
  const receiptPath = args.receipt || path.join(args['identity-dir'], 'purge-receipts', 'purge-' + stampSlug(new Date()) + '.json');
  const manifest = await purgeFlaggedFiles({
    targets,
    identityDir: args['identity-dir'],
    dryRun: !args.live,
    confirm: args.confirm || '',
    action: args.action || 'quarantine',
    receiptPath,
  });
  console.log(JSON.stringify(manifest, null, 2));
  if (manifest.fatal) process.exit(1);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  await cli(process.argv.slice(2));
}
