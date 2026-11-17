# Kingmaker's vendored Scripture Armor: content preserved before removal (2026-11-17)

Owner decision: Scripture Armor is the single owner of its vault, firewall and Little Brother.
Kingmaker's bundled copy (`kingmaker-local-brain/scripture-armor/`, 236 tracked files at
Kingmaker commit e810d43) is being removed in favour of a versioned, authenticated connection to the
separately installed Armor.

Before removal every vendored file was compared with this Armor repository:
- 177 files byte-identical to Armor HEAD (fafa008): nothing to preserve.
- 17 differing files whose exact content already exists in Armor's git history (older versions): nothing to preserve.
- **42 files preserved here** (`files/`, sha256 in `MANIFEST.sha256`, paths relative to Kingmaker's `scripture-armor/`):
  - 12 exist only in Kingmaker's copy, including `refit-store.mjs`, `refit-gates.mjs`, `refit-estate.mjs`, `custody.mjs`
    (imported only by the vendored `vaultd.mjs`; not by Kingmaker itself), the refit tests, and
    `armor-bundle.scripture` / `armor-bundle.key.scripture` (sealed packages, not plaintext keys);
  - 30 differ from Armor and their content is not in Armor's history (Kingmaker-side edits).

Nothing here is wired into Armor. This is a review queue, not a merge: each file needs an owner/engineer
decision to port, supersede or drop. The full original tree also remains recoverable from Kingmaker git
history (`git show e810d43:scripture-armor/<path>`).
