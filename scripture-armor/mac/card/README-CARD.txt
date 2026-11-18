SCRIPTURE ARMOR — CARD

What is on this card
  armor                     the loader (run it from Terminal: "/Volumes/<card>/ScriptureArmor/armor help")
  platform/                 the Scripture Armor application as a read-only disk image, and its SHA256SUMS
  custody/                  (created by the owner) the encrypted credential vault — see below
  Kingmaker/<install>/armor-palace/   the knowledge store used by the Armor librarian (approved card only)

Run Scripture Armor from the card (nothing is installed on the computer)
  ./armor load              verify the image, attach it read-only, start protection
  ./armor status            report protection, log integrity, Little Brother access, incidents
  ./armor tools list        every tool and group
  ./armor tools call scan.file --input '{"file":"/absolute/path"}'
  ./armor tools group status
  ./armor unload            stop protection and detach the image

Encrypted credential custody (the owner does this, in Terminal, never in a chat)
  ./armor tools call vault.create      --identity-dir "<card>/ScriptureArmor/custody"
  ./armor tools call vault.add_secret  --identity-dir "<card>/ScriptureArmor/custody" --input '{"id":"…","file":"/absolute/key/file","purpose":"…"}'
  ./armor tools call vault.list_entries --identity-dir "<card>/ScriptureArmor/custody"
  The passphrase and the recovery words are typed into Armor itself. Originals are never moved or deleted.
  Keep a separate backup copy of the custody folder somewhere other than this card.

Limits of this build
  UNSIGNED candidate 1.2.4 (e0d61ae): not Developer-ID signed or notarized. SHA256SUMS on the same card detects damage,
  not deliberate replacement. Little Brother tools are quarantined and not included. The production entitlement issuer
  is not provisioned, so paid features and Little Brother refuse. FAT32 has no file permissions: anyone holding the card
  can read its files (the custody vault stays encrypted).
