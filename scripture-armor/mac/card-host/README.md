# Scripture Armor card-host service (macOS, per user)

Installed only with the owner's explicit authorisation. Install with `install-card-host.sh <card-signing public key>`;
remove with `uninstall-card-host.sh`.

## What it does
- **Card watcher** (`org.ronininc.scripture-armor-cardhost.watch`). It starts at login and stays running, checking the
  mount table every 0.5 s. When a volume appears it checks for a Scripture Armor card:
  - it verifies the card's signed manifest with OpenSSL 3 against the key pinned on this Mac; nothing on the card is
    trusted to do the checking;
  - it checks the darwin-arm64 package's signed sha256 and size;
  - it installs that build to `~/Library/Application Support/ScriptureArmorCardHost/versions/<sha12>`.
  It refuses forged or tampered cards and logs every decision to `~/Library/Logs/ScriptureArmorCardHost/watch.log`.
- **Protection daemon** (`org.ronininc.scripture-armor-cardhost.vaultd`): `vaultd serve` runs from the HOST copy,
  with its own host identity (`…/ScriptureArmorCardHost/identity`). launchd keeps it alive.

## What persists
| Persists | Does not persist |
|---|---|
| The protection daemon keeps running after the card is removed (it holds no file on the card), restarts within ~1 s if killed, and starts at login. Its vault custody, owner-approved release and testimony log are covered. | **macOS firewall: enforced ONLY after a one-time, admin-approved install.** A card carrying `ScriptureArmor/firewall-opt-in` triggers `firewall-card-trigger.sh` → `firewall-pf-install.sh` once (admin prompt). After that the pf anchor + root LaunchDaemon persist and re-apply at boot. Per-FLOW only, NOT per-app. Without that approval nothing filters traffic — it must not be claimed. See `../MACOS-PF-FIREWALL-REPORT.md`. |
| The installed build and the host identity stay on the Mac until uninstalled. | **Device protection (background device scanning): not running.** It requires a signed-in account (Keychain-backed; owner Keychain hold) and an activated paid entitlement (issuer not provisioned). |
| | Red-team tools: none are installed (the toolkit is quarantined until the owner signs). |
| | The F-4 host pin tier is not installed: a same-user attacker can still swap the vault (portable-mode limit). |

## Owner steps
Owner acts on the host identity need a vault: `vaultd.mjs vault-create`, then `vault-bind` (interactive passphrase).
Until then, owner approvals are refused by design (C2).

## Tests
`test/release/card-host-service.e2e.sh` and `test/release/card-host-reinsert-cycles.e2e.sh` (disposable images only;
they refuse the real card's VolumeUUID). They are kept outside `mac/`, which ships in the app bundle.
Firewall: `firewall/test/pf-firewall-anchor.test.mjs` (anchor compilation + block oracle) and
`test/release/firewall-pf.e2e.sh` (non-privileged dry-run of install/uninstall/verify/trigger with pfctl shimmed).

## Limits found in testing
- A remount faster than one 0.5 s poll is not noticed. That cannot happen with a physical card. Such a remount would
  only matter if the card's contents changed in that window, and every new insertion is fully re-hashed.
- Not tested: reboot and logout persistence, and other user accounts. Login start relies on launchd `RunAtLoad`.
