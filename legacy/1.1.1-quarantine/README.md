# Quarantine: Scripture Armor 1.1.1 chroot cell

These files are the pre-1.3.0 SOFT cell. It ran the payload with `unshare` and a plain `chroot`. Inside that user namespace the payload was uid 0 and could break out of the chroot to the host root.

They are not the product. Scripture Armor 1.3.0 lives in `scripture-armor/` and boots SOFT cells with `pivot_root`, a detached old root, and a privilege drop (`scripture-armor/cell.mjs`, `scripture-armor/linux-review-inner.sh`).

Nothing in the published root package loads this directory:

- `cell.mjs` at the repo root re-exports the 1.3.0 cell.
- `package.json` `files` does not list `cell.mjs`, `vaultd.mjs`, or `airlock.mjs`, and there is no `scripture-vaultd` bin, so `npm pack` / `npm publish` from the root does not ship the daemon that used the chroot.
- `mac/install-daemon.sh` exits immediately. The old installer is `install-daemon.sh` in this directory.
- The frozen harness guests under `scripture-armor/harness/**/cell.mjs` throw on import. Their old sources are `harness-cells/` here.

`armor.mjs` at the repo root is the 1.1.1 seal CLI. It does not chroot. It stays importable for the root test suite and remains the `scripture-armor` bin. It is not the escape.

Do not install, publish, or point a LaunchDaemon at the files in this directory.
