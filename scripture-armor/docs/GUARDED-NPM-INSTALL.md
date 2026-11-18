# Guarded npm install (`install.npm`, `guarded-install.mjs`)

Added 2026-11-17 after the OroSolu demo. In that demo the supply gate quarantined the synthetic s2 dependency
(postinstall runs `uname -s` and POSTs to the network), but npm installed it anyway, because the gate is not on
npm's path. This tool is a path on which a refusal is enforced.

## What it does
```sh
node guarded-install.mjs --project /abs/project --tarball /abs/pkg-1.0.0.tgz --expect-sha256 <hex> [--identity-dir D]
node guarded-install.mjs --project /abs/project --spec name@1.2.3 --registry http://127.0.0.1:4873 --expect-integrity sha512-…
node armor-tools.mjs call install.npm --input '{"project":"/abs/project","tarball":"/abs/pkg.tgz","expect_digest":"<hex>"}'
```
1. **Locate** the tarball: a local file, or `npm pack <spec> --ignore-scripts` from a registry. No package script runs
   while fetching. The bytes are copied into a private staging directory and every later step reads only that copy.
2. **Gate.** Provenance: the sha256 / sha512 integrity must equal a pin (`--expect-sha256`, `--expect-integrity`, or
   the integrity that `package-lock.json` already records for this exact name@version). No pin means refused.
   Content: the tarball is unpacked by Armor's own tar reader (links, devices, absolute and `../` paths are refused)
   and every file is scanned. `package.json` lifecycle scripts are resolved to their target files and the modules
   those pull in (scan-rules/4 `install-script-exec-network`). The package is refused on any of these:
   - a verdict other than pass / not-applicable (the supply gate's `SCAN_OK`);
   - a scanner error;
   - a declared dependency, because npm would fetch it unscanned. Gate each dependency first.
3. **Refuse.** Nothing is written to the project and npm never runs. The decision goes to the identity's shield
   ledger (lane `supply`), and `incidents collect` turns every refusal into an incident.
4. **Install.** Otherwise the gated bytes are copied to `<project>/.armor-admitted/`, re-hashed against the gate
   record (a swap between gate and install is refused), and installed with `npm install <that file> --ignore-scripts`.
   An admitted package's lifecycle scripts run only with `--run-scripts yes` (`npm rebuild <name>`). npm's own script
   policy may still block them.

Exit codes: 0 admitted, 3 refused, 1 error (for example, npm failed). The decision record is printed as JSON.

## What it does NOT do
- **A plain `npm install`, `npm ci`, `pnpm` or `yarn` run outside Armor is not intercepted.** Armor does not hook npm
  globally, does not wrap the `npm` binary, and never changes the user's or the project's npm configuration.
- It gates one package at a time. Transitive dependencies are not resolved; a package that declares any is refused.
- A clean scan means "no findings by Armor scan scan-rules/4". It does not mean "malware-free". The scanner is
  lexical for scripts. Code that only does harm when imported later at run time is judged only by the per-file rules.

## Opting a project in (guidance only; Armor does not do this for you)
1. Make plain installs script-free. In the project's own `.npmrc` (committed), add:
   ```ini
   ignore-scripts=true
   ```
   On npm 12 the `allowScripts` default already blocks unapproved install scripts. Do not approve a package's
   scripts unless it was admitted here.
2. Add dependencies only through Armor, with a pin:
   `node guarded-install.mjs --project "$PWD" --tarball … --expect-sha256 …`. The admitted tarball is then referenced
   from `.armor-admitted/` in `package.json`, and `package-lock.json` records its integrity.
3. In CI, refuse lockfile entries that do not resolve to `.armor-admitted/` (a project-side check; Armor does not
   ship one).
