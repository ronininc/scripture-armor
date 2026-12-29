# Releasing Scripture Armor from the owner's Mac

Only the owner's Mac has the Apple certificate, the saved Apple login and the offline key that signs updates. Never put any of them in Git, GitHub, a chat or a log.

```sh
export ARMOR_UPDATE_KEY="/path/to/the/offline-update-key.pem"
node scripture-armor/mac/release.mjs check
node scripture-armor/mac/release.mjs build
node scripture-armor/mac/release.mjs publish
```

- **check** lists what is missing and changes nothing.
- **build** builds the app on this Mac from three fixed inputs (Ghidra, the JDK and Node 26.15.1 for Apple silicon). It downloads each one, checks its SHA-256, runs `build-native-app.sh` with the Xcode Command Line Tools, signs every program, has Apple check the app and the DMG, and signs the update record. Nothing is published, and GitHub's Mac runners are not used.

  The build needs about 10 GB of free space. `gh` is still needed for the published-version check and for `publish`.
- **publish** needs the new version installed, open and signed in on this Mac. It asks that app itself, then shows one button, uploads a draft, compares every file, and only then makes it public.

**How installed copies get it.** `ronininc.org/armor/latest.json` follows the newest published release, and only if its record is signed with the right key. Armor looks a minute after it starts and twice a day and shows a button. Copies older than 1.3.0 have no updater: those people need the download once.

**The update key:** the offline update key is Ed25519. Its public half is `scripture-armor/issuer-key.pem`, and the private half stays on the owner's Mac with mode 600 (default path `~/armor-offline-update-key.pem`). Make a new pair with `node scripture-armor/mac/mint-update-key.mjs`. Installed copies verify updates only against the public key inside them. If the public key changes, copies that carry the old key must download the new version once.

**A new version:** raise it in `package.json`, `build-standalone.mjs` and `mac/build-native-app.sh` (a test keeps them equal) and write `docs/releases/<version>.md`.
