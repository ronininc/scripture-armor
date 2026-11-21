#!/bin/sh
set -eu

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ARMOR=$(CDPATH= cd -- "$HERE/.." && pwd)
OUT=${1:-"$ARMOR/../dist/Scripture Armor.app"}
# Build flavor (build-standalone.mjs BUILD_FLAVORS). 'full' embeds Ghidra + the JDK and needs both homes; 'small' is
# the streaming flavor 1.2.4 shipped (Node only, no embedded engines), so it needs neither. Default stays 'full'.
FLAVOR=${SCRIPTURE_FLAVOR:-full}
case "$FLAVOR" in
  full)
    GHIDRA_HOME=${SCRIPTURE_GHIDRA_HOME:?Set SCRIPTURE_GHIDRA_HOME to the verified Ghidra home}
    JDK_HOME=${SCRIPTURE_JDK_HOME:-${JAVA_HOME:?Set SCRIPTURE_JDK_HOME or JAVA_HOME to the verified JDK home}}
    ;;
  small) GHIDRA_HOME=; JDK_HOME= ;;
  *) echo "release refused: unknown SCRIPTURE_FLAVOR: $FLAVOR" >&2; exit 1 ;;
esac
# The app carries its own Node runtime. RELEASE builds: SCRIPTURE_NODE_DIST names the
# OFFICIAL nodejs.org distribution directory (bin/node + LICENSE) that Armor's supply-chain
# gate has ADMITTED (build-standalone.mjs checks the gate record, the exact bytes and the
# owner-signed admission before running it, and refuses any bundled Mach-O that loads
# libraries from outside /usr/lib, /System or the bundle).
# TEST-ONLY builds: SCRIPTURE_NODE_BIN + SCRIPTURE_ALLOW_NONPORTABLE_NODE=1 (e.g. Homebrew's
# node, which needs /opt/homebrew at run time). The result is labelled TEST-ONLY and is
# never release-eligible; SCRIPTURE_NODE_BIN alone is refused.
if [ -n "${SCRIPTURE_NODE_BIN:-}" ] && [ "${SCRIPTURE_ALLOW_NONPORTABLE_NODE:-0}" != "1" ]; then
  echo "release refused: SCRIPTURE_NODE_BIN is test-only (needs SCRIPTURE_ALLOW_NONPORTABLE_NODE=1); release builds take SCRIPTURE_NODE_DIST" >&2; exit 1
fi
if [ "${SCRIPTURE_ALLOW_NONPORTABLE_NODE:-0}" = "1" ]; then
  echo "WARNING: TEST-ONLY build (SCRIPTURE_ALLOW_NONPORTABLE_NODE=1): the bundled Node may load host libraries; not release-eligible" >&2
elif [ -z "${SCRIPTURE_NODE_DIST:-}" ]; then
  echo "release refused: set SCRIPTURE_NODE_DIST to the gate-admitted official Node distribution to bundle" >&2; exit 1
fi
# Version source of truth: package.json (plutil reads JSON; no Node needed).
VERSION=$(/usr/bin/plutil -extract version raw -o - "$ARMOR/package.json")
case "$VERSION" in *[!0-9.]*|'') echo "release refused: invalid package.json version: $VERSION" >&2; exit 1 ;; esac

test ! -e "$OUT" || { echo "release refused: output already exists: $OUT" >&2; exit 1; }
APP_CONTENTS="$OUT/Contents"
RESOURCES="$APP_CONTENTS/Resources"
MACOS="$APP_CONTENTS/MacOS"
mkdir -p "$RESOURCES" "$MACOS"

ICON_SOURCE="$ARMOR/ui/scripture-armor-app-icon-dark.png"
test -s "$ICON_SOURCE" || { echo "release refused: app icon source missing: $ICON_SOURCE" >&2; exit 1; }
ICON_TMP=$(mktemp -d "${TMPDIR:-/tmp}/scripture-armor-icon.XXXXXX")
trap 'rm -rf "$ICON_TMP"' EXIT HUP INT TERM
ICONSET="$ICON_TMP/ScriptureArmor.iconset"
mkdir -p "$ICONSET"
for ICON_SPEC in \
  '16 icon_16x16.png' '32 icon_16x16@2x.png' \
  '32 icon_32x32.png' '64 icon_32x32@2x.png' \
  '128 icon_128x128.png' '256 icon_128x128@2x.png' \
  '256 icon_256x256.png' '512 icon_256x256@2x.png' \
  '512 icon_512x512.png' '1024 icon_512x512@2x.png'
do
  ICON_SIZE=${ICON_SPEC%% *}
  ICON_NAME=${ICON_SPEC#* }
  sips -z "$ICON_SIZE" "$ICON_SIZE" "$ICON_SOURCE" --out "$ICONSET/$ICON_NAME" >/dev/null
done
iconutil -c icns "$ICONSET" -o "$RESOURCES/ScriptureArmor.icns"

swiftc -j 1 -target "$(uname -m)-apple-macos14.0" "$HERE/ScriptureArmorApp.swift" "$HERE/LocalKeyAuthorization.swift" \
  "$HERE/ProtectedIdentityVault.swift" "$HERE/ProtectedGenerationStore.swift" "$HERE/NativeKeyRotation.swift" \
  -O -framework AppKit -framework WebKit -framework LocalAuthentication -framework Security \
  -o "$MACOS/Scripture Armor"
chmod 755 "$MACOS/Scripture Armor"

# Clone mode is opt-in and fails closed if the filesystem cannot clone.
set --
if [ "${SCRIPTURE_CLONE_RUNTIMES:-0}" = "1" ]; then set -- --clone-runtimes; fi
if [ -n "${SCRIPTURE_VERIFIED_RUNTIME_MANIFEST:-}" ]; then
  set -- "$@" --verified-runtime-manifest "$SCRIPTURE_VERIFIED_RUNTIME_MANIFEST" --verified-runtime-sha256 "${SCRIPTURE_VERIFIED_RUNTIME_SHA256:?runtime inventory pin required}"
fi
if [ -n "${SCRIPTURE_NODE_DIST:-}" ]; then set -- "$@" --node-dist "$SCRIPTURE_NODE_DIST"; fi
if [ -n "${SCRIPTURE_NODE_BIN:-}" ]; then set -- "$@" --node-bin "$SCRIPTURE_NODE_BIN"; fi
if [ -n "${SCRIPTURE_NODE_LICENSE:-}" ]; then set -- "$@" --node-license "$SCRIPTURE_NODE_LICENSE"; fi
if [ "${SCRIPTURE_ALLOW_NONPORTABLE_NODE:-0}" = "1" ]; then set -- "$@" --allow-nonportable-node; fi
# Little Brother native toolkit: SCRIPTURE_LB_TOOLKIT names a directory made by lb-assemble-toolkit.mjs from the
# supply-gate-ADMITTED tools only. build-standalone re-verifies every staged binary against this tree's inventory and
# pinned owner key (packagingAdmission, exact bytes) and refuses the build otherwise. Unset = catalog only (no tools).
if [ -n "${SCRIPTURE_LB_TOOLKIT:-}" ]; then set -- "$@" --lb-toolkit "$SCRIPTURE_LB_TOOLKIT"; fi
if [ "$FLAVOR" = "full" ]; then
  node "$ARMOR/build-standalone.mjs" --out "$RESOURCES/armor" --ghidra-home "$GHIDRA_HOME" --jdk-home "$JDK_HOME" --rea-dir "$ARMOR/../lib" "$@"
else
  node "$ARMOR/build-standalone.mjs" --out "$RESOURCES/armor" --flavor small --rea-dir "$ARMOR/../lib" "$@"
fi

cat > "$APP_CONTENTS/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "https://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleName</key><string>Scripture Armor</string>
<key>CFBundleDisplayName</key><string>Scripture Armor</string>
<key>CFBundleIdentifier</key><string>org.ronininc.scripture-armor</string>
<key>CFBundleExecutable</key><string>Scripture Armor</string>
<key>CFBundleIconFile</key><string>ScriptureArmor</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>$VERSION</string>
<key>CFBundleVersion</key><string>$VERSION</string>
<key>LSMinimumSystemVersion</key><string>14.0</string>
<key>NSHighResolutionCapable</key><true/>
</dict></plist>
PLIST

plutil -lint "$APP_CONTENTS/Info.plist"
# --- A2: manifest written AFTER signing, over the signed bytes -------------
# INVARIANT: BUNDLE.json must describe the bytes that ship. build-standalone
# writes a provisional BUNDLE.json during staging; anything that rewrites a
# pinned file after that leaves verifyBundledNode refusing to launch (a
# 1.2.4-class first-start failure). VERIFIED (2026-11-19): `codesign --deep`
# on this .app does NOT rewrite the bundled node under Resources (it seals it
# via CodeResources), so the app sign alone is not the culprit here; but the
# wider release pipeline (hardened-runtime re-sign, notarization/stapling, DMG)
# can still move bytes after staging. So the order below enforces the invariant
# regardless of which step moves them:
#   1. SIGN ONCE (deep): node/libnode get their FINAL bytes.
#   2. Regenerate BUNDLE.json over those signed bytes (manifest last).
#   3. RE-SEAL the outer bundle WITHOUT --deep: re-hashes resources so the new
#      BUNDLE.json is covered, without re-signing (and re-staleing) the nested
#      binaries — this is also what keeps it idempotent under a Developer ID
#      secure timestamp, which would otherwise move the bytes on every sign.
#   4. Verify the code signature, then verify every manifest pin against disk;
#      the build fails closed if any pinned byte moved. No manual step between
#      sign and manifest.

# SCRIPTURE_NO_SIGN=1 leaves the bundle completely unsigned for local checks;
# the manifest is still rewritten+verified so an unsigned bundle is coherent.
if [ "${SCRIPTURE_NO_SIGN:-0}" = "1" ]; then
  node "$ARMOR/build-standalone.mjs" --manifest-only --out "$RESOURCES/armor"
  node "$ARMOR/build-standalone.mjs" --verify-manifest --out "$RESOURCES/armor"
  echo "built native pane (UNSIGNED, SCRIPTURE_NO_SIGN=1): $OUT"
  exit 0
fi

# Signing identity. Default is ad-hoc ("-") for local builds. A release build
# sets SCRIPTURE_SIGN_IDENTITY to the "Developer ID Application: …" identity;
# that path also turns on the hardened runtime + a secure timestamp, both of
# which notarization (A4) requires.
SIGN_IDENTITY=${SCRIPTURE_SIGN_IDENTITY:--}
if [ "$SIGN_IDENTITY" = "-" ]; then
  # Local ad-hoc. `--deep` does not touch the nested Node Mach-O under Resources
  # (verified), so manifest-then-reseal keeps BUNDLE.json coherent for an
  # unsigned/ad-hoc local build.
  codesign --force --deep --sign - "$OUT"
  node "$ARMOR/build-standalone.mjs" --manifest-only --out "$RESOURCES/armor"
  codesign --force --sign - "$OUT"
  codesign --verify --deep --strict --verbose=2 "$OUT"
  node "$ARMOR/build-standalone.mjs" --verify-manifest --out "$RESOURCES/armor"
else
  # RELEASE: the inside-out Developer-ID pipeline 1.2.4 used (folded in here, so
  # no external signing pass exists). Sign the nested Mach-O INSIDE-OUT first —
  # they live under Resources/armor and ARE pinned, so they must be final before
  # the manifest — then write the manifest, then seal the app bundle last. The
  # final bundle seal signs only the main executable (NOT pinned in BUNDLE.json)
  # and seals CodeResources (incl. the new BUNDLE.json) WITHOUT --deep, so it
  # never re-signs the nested binaries: no pinned byte changes after the manifest.
  NODE_ENT=$(mktemp "${TMPDIR:-/tmp}/armor-node-entitlements.XXXXXX")
  cat > "$NODE_ENT" <<'ENT'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "https://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>com.apple.security.cs.allow-jit</key><true/>
<key>com.apple.security.cs.allow-unsigned-executable-memory</key><true/>
<key>com.apple.security.cs.disable-library-validation</key><true/>
</dict></plist>
ENT
  trap 'rm -f "$NODE_ENT"' EXIT HUP INT TERM
  # 1. Every bundled Node dylib (libnode.*.dylib, …): hardened runtime + timestamp.
  #    POSIX find -exec (node dist paths carry no spaces); each dylib signed.
  find "$RESOURCES/armor/runtime/node" -type f -name '*.dylib' -exec codesign --force --options runtime --timestamp --sign "$SIGN_IDENTITY" {} \;
  # 2. The Node binary WITH the JIT entitlements (so it runs under hardened runtime).
  codesign --force --options runtime --timestamp --entitlements "$NODE_ENT" --sign "$SIGN_IDENTITY" "$RESOURCES/armor/runtime/node/bin/node"
  # 2b. Little Brother toolkit binaries (staged from the supply-gate-admitted bytes): Developer ID + hardened runtime +
  #     timestamp, as notarization requires of every nested Mach-O. recordToolkitSigning then proves the change is the
  #     signature only (signature-stripped shipped == signature-stripped admitted original), checks the team, and
  #     records sha256 = shipped bytes, upstreamSha256 = admitted bytes in the bundled littlebrother/toolkit.json.
  LB_BIN="$RESOURCES/armor/littlebrother/bin"
  if [ -d "$LB_BIN" ]; then
    : "${SCRIPTURE_LB_TOOLKIT:?a staged Little Brother toolkit needs SCRIPTURE_LB_TOOLKIT (its admitted source dir)}"
    find "$LB_BIN" -type f -perm -u+x -exec codesign --force --options runtime --timestamp --sign "$SIGN_IDENTITY" {} \;
    TEAM=$(printf '%s\n' "$SIGN_IDENTITY" | sed -n 's/.*(\([A-Z0-9]\{10\}\))$/\1/p')
    node "$ARMOR/build-standalone.mjs" --record-toolkit-signing --out "$RESOURCES/armor" --lb-toolkit "$SCRIPTURE_LB_TOOLKIT" ${TEAM:+--team "$TEAM"}
  fi
  # 3. Manifest LAST over the signed nested bytes. Nothing PINNED signs after this.
  node "$ARMOR/build-standalone.mjs" --manifest-only --out "$RESOURCES/armor"
  # 4. Seal the app bundle (NO --deep): signs the main exec + seals CodeResources
  #    (incl. BUNDLE.json) without re-signing the already-signed nested Mach-O.
  codesign --force --options runtime --timestamp --sign "$SIGN_IDENTITY" "$OUT"
  rm -f "$NODE_ENT"; trap - EXIT HUP INT TERM
  # 5. Verify the full signature, then every manifest pin against disk (fail closed).
  codesign --verify --deep --strict --verbose=2 "$OUT"
  node "$ARMOR/build-standalone.mjs" --verify-manifest --out "$RESOURCES/armor"
fi
echo "built native pane: $OUT"
