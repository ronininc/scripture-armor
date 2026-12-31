#!/bin/sh
set -eu

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ARMOR=$(CDPATH= cd -- "$HERE/.." && pwd)
OUT=${1:-"$ARMOR/../dist/Scripture Armor.app"}
GHIDRA_HOME=${SCRIPTURE_GHIDRA_HOME:?Set SCRIPTURE_GHIDRA_HOME to the verified Ghidra home}
JDK_HOME=${SCRIPTURE_JDK_HOME:-${JAVA_HOME:?Set SCRIPTURE_JDK_HOME or JAVA_HOME to the verified JDK home}}
NODE_HOME=${SCRIPTURE_NODE_HOME:?Set SCRIPTURE_NODE_HOME to the verified Node for Apple silicon}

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

# The oldest macOS here is the one Info.plist promises below.
swiftc -target arm64-apple-macosx14.0 -j 1 "$HERE/ScriptureArmorApp.swift" "$HERE/WebProbe.swift" "$HERE/LocalKeyAuthorization.swift" \
  "$HERE/ProtectedIdentityVault.swift" "$HERE/ProtectedGenerationStore.swift" "$HERE/NativeKeyRotation.swift" \
  -O -framework AppKit -framework WebKit -framework LocalAuthentication -framework Security \
  -o "$MACOS/Scripture Armor"
chmod 755 "$MACOS/Scripture Armor"

# Flagship Part 2: the detached update helper is a separate
# executable at Contents/Helpers/ArmorUpdateHelper. It is compiled
# here, before the payload and signing steps, so the release
# signing walk and the notary audit below cover it like every
# other Mach-O in the bundle.
mkdir -p "$APP_CONTENTS/Helpers"
swiftc -target arm64-apple-macosx14.0 -j 1 "$HERE/ArmorUpdateHelper.swift" \
  -O -o "$APP_CONTENTS/Helpers/ArmorUpdateHelper"
chmod 755 "$APP_CONTENTS/Helpers/ArmorUpdateHelper"

# Armor runs on this Node, so nobody has to install one first. Signed below with the rest.
cp "$NODE_HOME/bin/node" "$APP_CONTENTS/Helpers/node"
chmod 755 "$APP_CONTENTS/Helpers/node"
cp "$NODE_HOME/LICENSE" "$RESOURCES/Node-LICENSE.txt"
"$APP_CONTENTS/Helpers/node" -e 'process.exit(process.arch === "arm64" && Number(process.versions.node.split(".")[0]) >= 24 ? 0 : 1)' \
  || { echo "release refused: SCRIPTURE_NODE_HOME is not Node 24 or newer for Apple silicon" >&2; exit 1; }

# Clone mode is opt-in and fails closed if the filesystem cannot clone.
# macOS staging also flattens in-tree JDK symlinks and drops non-macOS
# Ghidra natives. Both happen inside the staged copy, before the
# attestation is written, and neither relaxes the pre-sign gate.
set --
if [ "${SCRIPTURE_CLONE_RUNTIMES:-0}" = "1" ]; then set -- --clone-runtimes; fi
if [ "${SCRIPTURE_PREPRUNED_GHIDRA:-0}" = "1" ]; then set -- "$@" --prepruned-ghidra; fi
set -- "$@" --dereference-jdk-symlinks --strip-non-mac-ghidra
node "$ARMOR/build-standalone.mjs" --out "$RESOURCES/armor" --ghidra-home "$GHIDRA_HOME" --jdk-home "$JDK_HOME" --rea-dir "$ARMOR/../lib" --bughunt-dir "$ARMOR/../tools/armor-bughunt-mcp" --gitleaks-dir "$ARMOR/../tools/blackhat-gitleaks" "$@"
ATTESTATION="$ICON_TMP/build-attestation.json"
mv "$RESOURCES/armor.attestation.json" "$ATTESTATION"
# The two swiftc executables and Node sit outside Resources/armor, so the payload
# attestation does not include them. Record their sha256 now, before any
# codesign and before the pre-sign gate. pins[] stays empty.
USED_ATTESTATION=${SCRIPTURE_BUILD_ATTESTATION:-$ATTESTATION}
node "$ARMOR/build-standalone.mjs" --record-compiled-macho "$USED_ATTESTATION" --app "$OUT" \
  --macho "Contents/MacOS/Scripture Armor" \
  --macho "Contents/Helpers/ArmorUpdateHelper" \
  --macho "Contents/Helpers/node"
find "$RESOURCES/armor/tools/jdk" -type l -print > "$ICON_TMP/jdk-symlinks"
if [ -s "$ICON_TMP/jdk-symlinks" ]; then
  echo "release refused: staged JDK still contains a symlink" >&2
  cat "$ICON_TMP/jdk-symlinks" >&2
  exit 1
fi
find "$RESOURCES/armor/tools/ghidra" \( -type f -o -type l \) \( -iname '*.dll' -o -iname '*.exe' \) -print > "$ICON_TMP/ghidra-foreign"
if [ -s "$ICON_TMP/ghidra-foreign" ]; then
  echo "release refused: staged Ghidra still contains a Windows binary" >&2
  cat "$ICON_TMP/ghidra-foreign" >&2
  exit 1
fi
find "$RESOURCES/armor/tools/ghidra" -type d -name os -print > "$ICON_TMP/ghidra-os-dirs"
while IFS= read -r osdir; do
  [ -n "$osdir" ] || continue
  for child in "$osdir"/*; do
    [ -e "$child" ] || [ -L "$child" ] || continue
    name=${child##*/}
    case "$name" in
      mac_arm_64|mac_x86_64) ;;
      *)
        if [ -d "$child" ] || [ -L "$child" ]; then
          echo "release refused: staged Ghidra still contains a non-macOS OS directory: $name" >&2
          exit 1
        fi
        ;;
    esac
  done
done < "$ICON_TMP/ghidra-os-dirs"

cat > "$APP_CONTENTS/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "https://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleName</key><string>Scripture Armor</string>
<key>CFBundleDisplayName</key><string>Scripture Armor</string>
<key>CFBundleIdentifier</key><string>org.ronininc.scripture-armor</string>
<key>CFBundleExecutable</key><string>Scripture Armor</string>
<key>CFBundleIconFile</key><string>ScriptureArmor</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>1.4.4</string>
<key>CFBundleVersion</key><string>1.4.4</string>
<key>LSMinimumSystemVersion</key><string>14.0</string>
<key>NSHighResolutionCapable</key><true/>
</dict></plist>
PLIST

plutil -lint "$APP_CONTENTS/Info.plist"
if [ -n "${SCRIPTURE_SIGN_IDENTITY:-}" ]; then
  # Release signing (notarization seam, found 2026-11-23 in the log of
  # submission af853956: the bundled JDK's libraries carried no valid
  # Developer ID signature and no secure timestamp, because the build
  # signed the app ad-hoc and the payload step left the JDK's upstream
  # signatures untouched — local verify accepts any valid signature;
  # Apple's notary demands the owner's Developer ID + a timestamp on
  # every Mach-O). Every nested Mach-O is re-signed with the release
  # identity and a secure timestamp, deepest first; the app itself is
  # signed last, with the hardened runtime. Local builds without the
  # identity set keep the fast ad-hoc sign below.
  echo "release signing with: $SCRIPTURE_SIGN_IDENTITY"
  # Entitlements for executables (round 2 of the notary log, submission
  # 016c27b1: 67 x "The executable does not have the hardened runtime
  # enabled" — the JDK launchers, jspawnhelper and the Ghidra natives).
  # Every executable is signed with the hardened runtime; the JDK's
  # executables also need the standard OpenJDK allowances below or the
  # JVM cannot run under the runtime (no JIT, no unsigned code pages,
  # no loading of the JDK's own libraries).
  JDK_ENTITLEMENTS=$(mktemp "${TMPDIR:-/tmp}/scripture-armor-jdk-entitlements.XXXXXX")
  NODE_ENTITLEMENTS=$(mktemp "${TMPDIR:-/tmp}/scripture-armor-node-entitlements.XXXXXX")
  # JDK executables need JIT, unsigned executable memory, library-validation
  # off (the JVM maps its own libs), and allow-dyld-environment-variables
  # because the OpenJDK/Adoptium launcher re-execs with DYLD_LIBRARY_PATH
  # to find libjli/libjvm. Removing that entitlement on macOS would stop
  # the bundled JDK from starting under the hardened runtime; this build
  # therefore keeps it on tools/jdk executables only. Inheritance of
  # attacker-controlled DYLD_* is blocked separately: ScriptureArmorApp
  # and scan.mjs scrub every DYLD_* variable before the dashboard or
  # Ghidra is spawned, and PATH is pinned to the bundled JDK bin.
  # Nothing else gets the dyld entitlement. A bundled node binary gets JIT only.
  cat > "$JDK_ENTITLEMENTS" <<'ENTXML'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "https://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>com.apple.security.cs.allow-jit</key><true/>
<key>com.apple.security.cs.allow-unsigned-executable-memory</key><true/>
<key>com.apple.security.cs.disable-library-validation</key><true/>
<key>com.apple.security.cs.allow-dyld-environment-variables</key><true/>
</dict></plist>
ENTXML
  cat > "$NODE_ENTITLEMENTS" <<'ENTXML'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "https://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>com.apple.security.cs.allow-jit</key><true/>
<key>com.apple.security.cs.allow-unsigned-executable-memory</key><true/>
</dict></plist>
ENTXML
  # Never skip. Policy is the repo copy, not the staged bundle.
  case "${SCRIPTURE_BUILD_ATTESTATION:-$ATTESTATION}" in
    "$OUT"|"$OUT"/*) echo "release refused: build attestation is inside the app" >&2; exit 1 ;;
  esac
  # Whole .app. A Mach-O ships only when its sha256 is in the external attestation.
  # A symlink, stray Mach-O, ELF, PE, WASM, or unpinned colosseum file is refused.
  if ! node "$ARMOR/build-standalone.mjs" --verify-allowlist "$OUT" --policy "$ARMOR" --attestation "${SCRIPTURE_BUILD_ATTESTATION:-$ATTESTATION}"; then
    echo "release refused: staged bundle carries files outside the allowlist; nothing was signed" >&2
    exit 1
  fi
  MACHO_LIST=$(mktemp "${TMPDIR:-/tmp}/scripture-armor-macho.XXXXXX")
  find "$OUT" -type f > "$MACHO_LIST"
  SIGN_FAILED=0
  SIGN_COUNT=0
  EXEC_COUNT=0
  while IFS= read -r f; do
    if file -b "$f" | grep -q 'Mach-O'; then
      SIGN_COUNT=$((SIGN_COUNT + 1))
      if file -b "$f" | grep -q 'Mach-O.*executable'; then
        EXEC_COUNT=$((EXEC_COUNT + 1))
        case "$f" in
          */tools/jdk/*) set -- --options runtime --entitlements "$JDK_ENTITLEMENTS" ;;
          */node) set -- --options runtime --entitlements "$NODE_ENTITLEMENTS" ;;
          *) set -- --options runtime ;;
        esac
      else
        set --
      fi
      if ! codesign --force --timestamp "$@" --sign "$SCRIPTURE_SIGN_IDENTITY" "$f"; then
        printf 'signing failed: %s\n' "$f" >&2
        SIGN_FAILED=1
      fi
    fi
  done < "$MACHO_LIST"
  [ "$SIGN_FAILED" = "0" ] || { echo "release refused: a nested binary failed release signing" >&2; exit 1; }
  echo "release signed nested binaries: $SIGN_COUNT (executables with hardened runtime: $EXEC_COUNT)"
  # codesign changes the bytes of every nested Mach-O. Refresh the payload
  # integrity manifest after that mutation so first launch verifies the exact
  # signed binaries that ship, not their pre-signing inputs.
  node "$ARMOR/build-standalone.mjs" --refresh-manifest "$RESOURCES/armor" --baseline "${SCRIPTURE_BUILD_ATTESTATION:-$ATTESTATION}"
  codesign --force --timestamp --options runtime --sign "$SCRIPTURE_SIGN_IDENTITY" "$OUT"
  if ! codesign --verify --deep --strict --verbose=4 "$OUT"; then
    printf 'release refused: strict signature verification failed for %s\n' "$OUT" >&2
    exit 1
  fi
  # Notary audit (the anti-round-3 gate): re-walk every Mach-O in the
  # finished bundle and check it against ALL of Apple's rules at once —
  # Developer ID authority, a secure timestamp, and the hardened runtime
  # on executables. Rounds 1 and 2 each fixed only the class the previous
  # log showed and discovered the next class at Apple's door; this audit
  # makes the build refuse to seal while any class remains, and names
  # the offenders. (Archive-sealed binaries cannot be audited from the
  # filesystem — the JDK's jmods are stripped in build-standalone for
  # exactly that reason.)
  AUDIT_FAILED=0
  AUDIT_COUNT=0
  while IFS= read -r f; do
    if file -b "$f" | grep -q 'Mach-O'; then
      AUDIT_COUNT=$((AUDIT_COUNT + 1))
      if ! INFO=$(codesign -dv --verbose=4 "$f" 2>&1); then
        printf 'audit: cannot read signature for %s\n%s\n' "$f" "$INFO" >&2
        AUDIT_FAILED=$((AUDIT_FAILED + 1))
        continue
      fi
      case "$INFO" in
        *"Authority=Developer ID Application"*) ;;
        *) echo "audit: no Developer ID authority: $f" >&2; AUDIT_FAILED=$((AUDIT_FAILED + 1)) ;;
      esac
      case "$INFO" in
        *"Timestamp="*) ;;
        *) echo "audit: no secure timestamp: $f" >&2; AUDIT_FAILED=$((AUDIT_FAILED + 1)) ;;
      esac
      if file -b "$f" | grep -q 'Mach-O.*executable'; then
        case "$INFO" in
          *"(runtime)"*) ;;
          *) echo "audit: executable without hardened runtime: $f" >&2; AUDIT_FAILED=$((AUDIT_FAILED + 1)) ;;
        esac
      fi
    fi
  done < "$MACHO_LIST"
  rm -f "$MACHO_LIST" "$JDK_ENTITLEMENTS" "$NODE_ENTITLEMENTS"
  [ "$AUDIT_COUNT" = "$SIGN_COUNT" ] || { echo "release refused: audit walked $AUDIT_COUNT Mach-O files, signing walked $SIGN_COUNT" >&2; exit 1; }
  [ "$AUDIT_FAILED" = "0" ] || { echo "release refused: $AUDIT_FAILED notary-rule failures in the finished bundle (named above)" >&2; exit 1; }
  echo "notary audit clean: $AUDIT_COUNT binaries carry Developer ID + timestamp; executables carry the hardened runtime"
else
  # Same gate as the signed lane, on the exact files just built.
  node "$ARMOR/build-standalone.mjs" --verify-allowlist "$OUT" --policy "$ARMOR" --attestation "$USED_ATTESTATION"
  codesign --force --deep --sign - "$OUT"
  codesign --verify --deep --strict --verbose=2 "$OUT"
  # The placeholder signature changed the app's own executables. Record them again:
  # the owner's Mac checks this app against the record before it puts the real signature on.
  node "$ARMOR/build-standalone.mjs" --record-compiled-macho "$USED_ATTESTATION" --app "$OUT" \
    --macho "Contents/MacOS/Scripture Armor" \
    --macho "Contents/Helpers/ArmorUpdateHelper" \
    --macho "Contents/Helpers/node"
fi
# Signing happens later, on the owner's Mac, and needs this record of the exact files built here.
if [ -n "${SCRIPTURE_ATTESTATION_OUT:-}" ]; then cp "$USED_ATTESTATION" "$SCRIPTURE_ATTESTATION_OUT"; fi
echo "built native pane: $OUT"
