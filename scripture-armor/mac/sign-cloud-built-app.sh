#!/bin/sh
set -eu

APP=${1:?usage: sign-cloud-built-app.sh /path/to/Scripture\ Armor.app}
IDENTITY=${SCRIPTURE_SIGN_IDENTITY:?Set SCRIPTURE_SIGN_IDENTITY to the approved Developer ID Application identity}
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ARMOR=$(CDPATH= cd -- "$HERE/.." && pwd)

test -d "$APP/Contents/Resources/armor" || { echo "release refused: Armor payload missing: $APP" >&2; exit 1; }
test -s "$APP/Contents/Info.plist" || { echo "release refused: Info.plist missing: $APP" >&2; exit 1; }
test -s "$APP/Contents/Resources/armor/BUNDLE.json" || { echo "release refused: BUNDLE.json missing: $APP" >&2; exit 1; }
case "$IDENTITY" in
  'Developer ID Application:'*) ;;
  *) echo "release refused: approved Developer ID Application identity required" >&2; exit 1 ;;
esac

ENTITLEMENTS=$(mktemp "${TMPDIR:-/tmp}/scripture-armor-cloud-entitlements.XXXXXX")
MACHO_LIST=$(mktemp "${TMPDIR:-/tmp}/scripture-armor-cloud-macho.XXXXXX")
trap 'rm -f "$ENTITLEMENTS" "$MACHO_LIST"' EXIT HUP INT TERM
cat > "$ENTITLEMENTS" <<'ENTXML'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "https://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>com.apple.security.cs.allow-jit</key><true/>
<key>com.apple.security.cs.allow-unsigned-executable-memory</key><true/>
<key>com.apple.security.cs.disable-library-validation</key><true/>
<key>com.apple.security.cs.allow-dyld-environment-variables</key><true/>
</dict></plist>
ENTXML

find "$APP" -type f > "$MACHO_LIST"
SIGNED=0
EXECUTABLES=0
# Sentinel must-fix: never sign a staged arsenal file outside the bundle allowlist / exclude manifest.
if [ -d "$APP/Contents/Resources/armor/tools/colosseum" ] && ! node "$ARMOR/build-standalone.mjs" --verify-allowlist "$APP/Contents/Resources/armor"; then
  echo "release refused: staged bundle carries files outside the allowlist; nothing was signed" >&2
  exit 1
fi
while IFS= read -r file_path; do
  if file -b "$file_path" | grep -q 'Mach-O'; then
    SIGNED=$((SIGNED + 1))
    if file -b "$file_path" | grep -q 'Mach-O.*executable'; then
      EXECUTABLES=$((EXECUTABLES + 1))
      codesign --force --timestamp --options runtime --entitlements "$ENTITLEMENTS" --sign "$IDENTITY" "$file_path"
    else
      codesign --force --timestamp --sign "$IDENTITY" "$file_path"
    fi
  fi
done < "$MACHO_LIST"

node "$ARMOR/build-standalone.mjs" --refresh-manifest "$APP/Contents/Resources/armor"
codesign --force --timestamp --options runtime --sign "$IDENTITY" "$APP"
codesign --verify --deep --strict --verbose=2 "$APP"

AUDITED=0
while IFS= read -r file_path; do
  if file -b "$file_path" | grep -q 'Mach-O'; then
    AUDITED=$((AUDITED + 1))
    INFO=$(codesign -dv --verbose=4 "$file_path" 2>&1)
    case "$INFO" in *'Authority=Developer ID Application'*) ;; *) echo "release refused: Developer ID missing: $file_path" >&2; exit 1;; esac
    case "$INFO" in *'Timestamp='*) ;; *) echo "release refused: secure timestamp missing: $file_path" >&2; exit 1;; esac
    if file -b "$file_path" | grep -q 'Mach-O.*executable'; then
      case "$INFO" in *'(runtime)'*) ;; *) echo "release refused: hardened runtime missing: $file_path" >&2; exit 1;; esac
    fi
  fi
done < "$MACHO_LIST"
test "$AUDITED" = "$SIGNED" || { echo "release refused: signed $SIGNED but audited $AUDITED Mach-O files" >&2; exit 1; }
echo "signed cloud app: $SIGNED Mach-O files ($EXECUTABLES executables with hardened runtime)"
