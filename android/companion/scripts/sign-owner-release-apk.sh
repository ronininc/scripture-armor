#!/usr/bin/env bash
# Sign only the exact unsigned release output using the existing owner key.
# No release publication, pairing mutation, or key creation is performed here.
set -euo pipefail
umask 077
export LC_ALL=C
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
fail() { printf '%s\n' "$*" >&2; exit 1; }
[[ $# == 1 && "$1" = /* ]] || fail 'Usage: sign-owner-release-apk.sh /absolute/private/output.apk'
DEST="$1"
[[ "$DEST" == *.apk && -d "$(dirname "$DEST")" && ! -e "$DEST" ]] || fail 'Output must be a new APK in an existing private directory.'
: "${ARMOR_ANDROID_KEYSTORE:?Existing owner keystore required}"
: "${ARMOR_ANDROID_KEY_ALIAS:?Existing owner alias required}"
: "${ARMOR_ANDROID_CERT_SHA256:?Expected existing owner certificate SHA-256 required}"
: "${ARMOR_ANDROID_STORE_PASSWORD:?Owner store password required}"
[[ "$ARMOR_ANDROID_KEYSTORE" = /* && -f "$ARMOR_ANDROID_KEYSTORE" ]] || fail 'Keystore must be an existing absolute file.'
EXPECTED="$(printf '%s' "$ARMOR_ANDROID_CERT_SHA256" | tr -d ':' | tr '[:upper:]' '[:lower:]')"
[[ "$EXPECTED" =~ ^[a-f0-9]{64}$ ]] || fail 'Invalid expected certificate fingerprint.'
SDK="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-}}"
[[ -n "$SDK" ]] || fail 'ANDROID_SDK_ROOT or ANDROID_HOME is required.'
TOOLS="$SDK/build-tools/35.0.0"
for tool in aapt zipalign apksigner; do [[ -x "$TOOLS/$tool" ]] || fail "Missing Android build tool: $tool"; done
SOURCE="$ROOT/app/build/outputs/apk/release/app-release-unsigned.apk"
[[ -f "$SOURCE" ]] || fail 'Build and test the unsigned release APK first.'
BADGING="$("$TOOLS/aapt" dump badging "$SOURCE")"
CODE="$(sed -nE 's/^[[:space:]]*versionCode = ([0-9]+)[[:space:]]*$/\1/p' "$ROOT/app/build.gradle.kts")"
NAME="$(sed -nE 's/^[[:space:]]*versionName = "([^"]+)"[[:space:]]*$/\1/p' "$ROOT/app/build.gradle.kts")"
[[ -n "$CODE" && -n "$NAME" ]] || fail 'Could not read the exact release version.'
[[ "$BADGING" == *"package: name='org.ronininc.scripturearmor.companion' versionCode='$CODE' versionName='$NAME'"* ]] || fail 'Wrong package or version for this source.'
[[ "$BADGING" != *application-debuggable* ]] || fail 'Debuggable APK refused.'
if "$TOOLS/apksigner" verify "$SOURCE" >/dev/null 2>&1; then fail 'Expected an unsigned release APK, not a previously signed installer.'; fi
STAGE="$(mktemp -d "$(dirname "$DEST")/.armor-sign.XXXXXX")"
trap 'rm -rf -- "$STAGE"' EXIT
"$TOOLS/zipalign" -f -P 16 4 "$SOURCE" "$STAGE/aligned.apk"
KEY_ARGS=(); if [[ -n "${ARMOR_ANDROID_KEY_PASSWORD:-}" ]]; then KEY_ARGS=(--key-pass env:ARMOR_ANDROID_KEY_PASSWORD); fi
"$TOOLS/apksigner" sign --ks "$ARMOR_ANDROID_KEYSTORE" --ks-key-alias "$ARMOR_ANDROID_KEY_ALIAS" --ks-pass env:ARMOR_ANDROID_STORE_PASSWORD ${KEY_ARGS[@]+"${KEY_ARGS[@]}"} --out "$STAGE/signed.apk" "$STAGE/aligned.apk"
VERIFIED="$("$TOOLS/apksigner" verify --verbose --print-certs "$STAGE/signed.apk")"
[[ "$VERIFIED" == *'Verified using v2 scheme (APK Signature Scheme v2): true'* || "$VERIFIED" == *'Verified using v3 scheme (APK Signature Scheme v3): true'* ]] || fail 'Modern APK signature missing.'
[[ "$VERIFIED" != *'Android Debug'* ]] || fail 'Debug signing certificate refused.'
[[ "$VERIFIED" == *'Number of signers: 1'* ]] || fail 'Expected exactly one signer.'
ACTUAL="$(printf '%s\n' "$VERIFIED" | sed -n 's/^Signer #1 certificate SHA-256 digest: //p' | tr '[:upper:]' '[:lower:]')"
[[ "$ACTUAL" == "$EXPECTED" ]] || fail 'The APK certificate does not match the pinned owner identity.'
"$TOOLS/zipalign" -c -P 16 4 "$STAGE/signed.apk"
# Hard-link from a sibling directory: atomic, and cannot overwrite an existing file.
ln "$STAGE/signed.apk" "$DEST" || fail 'Output exists or cannot be created.'
shasum -a 256 "$DEST"
printf 'Verified release %s (code %s), certificate %s\n' "$NAME" "$CODE" "$ACTUAL"
