#!/usr/bin/env bash
# Real Android signing tools against a disposable, empty fixture APK only.
# Nothing here is a production key, an app release, or an installed APK.
set -euo pipefail
umask 077
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SDK="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-}}"
[[ -n "$SDK" ]] || { echo 'Android SDK required' >&2; exit 1; }
TOOLS="$SDK/build-tools/35.0.0"
WORK="$(mktemp -d)"
trap 'rm -rf -- "$WORK"' EXIT
mkdir -p "$WORK/scripts" "$WORK/app/build/outputs/apk/release"
cp "$ROOT/scripts/sign-owner-release-apk.sh" "$WORK/scripts/"
cp "$ROOT/app/build.gradle.kts" "$WORK/app/"
SOURCE="$WORK/app/build/outputs/apk/release/app-release-unsigned.apk"
SIGN="$WORK/scripts/sign-owner-release-apk.sh"
CODE="$(sed -nE 's/^[[:space:]]*versionCode = ([0-9]+)[[:space:]]*$/\1/p' "$WORK/app/build.gradle.kts")"
NAME="$(sed -nE 's/^[[:space:]]*versionName = "([^"]+)"[[:space:]]*$/\1/p' "$WORK/app/build.gradle.kts")"
manifest() {
  cat > "$WORK/AndroidManifest.xml" <<MANIFEST
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="org.ronininc.scripturearmor.companion" android:versionCode="$1" android:versionName="$2"><uses-sdk android:minSdkVersion="26" android:targetSdkVersion="35"/><application android:label="Disposable QA Signing Fixture" android:debuggable="$3"/></manifest>
MANIFEST
  "$TOOLS/aapt" package -f -M "$WORK/AndroidManifest.xml" -I "$SDK/platforms/android-35/android.jar" -F "$SOURCE"
}
reject() {
  local label="$1"; shift
  if "$@" >"$WORK/reject.log" 2>&1; then echo "Unexpected success: $label" >&2; exit 1; fi
  printf 'PASS refused %s\n' "$label"
}
# These literals are disposable fixture passwords and keys, not user credentials.
export ARMOR_ANDROID_KEYSTORE="$WORK/fixture.p12" ARMOR_ANDROID_KEY_ALIAS=fixture
export ARMOR_ANDROID_STORE_PASSWORD=qa-fixture-only
unset ARMOR_ANDROID_KEY_PASSWORD
keytool -genkeypair -alias fixture -keyalg RSA -keysize 2048 -validity 2 -dname 'CN=Armor Synthetic QA Fixture' -keystore "$ARMOR_ANDROID_KEYSTORE" -storetype PKCS12 -storepass qa-fixture-only -keypass qa-fixture-only >/dev/null 2>&1
export ARMOR_ANDROID_CERT_SHA256="$(keytool -list -v -alias fixture -keystore "$ARMOR_ANDROID_KEYSTORE" -storepass qa-fixture-only | sed -n 's/^[[:space:]]*SHA256: //p')"
manifest "$CODE" "$NAME" false
reject missing-pin env -u ARMOR_ANDROID_CERT_SHA256 "$SIGN" "$WORK/missing.apk"
GOOD_FINGERPRINT="$ARMOR_ANDROID_CERT_SHA256"
reject wrong-pin env ARMOR_ANDROID_CERT_SHA256=0000000000000000000000000000000000000000000000000000000000000000 "$SIGN" "$WORK/wrong.apk"
[[ ! -e "$WORK/wrong.apk" ]]
"$SIGN" "$WORK/signed.apk"
"$TOOLS/apksigner" verify "$WORK/signed.apk"
[[ -s "$WORK/signed.apk" ]]
printf 'PASS verified correct isolated fixture signer\n'
reject existing-output "$SIGN" "$WORK/signed.apk"
cp "$WORK/signed.apk" "$SOURCE"
reject already-signed "$SIGN" "$WORK/already.apk"
manifest "$CODE" "$NAME" true
reject debuggable-apk "$SIGN" "$WORK/debug.apk"
manifest 1 0.0.1 false
reject stale-version "$SIGN" "$WORK/stale.apk"
# A second disposable keystore with Android Debug DN proves that even a matching
# fingerprint cannot turn a debug signer into an owner release signer.
manifest "$CODE" "$NAME" false
export ARMOR_ANDROID_KEYSTORE="$WORK/debug-fixture.p12"
keytool -genkeypair -alias fixture -keyalg RSA -keysize 2048 -validity 2 -dname 'CN=Android Debug,O=Android,C=US' -keystore "$ARMOR_ANDROID_KEYSTORE" -storetype PKCS12 -storepass qa-fixture-only -keypass qa-fixture-only >/dev/null 2>&1
export ARMOR_ANDROID_CERT_SHA256="$(keytool -list -v -alias fixture -keystore "$ARMOR_ANDROID_KEYSTORE" -storepass qa-fixture-only | sed -n 's/^[[:space:]]*SHA256: //p')"
reject debug-certificate "$SIGN" "$WORK/debug-cert.apk"
[[ ! -e "$WORK/debug-cert.apk" ]]
