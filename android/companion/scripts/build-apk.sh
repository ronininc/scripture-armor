#!/usr/bin/env bash
# Reproducible debug APK build for the Scripture Armor Android companion.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

if [[ -z "${ANDROID_HOME:-}" && -z "${ANDROID_SDK_ROOT:-}" ]]; then
  if [[ -d /opt/android-sdk ]]; then
    export ANDROID_HOME=/opt/android-sdk
  elif [[ -d "$HOME/Android/Sdk" ]]; then
    export ANDROID_HOME="$HOME/Android/Sdk"
  fi
fi
export ANDROID_SDK_ROOT="${ANDROID_SDK_ROOT:-$ANDROID_HOME}"
if [[ -z "${ANDROID_HOME:-}" ]]; then
  echo "ANDROID_HOME is not set and no SDK was found" >&2
  exit 1
fi

if [[ -x ./gradlew ]]; then
  ./gradlew --no-daemon :app:assembleDebug :app:testDebugUnitTest
else
  gradle --no-daemon :app:assembleDebug :app:testDebugUnitTest
fi

APK="$ROOT/app/build/outputs/apk/debug/app-debug.apk"
if [[ ! -f "$APK" ]]; then
  echo "APK was not produced at $APK" >&2
  exit 1
fi
echo "Built $APK"
ls -l "$APK"
sha256sum "$APK"
