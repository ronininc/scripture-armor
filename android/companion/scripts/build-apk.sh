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

GRADLE=./gradlew
[[ -x ./gradlew ]] || GRADLE=gradle
LOG="$(mktemp)"
trap 'rm -f "$LOG"' EXIT
build() { "$GRADLE" --no-daemon :app:assembleDebug :app:testDebugUnitTest 2>&1 | tee "$LOG"; }
until build; do
  # A source can answer at first and refuse a file later. Only then try again, with the next source.
  used="$(sed -n 's/^Libraries from //p' "$LOG" | head -n 1)"
  grep -qE "status code (429|5[0-9][0-9])|Could not (GET|HEAD|download)|MavenArtifactFetcher" "$LOG" && [[ -n "$used" && " ${RONIN_MAVEN:-} " != *" skip:$used "* ]] || exit 1
  echo "$used stopped sending files. Trying the next source." >&2
  export RONIN_MAVEN="${RONIN_MAVEN:-} skip:$used"
done

APK="$ROOT/app/build/outputs/apk/debug/app-debug.apk"
if [[ ! -f "$APK" ]]; then
  echo "APK was not produced at $APK" >&2
  exit 1
fi
echo "Built $APK"
ls -l "$APK"
sha256sum "$APK"
