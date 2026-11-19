#!/bin/sh
# Build proof only: compiles the app for the iOS Simulator (UNSIGNED). It never signs for a device, never archives,
# never uploads. Release to TestFlight is the owner's signing sitting (see README).
set -eu
SIM=$(xcrun --sdk iphonesimulator --show-sdk-path)
swiftc -sdk "$SIM" -target arm64-apple-ios26.0-simulator -strict-concurrency=minimal -o /tmp/ScriptureArmorMobile.bin \
  Theme.swift Protection.swift ToolRoster.swift TestEngine.swift Voice.swift ContentView.swift ScriptureArmorMobileApp.swift
echo "compiled OK -> /tmp/ScriptureArmorMobile.bin"
