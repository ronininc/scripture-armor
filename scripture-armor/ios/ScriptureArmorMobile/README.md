# Scripture Armor — mobile (native iOS)

One product: the Scripture Armor app, on the phone. Same shell, same test, adapted to the small screen. Native
SwiftUI; distributed to **TestFlight under the owner's Apple Developer Program** (not the App Store). This folder is
**source only** — unsigned, never uploaded. Signing + TestFlight is the owner's sitting.

## What it is
- **Shell:** the menu collapses — tap the ☰ to open, tap an item to go there, scroll the page. Logo + "by Ronin Inc"
  at the top of the menu. App colours by default; **green-on-black** is a named theme.
- **Dashboard:** threat-surface map (findings by class, load bars), live progress (the full roster, per-tool bars),
  completed tests, and a live terminal that follows the tail.
- **The test (RUN → setup):** nothing auto-starts. Choose a target (paste a link, point at the paired Mac, or test
  this device), then Start. The **full roster** runs in sequence (ToolRoster.swift), Jev subsets inside each tool,
  no tool is dropped.
- **Voice:** the phone's **built-in** Speech framework — no model/LLM bundled.
- **Protection (install is the switch):** on first launch the app initializes protection automatically and keeps it
  live — no toggle. Same standard as the desktop vault: **hybrid post-quantum — ML-KEM-768 + X25519, ML-DSA-65 +
  Ed25519, ChaCha20-Poly1305** via Apple CryptoKit (iOS 26+). Stored data is sealed; an activation receipt is signed
  with ML-DSA-65. (Protection.swift.)

## What runs where (honest)
- **Native on the phone:** HTTP security-header inspection and TLS-surface checks the app performs itself (URLSession).
- **Routed to the paired Mac** over the local link: the Linux toolkit (nuclei, nmap, httpx, …) — iOS cannot run those
  binaries in-process; the phone drives the Mac's governed lane and streams results back.
- **Entitlement wall (stated, not hidden):** packet-level work (raw sockets / port scanning / DNS interception) gates
  on the **Network Extension** entitlement. This build does **not** request it; the app says so at runtime. Add it
  only after Apple grants it to the owner's program and the owner signs.

## DNS
The DNS piece is delivered by the configuration profile (`../../phone-profile.mjs`), not by this app — the profile is
the plumbing for DNS only (user-accepted on an unsupervised phone; it cannot be silently forced).

## Build proof (what was verified here)
`./build-sim.sh` compiles the whole app for the iOS Simulator, **unsigned** (verified: a 1.1 MB arm64 simulator
binary links against SwiftUI/CryptoKit/Speech). Nothing was signed, archived, or uploaded.

## To ship (the owner's signing sitting)
1. Open Xcode → New → App (iOS), name it Scripture Armor, bundle id `org.ronininc.scripture-armor.mobile`.
2. Add the seven `*.swift` files, `Info.plist` keys, and `ScriptureArmorMobile.entitlements`; set deployment target iOS 26.
3. Set the Team to the owner's (team `W9DZM3W6QC`) and let Xcode manage signing.
4. Product → Archive → Distribute → **App Store Connect → TestFlight**. (This is the owner's call, done when the build
   is done — not before.)

## Receipt discipline
Findings stand on raw output. Fallback is labeled fallback. The keychain hold is labeled a hold. Phone coverage is
claimed only where a receipt exists: the profile present on the phone, a lookup from the phone resolving through the
applied DNS, and the app present and opening locally on the device. None of those on-device receipts are produced
here — they need the physical phone and the owner's tap.
