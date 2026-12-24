# Scripture Armor Android companion

Installable Pixel companion for Scripture Armor. The phone keeps a separate live HTTPS session to each paired Mac on the local LAN or the private Headscale/Tailscale mesh (for example a Mac Studio and a MacBook Pro at the same time), shows connection health side by side, and can target either Mac or both. Pairing works over Wi-Fi or cellular/eSIM when the Mac is reachable on RFC1918 LAN or `100.64.0.0/10`.

## Check files on the phone

**CHECK FILES** looks for security flaws in files you pick on the phone. No Mac is needed.

- **Stream the tools from** the repo (this GitHub repository) or a paired Mac. The two are interchangeable: both serve the same file, `scripture-armor/mobile/mobile-tools.js`. If one cannot be reached, the app uses the other and tells you.
- The app pins one repository version, checks the tools against their list (SHA-256), and keeps them in memory only. Nothing is installed. The list comes from the same place as the tools, so the check catches damage and mix-ups; it is not a signature.
- **The sealed engine.** The tools run in Android's `JavaScriptSandbox`: a bare JavaScript engine in its own isolated process, with no internet, no files, and no view of the app. It is thrown away after each check. It is not a full virtual machine, which Android does not offer to ordinary apps. It needs a current Android System WebView.
- 271 of the 274 tools run on the phone, and a test holds them to exactly the Mac's answers on the same files. Ghidra, the sandbox execution pass and format inspection (archives and documents) stay on the Mac.
- Up to 50 files and 8 MB at a time. The files stay on the phone. The report leaves it only if you share it.

After changing any reading tool, rebuild the pack and commit it: `node android/companion/tools/build-mobile-tools.mjs`. CI refuses a stale one.

## Pairing

Each Mac companion (`lib/phone-companion.mjs`) serves:

- HTTP setup on port `3090`: Ronin Local CA (`/ronin-ca.pem`, `/ronin-ca.cer`, `/ronin-ca.mobileconfig`)
- HTTPS app on port `3091`: QR token pairing (`/?pair=`), six-digit `/pair-code`, `/family`, `/field/upload`, `/arsenal/boxed`, `/arsenal/run`

The app allows private RFC1918 LAN, loopback/link-local, `.local` names, and the private Headscale/Tailscale mesh (`100.64.0.0/10`, Tailscale IPv6 ULA `fd7a:115c:a1e0::/48`, and `.ts.net` MagicDNS). Other public addresses are refused. The one exception is streaming tools from the repo, which downloads from `api.github.com` and `raw.githubusercontent.com` only.

## Human gate

Boxed analyzers run only after the owner checks the manual-intake confirmation on the phone. The request then carries `arsenalConfirm: RUN_ARSENAL_PASS`, `humanIntake: manual`, and `intakeSource: mobile-manual`. Intake and injection also carry Now routing metadata: `source: ronin-os-android-companion`, `transport: lan|headscale-mesh`, `studioStack`, optional `orosoluCrmRef` / `homeNode` / `localStack`, and `deferred: false` so `ronin-crm` stays deferred. Each targeted Mac runs locally; a Mac never opens external egress to drive another Mac.

## Build

```bash
cd android/companion
scripts/build-apk.sh
```

The debug APK is `app/build/outputs/apk/debug/app-debug.apk` and can be sideloaded on a Pixel.
