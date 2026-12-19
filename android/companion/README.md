# Scripture Armor Android companion

Installable Pixel companion for Scripture Armor. The phone keeps a separate live HTTPS session to each paired Mac on the local LAN or the private Headscale/Tailscale mesh (for example a Mac Studio and a MacBook Pro at the same time), shows connection health side by side, and can target either Mac or both. Pairing works over Wi-Fi or cellular/eSIM when the Mac is reachable on RFC1918 LAN or `100.64.0.0/10`.

## Pairing

Each Mac companion (`lib/phone-companion.mjs`) serves:

- HTTP setup on port `3090`: Ronin Local CA (`/ronin-ca.pem`, `/ronin-ca.cer`, `/ronin-ca.mobileconfig`)
- HTTPS app on port `3091`: QR token pairing (`/?pair=`), six-digit `/pair-code`, `/family`, `/field/upload`, `/arsenal/boxed`, `/arsenal/run`

The app allows private RFC1918 LAN, loopback/link-local, `.local` names, and the private Headscale/Tailscale mesh (`100.64.0.0/10`, Tailscale IPv6 ULA `fd7a:115c:a1e0::/48`, and `.ts.net` MagicDNS). Arbitrary public IPs and public internet hostnames are refused.

## Human gate

Boxed analyzers run only after the owner checks the manual-intake confirmation on the phone. The request then carries `arsenalConfirm: RUN_ARSENAL_PASS`, `humanIntake: manual`, and `intakeSource: mobile-manual`. Intake and injection also carry Now routing metadata: `source: ronin-os-android-companion`, `transport: lan|headscale-mesh`, `studioStack`, optional `orosoluCrmRef` / `homeNode` / `localStack`, and `deferred: false` so `ronin-crm` stays deferred. Each targeted Mac runs locally; a Mac never opens external egress to drive another Mac.

## Build

```bash
cd android/companion
scripts/build-apk.sh
```

The debug APK is `app/build/outputs/apk/debug/app-debug.apk` and can be sideloaded on a Pixel.
