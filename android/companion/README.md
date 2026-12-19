# Scripture Armor Android companion

Installable Pixel companion for Scripture Armor. The phone keeps a separate live HTTPS session to each paired Mac on the local Wi-Fi (for example a Mac Studio and a MacBook Pro at the same time), shows connection health side by side, and can target either Mac or both.

## Pairing

Each Mac companion (`lib/phone-companion.mjs`) serves:

- HTTP setup on port `3090`: Ronin Local CA (`/ronin-ca.pem`, `/ronin-ca.cer`, `/ronin-ca.mobileconfig`)
- HTTPS app on port `3091`: QR token pairing (`/?pair=`), six-digit `/pair-code`, `/family`, `/field/upload`, `/arsenal/boxed`, `/arsenal/run`

The app refuses public hosts, Tailscale (`100.64.0.0/10`, `.ts.net`), and any name that is not a LAN IP or `.local`.

## Human gate

Boxed analyzers run only after the owner checks the manual-intake confirmation on the phone. The request then carries `arsenalConfirm: RUN_ARSENAL_PASS`, `humanIntake: manual`, and `intakeSource: mobile-manual`. Each targeted Mac runs locally; a Mac never opens external egress to drive another Mac.

## Build

```bash
cd android/companion
scripts/build-apk.sh
```

The debug APK is `app/build/outputs/apk/debug/app-debug.apk` and can be sideloaded on a Pixel.
