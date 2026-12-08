# Secure control continuation (supersedes earlier scaffold blocker details)
2026-11-16. Not deployed, installed, signed or activated.

Implemented:
- Reference policy issuer module uses server-supplied authorization for existing scripture-armor subscription and enrolled device, server-allocated revisions, Ed25519 signed exact payload bytes, bounded output, and no client paid/expiry overrides. No HTTP endpoint or production signing key exists. 5/5 issuer tests pass.
- Swift store pins a no-follow directory descriptor, validates ownership/modes, rejects symlink/hardlink/nonregular/oversized files, reads and writes with openat, and atomically persists fsynced files with renameat under a lock. Replacement requires signature verification and strictly higher revision. Missing prior state refuses replacement rather than resetting the counter. Tests use a disposable user-owned directory with explicit test UID; production defaults to root ownership. No permission changes to any existing directory.
- Expired subscription does NOT erase existing verified protective policy. New policy acceptance requires current subscription. Renewal after expiry is tested. This avoids billing outages silently opening traffic or removing protection.
- Typed XPC control interface exposes only signed policy replacement, not shell commands or arbitrary paths. Native connection must match installed user plus Apple-anchored Team ID and bundle identifier via setCodeSigningRequirement. No listener/daemon launched. Service reports persisted-not-yet-activated, not active protection.
- Native app identity resolver uses OS-supplied sourceAppAuditToken, SecCodeCopyGuestWithAttributes, validity check and signing identity TeamID:identifier. No PID-only identity race or caller-supplied app-name trust. Unknown identity with app-specific rules drops instead of bypassing denies. Live identity behavior still needs signed fixtures.
- Provider now loads the protected policy store, removing the original minimumRevision=0 startup configuration shortcut. Provisioning directory/key/device binding remain nil and startup fails closed. These must be packaged/provisioned legitimately, not filled with test keys.

Evidence: all native sources typecheck against installed SDK; 21/21 native pure policy/persistence/control checks pass (11 original + 10 new), 25/25 Node policy/gate/issuer tests pass. Native test interpreter uses ephemeral keys only. Existing source, OS settings and installed app untouched.

Still blocked / not claimed:
1. Production issuer integration, atomic durable server counter, account/device enrollment and key management are dependency contracts, not deployed services.
2. Secure initial store bootstrap/installer, root-controller lifecycle, App Group/data-provider sandbox read access and real protected storage have not been packaged or exercised. Current store protects against unprivileged mutation when deployed correctly; it does not claim resistance to an admin/root attacker replacing its files.
3. Signed XPC peer fixtures, bidirectional client authentication, throttling, provider reload/atomic activation acknowledgments, re-evaluation of existing flows and crash recovery remain needed. Current service persistence is not live provider activation.
4. App identity resolver was typechecked and invalid-token tested only. Developer ID code requirements must be validated with actual release signatures and helper processes. No real keychain or device identity accessed.
5. Whole-device packet/raw/UDP/QUIC/VPN coverage, native user opt-in UI, OS approval and signed release remain unverified. No traffic was intercepted in these tests.

No declaration that Scripture Armor is done; this materially advances its isolated implementation.
