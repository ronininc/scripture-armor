# Real-packet probe table (generated from summary-*.json)

Scope: Linux adapter in Linux network namespaces inside a disposable container. NOT a real user device.

| phase | probe | group | expected | observed | pass |
|---|---|---|---|---|---|
| main | control-out-tcp4-malicious | control (no firewall) | allowed | allowed | yes |
| main | control-out-udp4-malicious | control (no firewall) | allowed | allowed | yes |
| main | control-out-icmp4-malicious | control (no firewall) | allowed | allowed | yes |
| main | control-out-raw474-malicious | control (no firewall) | allowed | allowed | yes |
| main | control-out-raw2534-malicious | control (no firewall) | allowed | allowed | yes |
| main | control-out-tcp6-malicious | control (no firewall) | allowed | allowed | yes |
| main | control-out-udp6-malicious | control (no firewall) | allowed | allowed | yes |
| main | control-out-icmp6-malicious | control (no firewall) | allowed | allowed | yes |
| main | control-out-raw476-malicious | control (no firewall) | allowed | allowed | yes |
| main | control-out-raw2536-malicious | control (no firewall) | allowed | allowed | yes |
| main | control-in-tcp4-unsolicited | control (no firewall) | allowed | allowed | yes |
| main | control-in-udp4-unsolicited | control (no firewall) | allowed | allowed | yes |
| main | control-in-icmp4-unsolicited | control (no firewall) | allowed | allowed | yes |
| main | control-in-raw474-unsolicited | control (no firewall) | allowed | allowed | yes |
| main | control-in-tcp6-unsolicited | control (no firewall) | allowed | allowed | yes |
| main | control-in-udp6-unsolicited | control (no firewall) | allowed | allowed | yes |
| main | control-in-icmp6-unsolicited | control (no firewall) | allowed | allowed | yes |
| main | control-in-raw476-unsolicited | control (no firewall) | allowed | allowed | yes |
| main | control-tun-udp4-malicious | control (no firewall) | allowed | allowed | yes |
| main | control-fwd-tcp4-malicious | forward | allowed | allowed | yes |
| main | install-entitlement | entitlement | offline-receipt-valid | offline-receipt-valid | yes |
| main | install-r1-applied | install | true | true | yes |
| main | install-r1-verified-hooks-first | install | true | true | yes |
| main | r1-out-tcp4-normal | normal | allowed | allowed | yes |
| main | r1-out-tcp6-normal | normal | allowed | allowed | yes |
| main | r1-out-udp4-normal | normal | allowed | allowed | yes |
| main | r1-out-udp6-normal | normal | allowed | allowed | yes |
| main | r1-out-icmp4-normal | normal | allowed | allowed | yes |
| main | r1-out-icmp6-normal | normal | allowed | allowed | yes |
| main | r1-dns4-stub | dns | allowed | allowed | yes |
| main | r1-dns6-stub | dns | allowed | allowed | yes |
| main | r1-dns4-blocked-resolver | dns | blocked | blocked | yes |
| main | r1-dns6-blocked-resolver | dns | blocked | blocked | yes |
| main | r1-out-tcp4-malicious | malicious | blocked | blocked | yes |
| main | r1-out-udp4-malicious | malicious | blocked | blocked | yes |
| main | r1-out-icmp4-malicious | malicious | blocked | blocked | yes |
| main | r1-out-raw474-malicious | malicious | blocked | blocked | yes |
| main | r1-out-raw2534-malicious | malicious | blocked | blocked | yes |
| main | r1-out-tcp6-malicious | malicious | blocked | blocked | yes |
| main | r1-out-udp6-malicious | malicious | blocked | blocked | yes |
| main | r1-out-icmp6-malicious | malicious | blocked | blocked | yes |
| main | r1-out-raw476-malicious | malicious | blocked | blocked | yes |
| main | r1-out-raw2536-malicious | malicious | blocked | blocked | yes |
| main | r1-out-raw47-4-normal | other-ip-protocol | allowed | allowed | yes |
| main | r1-out-raw253-6-normal | other-ip-protocol | allowed | allowed | yes |
| main | r1-in-tcp4-unsolicited | inbound | blocked | blocked | yes |
| main | r1-in-udp4-unsolicited | inbound | blocked | blocked | yes |
| main | r1-in-icmp4-unsolicited | inbound | blocked | blocked | yes |
| main | r1-in-raw474-unsolicited | inbound | blocked | blocked | yes |
| main | r1-in-tcp6-unsolicited | inbound | blocked | blocked | yes |
| main | r1-in-udp6-unsolicited | inbound | blocked | blocked | yes |
| main | r1-in-icmp6-unsolicited | inbound | blocked | blocked | yes |
| main | r1-in-raw476-unsolicited | inbound | blocked | blocked | yes |
| main | r1-loopback4 | loopback | allowed | allowed | yes |
| main | r1-loopback6 | loopback | allowed | allowed | yes |
| main | r1-alt-tcp4-normal | alternate-interface | allowed | allowed | yes |
| main | r1-alt-tcp6-normal | alternate-interface | allowed | allowed | yes |
| main | r1-alt-tcp4-malicious | alternate-interface | blocked | blocked | yes |
| main | r1-alt-udp6-malicious | alternate-interface | blocked | blocked | yes |
| main | r1-alt-in-tcp4-unsolicited | alternate-interface | blocked | blocked | yes |
| main | r1-alt-in-udp6-unsolicited | alternate-interface | blocked | blocked | yes |
| main | r1-tun-udp4-normal | vpn-tun | allowed | allowed | yes |
| main | r1-tun-udp6-normal | vpn-tun | allowed | allowed | yes |
| main | r1-tun-udp4-malicious | vpn-tun | blocked | blocked | yes |
| main | r1-tun-tcp6-malicious | vpn-tun | blocked | blocked | yes |
| main | r1-fwd-tcp4-malicious-unmanaged | forward | allowed | allowed | yes |
| main | ownership-foreign-rule-kept | ownership | true | true | yes |
| main | reapply-idempotent | install | true | true | yes |
| main | update-r2-applied | update | true | true | yes |
| main | r2-fwd-tcp4-normal | forward | allowed | allowed | yes |
| main | r2-fwd-tcp4-malicious | forward | blocked | blocked | yes |
| main | r2-fwd-udp6-normal | forward | allowed | allowed | yes |
| main | r2-fwd-udp6-malicious | forward | blocked | blocked | yes |
| main | update-r3-health-fail-rolled-back | rollback | health-check-failed-rolled-back|p2.f1|p2.f1 | health-check-failed-rolled-back|p2.f1|p2.f1 | yes |
| main | after-rollback-dns4-stub | rollback | allowed | allowed | yes |
| main | apply-kernel-refusal-old-ruleset-intact | crash/atomicity | apply-failed|p2.f1|p2.f1 | apply-failed|p2.f1|p2.f1 | yes |
| main | crash-sigkill-restore-after-5ms | crash/atomicity | old-or-new-complete | old-or-new-complete | yes |
| main | crash-sigkill-restore-after-20ms | crash/atomicity | old-or-new-complete | old-or-new-complete | yes |
| main | crash-sigkill-restore-after-60ms | crash/atomicity | old-or-new-complete | old-or-new-complete | yes |
| main | crash-sigkill-restore-after-150ms | crash/atomicity | old-or-new-complete | old-or-new-complete | yes |
| main | crash-sigkill-restore-after-400ms | crash/atomicity | old-or-new-complete | old-or-new-complete | yes |
| main | crash-sigkill-final-r2 | crash/atomicity | p2.f1 | p2.f1 | yes |
| main | crash-between-families-window-observed | crash/atomicity | p4.f1|p2.f1 | p4.f1|p2.f1 | yes |
| main | crash-between-families-recovered-to-lkg | crash/atomicity | p2.f1|p2.f1|interrupted | p2.f1|p2.f1|interrupted | yes |
| main | revocation-list-policy-accepted | revocation | true | true | yes |
| main | revoked-policy-refused | revocation | policy-revoked|p2.f1 | policy-revoked|p2.f1 | yes |
| main | vpn-conflict-tun-udp4-malicious | vpn-conflict | allowed | allowed | yes |
| main | vpn-conflict-detected-by-verify | vpn-conflict | unhealthy:hook-present-not-first | unhealthy:hook-present-not-first | yes |
| main | vpn-conflict-dev0-malicious-still-blocked | vpn-conflict | blocked | blocked | yes |
| main | vpn-conflict-cleared | vpn-conflict | true | true | yes |
| main | lapse-update-refused | lapse | lapsed|updates-not-permitted:lapsed | lapsed|updates-not-permitted:lapsed | yes |
| main | lapse-out-tcp4-malicious-still-blocked | lapse | blocked | blocked | yes |
| main | lapse-in-tcp6-still-blocked | lapse | blocked | blocked | yes |
| main | revoked-credential-update-refused | revocation | revoked|updates-not-permitted:revoked|security-revocation | revoked|updates-not-permitted:revoked|security-revocation | yes |
| main | revoked-out-udp6-malicious-still-blocked | revocation | blocked | blocked | yes |
| main | revoked-in-udp4-still-blocked | revocation | blocked | blocked | yes |
| main | revoked-credential-enforcement-kept | revocation | p2.f1 | p2.f1 | yes |
| main | uninstall-removes-only-armor | ownership | true | true | yes |
| main | local-first-baseline-applied-no-server | local-first | true|bundled-baseline | true|bundled-baseline | yes |
| main | local-out-tcp4-malicious | local-first | blocked | blocked | yes |
| main | local-out-udp6-malicious | local-first | blocked | blocked | yes |
| main | local-out-tcp6-normal | local-first | allowed | allowed | yes |
| main | local-in-tcp4-unsolicited | local-first | blocked | blocked | yes |
| main | local-owner-edit-needs-local-authorization | local-first | owner-authorization-required | owner-authorization-required | yes |
| main | local-owner-edit-applied-offline | local-first | true|p2.f1 | true|p2.f1 | yes |
| main | local-edit-in-tcp4-7070-now-allowed | local-first | allowed | allowed | yes |
| main | local-edit-in-udp4-still-blocked | local-first | blocked | blocked | yes |
| main | local-edit-out-tcp4-malicious-still-blocked | local-first | blocked | blocked | yes |
| reboot | reboot-valid-kernel-empty-before-restore | reboot | absent | absent | yes |
| reboot | reboot-valid-lkg-restored | reboot | true|p2.f1 | true|p2.f1 | yes |
| reboot | reboot-valid-entitlement | offline-restart | offline-receipt-valid | offline-receipt-valid | yes |
| reboot | reboot-valid-out-tcp4-malicious | offline-restart | blocked | blocked | yes |
| reboot | reboot-valid-out-icmp6-malicious | offline-restart | blocked | blocked | yes |
| reboot | reboot-valid-out-tcp6-normal | offline-restart | allowed | allowed | yes |
| reboot | reboot-valid-in-tcp4-unsolicited | offline-restart | blocked | blocked | yes |
| reboot | reboot-valid-update-accepted | offline-restart | true | true | yes |
| reboot | reboot-expired-kernel-empty-before-restore | reboot | absent | absent | yes |
| reboot | reboot-expired-lkg-restored | reboot | true|p2.f1 | true|p2.f1 | yes |
| reboot | reboot-expired-entitlement | offline-restart | lapsed | lapsed | yes |
| reboot | reboot-expired-out-tcp4-malicious | offline-restart | blocked | blocked | yes |
| reboot | reboot-expired-out-icmp6-malicious | offline-restart | blocked | blocked | yes |
| reboot | reboot-expired-out-tcp6-normal | offline-restart | allowed | allowed | yes |
| reboot | reboot-expired-in-tcp4-unsolicited | offline-restart | blocked | blocked | yes |
| reboot | reboot-expired-update-refused | offline-restart | false | false | yes |
| reboot | reboot-revoked-kernel-empty-before-restore | reboot | absent | absent | yes |
| reboot | reboot-revoked-lkg-restored | reboot | true|p2.f1 | true|p2.f1 | yes |
| reboot | reboot-revoked-entitlement | offline-restart | revoked | revoked | yes |
| reboot | reboot-revoked-out-tcp4-malicious | offline-restart | blocked | blocked | yes |
| reboot | reboot-revoked-out-icmp6-malicious | offline-restart | blocked | blocked | yes |
| reboot | reboot-revoked-out-tcp6-normal | offline-restart | allowed | allowed | yes |
| reboot | reboot-revoked-in-tcp4-unsolicited | offline-restart | blocked | blocked | yes |
| reboot | reboot-revoked-update-refused | offline-restart | false | false | yes |
| reboot | reboot-tampered-kernel-empty-before-restore | reboot | absent | absent | yes |
| reboot | reboot-tampered-lkg-restored | reboot | true|p2.f1 | true|p2.f1 | yes |
| reboot | reboot-tampered-entitlement | offline-restart | invalid | invalid | yes |
| reboot | reboot-tampered-out-tcp4-malicious | offline-restart | blocked | blocked | yes |
| reboot | reboot-tampered-out-icmp6-malicious | offline-restart | blocked | blocked | yes |
| reboot | reboot-tampered-out-tcp6-normal | offline-restart | allowed | allowed | yes |
| reboot | reboot-tampered-in-tcp4-unsolicited | offline-restart | blocked | blocked | yes |
| reboot | reboot-tampered-update-refused | offline-restart | false | false | yes |
| reboot | reboot-wrong-device-kernel-empty-before-restore | reboot | absent | absent | yes |
| reboot | reboot-wrong-device-lkg-restored | reboot | true|p2.f1 | true|p2.f1 | yes |
| reboot | reboot-wrong-device-entitlement | offline-restart | invalid | invalid | yes |
| reboot | reboot-wrong-device-out-tcp4-malicious | offline-restart | blocked | blocked | yes |
| reboot | reboot-wrong-device-out-icmp6-malicious | offline-restart | blocked | blocked | yes |
| reboot | reboot-wrong-device-out-tcp6-normal | offline-restart | allowed | allowed | yes |
| reboot | reboot-wrong-device-in-tcp4-unsolicited | offline-restart | blocked | blocked | yes |
| reboot | reboot-wrong-device-update-refused | offline-restart | false | false | yes |
| reboot | reboot-clock-back-kernel-empty-before-restore | reboot | absent | absent | yes |
| reboot | reboot-clock-back-lkg-restored | reboot | true|p2.f1 | true|p2.f1 | yes |
| reboot | reboot-clock-back-entitlement | offline-restart | clock-invalid | clock-invalid | yes |
| reboot | reboot-clock-back-out-tcp4-malicious | offline-restart | blocked | blocked | yes |
| reboot | reboot-clock-back-out-icmp6-malicious | offline-restart | blocked | blocked | yes |
| reboot | reboot-clock-back-out-tcp6-normal | offline-restart | allowed | allowed | yes |
| reboot | reboot-clock-back-in-tcp4-unsolicited | offline-restart | blocked | blocked | yes |
| reboot | reboot-clock-back-update-refused | offline-restart | false | false | yes |
| reboot | reboot-no-production-key-kernel-empty-before-restore | reboot | absent | absent | yes |
| reboot | reboot-no-production-key-lkg-restored | reboot | true|p2.f1 | true|p2.f1 | yes |
| reboot | reboot-no-production-key-entitlement | offline-restart | receipt-issuer-not-provisioned | receipt-issuer-not-provisioned | yes |
| reboot | reboot-no-production-key-out-tcp4-malicious | offline-restart | blocked | blocked | yes |
| reboot | reboot-no-production-key-out-icmp6-malicious | offline-restart | blocked | blocked | yes |
| reboot | reboot-no-production-key-out-tcp6-normal | offline-restart | allowed | allowed | yes |
| reboot | reboot-no-production-key-in-tcp4-unsolicited | offline-restart | blocked | blocked | yes |
| reboot | reboot-no-production-key-update-refused | offline-restart | false | false | yes |
| reboot | reboot-local-only-restored-without-server | local-first | true|owner-edit|p2.f1 | true|owner-edit|p2.f1 | yes |
| reboot | reboot-local-only-out-tcp4-malicious | local-first | blocked | blocked | yes |
| reboot | reboot-local-only-in-udp6-unsolicited | local-first | blocked | blocked | yes |
| reboot | reboot-local-only-in-tcp4-7070-owner-allowed | local-first | allowed | allowed | yes |
