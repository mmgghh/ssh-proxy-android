# Stable release gate

The GitHub previews are for evaluation. This checklist covers what to verify before removing the preview label.

## Functionality and fail-closed routing

- Run `tests/run-jvm.sh`, verify the signed APK with `tests/verify-apk.sh`, and run the disposable Android emulator VPN suite with a **working direct-network baseline**. The emulator test must prove covered apps cannot use the reachable direct endpoint during a real SSH interruption, that explicit Direct apps retain normal routing, that exclusions advance to the next matching profile (or block), and that Disconnect releases VPN routing.
- Exercise the profile dashboard: first-time route choice, remembered routing, rename, a missing include-list app, canceled consent, migration from the preceding preview, and readable controls at a narrow width and enlarged font.
- Verify notification denied/dismissed, home/screen off, reconnect after a Wi-Fi/cellular handoff, the system's VPN revocation, another VPN taking over, and explicit Stop. Screen-off operation is not a promise of restart after force-stop or reboot.
- Use the minimum supported Android version (API 28) and a current Android device, including a representative Samsung phone, before calling the build stable. A simulator can validate routing behavior but cannot measure physical-phone battery savings.

## Signing and distribution

- Decide whether to retain or migrate away from the preview signing certificate before a long-lived stable channel. Keep an owner-controlled release key and backup outside GitHub and shared CI.
- A different key ordinarily requires a reinstall. Retain original SSH keys separately, export the connection profiles, and verify host fingerprints after reinstall. An export alone does not back up keys or trust. If using [Android signing lineage](https://developer.android.com/tools/apksigner), test the exact in-place upgrade across supported API levels before promising migration.
- Verify the signed APK as a clean install and as an update on each supported signing path. Include both the APK checksum and certificate fingerprint, and verify the actual uploaded bytes.

References: [Android VPN service and routing](https://developer.android.com/develop/connectivity/vpn) · [Android Views accessibility](https://developer.android.com/guide/topics/ui/accessibility/views/apps-views) · [Android native-library alignment](https://developer.android.com/guide/practices/page-sizes) · [Store readiness](DISTRIBUTION.md).
