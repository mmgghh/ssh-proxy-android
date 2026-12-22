# Interface design and validation plan

## Goals
Make the native Android app useful on a narrow phone screen without changing how VPN or SSH routes are established. Keep explicit Direct precedence, selected-profile priority, unmatched blocking and independent failure behavior. Keep the existing package and signing identity.

## Direction
A compact networking console: a deep-slate connection panel, cool-neutral page, readable ink text, mineral-teal accent and warmer retry state. Use platform typography, fixed-width endpoint values only, plain-language state text rather than color alone. Emphasize the connection status and one action at a time; make profiles easy to scan, reorder and select.

## User flows
1. Add or edit a profile using structured destination user, hostname/IP, SSH port, optional jump host and dynamic SOCKS port. Retain the SSH connection string as an advanced alternative, parsed by the same validation rules. Explain unsupported forwarding types instead of silently accepting them.
2. Before connecting, check the selected server's DNS resolution and TCP port from the app's current network path. A reachability success does not prove SSH authentication, correct host identity, forwarding capability, or reachability from the jump host. Never secretly bypass VPN routing or scan other ports.
3. Diagnose actual connection errors using the existing redacted SSH log. Offer a specific next action rather than a generic failure. Explain host-key verification and routing mode.
4. Provide an in-app help guide and readable captions, with actual disposable-emulator screenshots (fictional profiles only). Export confirmation should report the chosen filename and explicitly state which fields are omitted.
5. Keep touch targets at least 48 dp, support scalable text and Android back navigation, avoid relying on color and ensure disabled controls remain understandable.

References: [Android accessible Views](https://developer.android.com/guide/topics/ui/accessibility/views/apps-views), [network state](https://developer.android.com/develop/connectivity/network-ops/reading-network-state).

## Verification
- JVM parser round-trips, invalid input and IPv6; bounded DNS and reachability fixtures; existing SSH and routing regression suite.
- Build the APK and verify package, signature, alignment, and unchanged native dependency.
- On a disposable Android 14 emulator, exercise Add/Edit, guided/raw mode conversion, diagnostic controls (no credentials or real servers), Help, and remembered-profile and picker behavior.
- Capture actual dashboard, editor and diagnosis screenshots; review them for legibility on a narrow screen. Document exactly which physical-device and VPN runtime checks remain outstanding. Do not mark the release stable based on UI tests alone.
