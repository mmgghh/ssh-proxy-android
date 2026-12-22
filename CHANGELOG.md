# Changelog

## 0.7.1 preview

- Optionally preserve per-profile Include/Exclude rules, routing mode, checked profiles, Direct routing and local SOCKS settings in versioned JSON backups.
- Choose separately what to restore, with backward compatibility for older connection-only backups.
- Keep credentials and host trust out of portable backups.

## 0.7.0 preview

- Redesign the connection dashboard and keep session controls accessible while scrolling.
- Add guided destination, jump host and local SOCKS5 setup without removing the SSH command editor.
- Add on-demand DNS/TCP reachability checks and contextual diagnostic guidance.
- Add an in-app offline guide and clarify the saved filename and omissions of profile backups.

## 0.6.4 preview

- Add optional authenticated SOCKS5 access on the phone for each active VPN profile.
- Require unique configured ports in batch and keep app proxy credentials private.


## 0.6.3 preview

- Remember checked profiles across application restarts without connecting automatically.
- Put checked apps first in Include, Exclude and Direct pickers.
- Verify dashboard selection after an app process restart on a disposable Android emulator.


## 0.5.0 preview

- Show the current profile and routing scope together, and distinguish a retrying VPN from a local SOCKS proxy.
- Remember the last confirmed route per profile, including when a profile is renamed. First use still asks; an unavailable include list never widens to all apps.
- Search the app picker by name or package without losing selected apps.
- Group backup and diagnostics actions under Tools. Profile actions have clear accessibility descriptions and touch targets.

## 0.4.2 preview

- Update the app screen on state changes instead of polling.
- Poll local VPN health and listener state less often; keep SSH keepalives and reconnect.
- Use a static MG monogram in the ongoing notification. Moving away from the screen does not stop the VPN.

## 0.4.1 preview

- Added the author credit and GitHub profile link for MG.
- Added repeatable JVM regressions and APK verification, plus privacy and listing metadata.
- The package ID and preview signing identity are unchanged.

## 0.4.0 preview

- Optional Android TCP VPN with all-app, include-list, and exclude-list modes.
- SSH reconnects without removing VPN routes for covered apps.
- Configured DNS resolver traffic is relayed through SSH. General UDP is not supported.
- Launcher icons for adaptive and themed Android launchers.
- Local SOCKS5, the SSH jump host, saved profiles, and private key storage remain available.

## Earlier previews

- 0.3.0: profile import/export and encrypted app-private key copies.
- 0.2.x: saved profiles, jump host support, reconnect, diagnostics, and bundled Ed25519 support.
