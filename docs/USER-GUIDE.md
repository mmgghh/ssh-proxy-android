# SSH Proxy user guide

SSH Proxy uses a server you can already access with SSH. VPN mode does not require installing a VPN on that server; it does require SSH TCP forwarding to be allowed. Android VPN permission is needed only for VPN mode.

## Create and connect a profile

1. Open **Add profile** and give the profile a recognizable name.
2. Enter a real hostname or IP address, not an alias from a desktop SSH configuration. For example:

   ```text
   user@server.example.com
   ssh -J jumpuser@jump.example.com:2222 -p 50500 user@server.example.com
   ssh -NT -D 127.0.0.1:1080 user@server.example.com
   ```

   The destination SSH port defaults to 22; use `-p` or `:port` to change it. `-J` specifies one SSH jump server, and that endpoint can have its own port and credentials. `-D` sets the local SOCKS5 listener port, not the server's SSH port. `-N` and `-T` are accepted for compatibility. Remote commands, `ProxyCommand`, desktop configuration aliases, and arbitrary OpenSSH options are not supported.
3. Choose password or a private key separately for the destination and jump host. The app does not save SSH passwords or key passphrases.
4. Save the profile, choose a route, and connect. Approve Android's VPN prompt only if this app should replace the device's current active VPN.
5. On first connection, independently verify each offered SHA256 host-key fingerprint, for example against the server console or with its administrator. The jump and destination are verified separately. If a fingerprint changes, stop and verify why before using **Forget verified host keys**. Forgetting the endpoints affects other profiles that share them.

## Choose a VPN route

- **All apps:** this rule matches everything except apps set to Direct.
- **Only selected apps:** this rule matches only the apps on its Include list.
- **Exclude selected apps:** this rule skips the listed apps; a later active rule can still match them.
- **Direct:** selected apps use Android's normal network. This choice takes priority over all SSH profiles.

Check up to four profiles on Android 10 or later, then start them together. For each non-Direct app, the first active profile whose rule matches wins. Place an **All apps** rule after more specific rules if you want it to handle remaining apps. Traffic without a matching SSH profile is blocked while the VPN is running. Checkmarks are saved on this device but do not reconnect automatically when the app opens.

An app assigned to a profile does not move to a later profile or the normal network during an SSH retry. This is not Android Always-on lockdown. If the VPN is disconnected, stopped, or revoked, normal routing can resume.

The VPN forwards IPv4 and IPv6 TCP. It carries ordinary DNS to its configured resolvers over TCP through SSH; other UDP such as QUIC or some call/game traffic is not forwarded. Resolving the SSH entry hostname uses the underlying network so the app can establish and reestablish the tunnel. With a jump server, the destination SSH server is still the exit. SSH encryption itself ends at that server.

## Use local SOCKS5

**Local SOCKS5 only** provides a loopback TCP proxy for apps that explicitly use SOCKS; it does not change Android's routing. Its listener is not authenticated, so other apps on the phone can use it while it is running.

For an authenticated loopback listener alongside VPN mode, enable the optional **VPN add-on: authenticated local SOCKS5** in the profile's Routing settings. Configure your SOCKS5 client with `127.0.0.1`, the profile's local port, and its **Local SOCKS5 login**. Each enabled profile needs its own port. The listener is not exposed on the LAN and stops during that profile's SSH retry. The add-on does not forward UDP.

## Diagnose a problem

Before connecting, use **Check server** to test DNS and TCP reachability to the configured endpoint(s) directly. This does not verify its host key, log in, or check forwarding to the destination through a jump host.

In **Tools → Diagnostics**, inspect the latest attempt and check which hop failed. **Copy log** is for sharing a diagnostic trace, not for recovering credentials. Logs can show progress through SSH negotiation, key verification, and authentication, but cannot always tell you why the server rejected login. Review the log before sharing it; do not share passwords, private keys or passphrases.

- **Jump host unreachable:** confirm its host and SSH port and verify that the device can reach it.
- **Host key rejected:** verify the reported fingerprint independently. Do not ignore a changed fingerprint.
- **Login rejected:** confirm the intended username and authentication method for the relevant hop.
- **SSH connected, but an app cannot browse:** check the app's route and the profile order; then check whether the SSH exit permits TCP forwarding and network and resolver access. If only voice, games, or another UDP feature fails, the protocol may not be supported.

## Back up connection settings

Use **Tools → Export profiles** and choose what to include. Profile names and SSH connections are always saved. You can also include VPN routing and checked profiles (including both Include and Exclude lists), the global **Direct** list, or local SOCKS5 ports and add-on settings. The destination SSH port stays part of the SSH connection. Store the JSON privately: server details, usernames, and any exported app package names may be sensitive. If you cannot find the backup later, return to the folder or document provider you chose in Android's picker.

Disconnect before using **Tools → Import profiles**. Restoring each optional category is a separate choice. **Restore Direct apps (bypass SSH)** replaces the global list and can send those apps outside the VPN. To apply settings to an existing profile, explicitly enable **Update settings on matching profiles**; a match uses the same profile name and SSH connection. A conflicting name is given a suffix on import. An inferred suffixed copy from a previous import is not an update target. A new version-2 profile uses local port 1080 unless you restore its saved port. Older backups still import with their original local ports. Import does not start a connection.

Backups never carry passwords, passphrases, keys, file references, host approvals, or SOCKS5 credentials. An enabled local SOCKS5 add-on gets a new device-local password if the profile does not already have one.

The app can keep a protected internal copy of an imported key. Verify a new connection before deleting the original. Uninstalling or clearing app data removes internal copies, so keep a separate encrypted key backup. After importing profiles, set up credentials and routing and verify hosts again.

## See the screens

The in-app help includes written steps even when screenshot resources are not bundled. Maintainers can follow the [screenshot capture checklist](HELP-SCREENSHOTS.md).
