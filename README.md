<img src="docs/ssh-proxy-android.svg" width="96" height="96" alt="SSH Proxy Android logo" align="right">

# SSH Proxy for Android

Use your SSH server as a TCP VPN or local SOCKS5 proxy on Android. No Termux, root access, or server-side VPN installation is needed. This is the Android companion to the [SSH Proxy CLI](https://github.com/mmgghh/ssh-proxy).

**Android 9 or later · Preview**

Maintained by [MG](https://github.com/mmgghh).

- Route all apps, only selected apps, or all apps except those you select.
- Connect directly or through one SSH jump host. Included apps stay blocked while SSH reconnects.
- Save multiple profiles, export connection settings and optional app routing, and store encrypted private-key copies on the device.
- VPN mode carries TCP and ordinary DNS, not general UDP. It is not Android Always-on lockdown.

### Ordered profiles

Check up to four saved profiles on Android 10 or later and tap **Start selected profiles**. Checkmarks are remembered on this device, but opening the app does not connect. Profiles are evaluated in the visible order. **Direct** wins over any SSH rule; apps that do not match an active profile are blocked while the VPN is running. Include, Exclude and Direct pickers group checked apps first and keep search selections intact. An assigned app does not fall back during a retry. Android resumes normal networking when you deliberately disconnect the VPN unless separate Android blocking is enabled.


### Optional local SOCKS5 alongside VPN mode

In a profile’s **Routing** menu, enable **VPN add-on: authenticated local SOCKS5**. The add-on is off by default. It listens at `127.0.0.1` on that profile’s **Local SOCKS** port while its SSH session is connected, not on Wi-Fi or the LAN. Select **Local SOCKS5 login** to view the generated password; configure a same-device SOCKS5 client with username `proxy` and that password. Use a distinct port for each enabled profile you start together.

An excluded app can explicitly use this proxy for TCP connections. Its other connections still follow the same VPN routing rules. A profile’s listener stops while that SSH session retries and returns on the same port when it reconnects. A busy port is reported without bringing down VPN routing. The password stays in encrypted app-private storage and is not included in profile exports.


## Install

Download the signed preview APK and checksum from [GitHub Releases](https://github.com/mmgghh/ssh-proxy-android/releases), or build it using the steps below. The repository does not track APKs or signing keys. To preserve profiles, install the update over the earlier build with the same signing key. Starting with 0.7.0, releases use the owner-controlled signing key; older previews with a different signature require a backed-up fresh installation. Review the [security notes](SECURITY.md) before sharing logs or using the preview for sensitive traffic.

For update notifications from the official GitHub APKs, add this repository URL to [Obtainium](https://obtainium.imranr.dev/) and enable **Include prereleases**. See [distribution status](docs/DISTRIBUTION.md) for store listings and signing compatibility.

## Use it

1. Install the APK and open **SSH Proxy**. It is an in-place update when the previous preview was installed with the same signing key.
2. Tap **Add profile**. Name it, enter the connection below, and save:

   ```text
   user@server.example.com
   ssh -J jumpuser@gateway.example.com:2222 -p 50500 user@server.example.com
   ssh -NT -J jumpuser@gateway.example.com -D 127.0.0.1:1080 user@server.example.com
   ```

   Use actual hostnames and usernames, not aliases from a desktop SSH config. If you omit the jump username, the app uses the destination username. You can save multiple profiles and connect one at a time. Choose password or a private-key file separately for each endpoint. Use **Copy key into app** to save an encrypted app-private copy; passwords and passphrases are not written to disk.
3. Tap **Connect** on the profile. On first use, select a routing mode. Later connections reuse that profile’s last confirmed route; use **Choose route** to change it. The app shows an SSH host-key fingerprint the first time it contacts each endpoint. Verify the fingerprint against a trusted console or administrator, then tap **Trust and connect**. With a jump host, the jump and destination are verified separately. If a previously trusted key changes, the app stops instead of silently accepting it. Use **Edit → Forget verified host keys** only after independently confirming a legitimate rotation; forgetting affects all profiles using those endpoints.
4. In **Local SOCKS5 only** mode, configure a SOCKS5-capable app to use `127.0.0.1` and the displayed port. Enable SOCKS remote DNS if available. The listener binds to loopback, is unauthenticated, and is available to other apps on the phone while connected. Only TCP CONNECT is supported.
5. The foreground service retries network failures at 2, 4, 8, 16, then at most 30 seconds; once the tunnel is stable for 30 seconds, it resets the delay. It will not keep trying known authentication, host trust, or local port errors. Tap **Disconnect** in the app or notification to stop retries. It does not survive a force-stop or reboot.

The preview supports one jump host, not arbitrary OpenSSH options, ProxyCommand, LAN listeners, general UDP relay, or local/reverse forwarding.


## TCP VPN

Use **Routing** on a profile to select **VPN: all apps**, **VPN: only selected apps**, or **VPN: exclude selected apps**. Use the search field to find launchable apps by name or package. Selections stay checked as you filter. The all-apps option covers background traffic as well. Android permits one active VPN per user/profile. Only approve the Android prompt if replacing any running VPN is intended.

The app routes IPv4 and IPv6 TCP through the final SSH server, including when you use a jump host. The server must allow SSH TCP forwarding; it does not need a VPN service. Android's ordinary DNS queries to the configured resolvers (1.1.1.1 and 1.0.0.1) are converted to DNS over TCP through SSH. Other UDP, including QUIC and most voice or gaming media, is not forwarded. Resolving the SSH entry hostname itself uses the underlying network so the tunnel can reconnect; using an IP literal avoids that lookup. A resolver must be reachable over TCP from the SSH exit host. Only the Android-to-SSH segment is encrypted by SSH.

Apps covered by the VPN remain routed into it during automatic SSH retries; traffic does not fall back to the regular network during that time. In ordered multi-profile VPN mode, only explicitly selected Direct apps bypass SSH; unmatched apps are blocked while the VPN is running. This is not Android Always-on lockdown: explicitly disconnecting, revoking Android permission, force-stopping the app, or a terminal failure can return the device to normal routing. The old SOCKS-only mode remains available and does not change Android routes.

## Guided setup and connection diagnosis

Tap **Add profile → Build a connection** for a guided form: username, host, SSH port, optional jump host and phone-local SOCKS5 port. The advanced SSH string remains editable. Authentication stays separate for the two hops.

Open **Tools → Check server** (or the same button inside the profile editor) for a bounded DNS/TCP reachability check. For a jump profile, both addresses are checked directly using the app’s current network path, not through the jump host. The test does not log in or verify server identity. **Tools → Diagnostics** includes the redacted recent SSH log and suggestions. Tap **Help** for the [offline user guide](docs/USER-GUIDE.md).

## Profiles and private key copies

In **Tools**, use **Export profiles** to create a JSON backup and **Import profiles** to add it back. Connection settings (names, SSH hostnames/usernames, SSH ports and jump configuration) are always included. Choose independently whether to include app routing (remembered mode, Include/Exclude package lists, checked profiles), Direct apps, and phone-local SOCKS settings (port and optional VPN SOCKS5 listener). Import has corresponding explicit choices, so a connection-only backup does not overwrite existing routing or silently enable Direct. Missing app packages stay in the saved lists for a later reinstall.

Profile backups do **not** contain passwords, passphrases, private keys or file references, saved host trust, or generated local SOCKS5 credentials. Enabling an imported VPN SOCKS5 listener creates a fresh local credential for new profiles. Treat the JSON as private even without credentials: it can identify your servers and apps. Older version-1 JSON backups still import.

In **Edit profile**, choose **Copy destination key into app** or **Copy jump host key into app**. Choose the private key in Android’s picker, then tap **Save**. The app preserves any encryption on the original key and additionally encrypts the stored copy with an app-specific key in Android KeyStore. It reads the stored copy without shared-storage permissions. For a profile created in an older build, **Copy existing key** migrates the previously selected file, if it is still accessible. Existing external references are otherwise unchanged.

Connect with the saved profile before removing the original. The app never deletes the original file. Uninstalling or clearing app data removes the app’s copies; keep a separate encrypted key backup. Replacing or removing a saved key removes its private copy when it is no longer used by a profile. No passwords or key passphrases are stored.

## Ed25519 on Android

The APK explicitly uses the SSH library’s bundled Bouncy Castle adapters for EdDSA signing and host-key verification rather than relying on Android’s Java security provider for these algorithms. The original host-key pins remain enforced. If an upgrade offers a different server host key, verify the fingerprint with a trusted source before resetting the pin.

## Diagnose a failed login

After attempting a connection, tap **Tools → Diagnostics → Copy log**. The report separates the jump and destination. It shows whether Android opened the key, whether it parsed and unlocked, which login method JSch tried, and whether the server accepted the key probe and signed login. It excludes server addresses, usernames, filenames, pinned fingerprints, key material, credentials and arbitrary server messages. The latest attempt stays in memory only; use Copy log to keep or share it.

## Rebuild and test

Requires Java 21, Eclipse ECJ 3.40.0, Android SDK Platform 35 and Build Tools 35.0.0, the mwiede JSch 2.28.9 JAR, Bouncy Castle bcprov-jdk18on 1.87, and unzip/zip and keytool. Get the pinned [hev-socks5-tunnel 2.21.0 AAR](https://github.com/heiher/hev-socks5-tunnel/releases/download/2.21.0/hev-socks5-tunnel.aar); the build checks its SHA-256 against `vendor/hev.sha256`. Set `ANDROID_JAR`, `BUILD_TOOLS`, `ECJ_JAR`, `JSCH_JAR`, `BCPROV_JAR`, and `HEV_AAR` to absolute paths, then run `./build.sh`. Keep your own debug keystore across rebuilds for seamless updates. This bundle does not include the build machine’s keystore.

The VPN packet bridge uses hev-socks5-tunnel 2.21.0 ([source and build](https://github.com/heiher/hev-socks5-tunnel/tree/74a76b9eca60f34b72f333f8664d353a0c9adf20)), pinned by binary digest. Its notices and those of its bundled components are in `vendor/`. `DnsTcpRelaySmoke` checks DNS framing and rejection of other UDP locally. `tests/device/VpnSmoke.java` and `vpn_fixture.py` exercise the installed Android service with a disposable jump host and separate direct/routed HTTP responses.

### Release checks

Run `tests/run-jvm.sh` with `JSCH_JAR`, `BCPROV_JAR`, and `JSON_JAR` pointing to the dependencies pinned in `tests/jvm-deps.sha256`. Use a JDK, Python with Paramiko, curl, and OpenSSH’s `ssh-keygen`. The suite covers profile parsing, key storage, DNS framing, local SOCKS authentication, host trust, jump forwarding, and reconnect.

Run `tests/verify-apk.sh <apk> [expected-certificate-sha256]` with `readelf` (binutils) installed to verify the APK signature, 16 KiB ZIP and ELF alignment, launcher resources, native ABIs, and absence of debug mode. Test the Android service on a **disposable emulator**, not a phone with an active VPN: the instrumentation harness changes the emulator’s network settings. Verify the three routing modes, TCP/DNS, blocked UDP, a real SSH interruption, reconnect without direct fallback, and Disconnect. Run the test with `ANDROID_SERIAL=emulator-5554 tests/device/run-vpn.sh <apk>` using the same preview keystore and build-tools environment.
For the preference and backup UI checks, use `tests/device/run-preferences.sh` and `tests/device/run-backup.sh` with the disposable emulator, locally signed APK, and matching local test keystore. These harnesses replace that emulator app instance’s saved test profiles.

[Privacy](PRIVACY.md) · [Security](SECURITY.md) · [Changelog](CHANGELOG.md) · [Stable release checklist](docs/STABILITY.md)
