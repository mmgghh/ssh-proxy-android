# Security

SSH Proxy for Android is preview software. It is not a full IP VPN or an Always-on VPN with lockdown. During SSH retries, Android keeps routes in place for apps covered by VPN mode; removing the VPN or a terminal failure can return the device to normal routing. Apps outside the VPN scope are not protected. See [TCP VPN](README.md#tcp-vpn) for details.

Verify each SSH host key through a trusted channel before accepting it. Independently confirm any legitimate key rotation before replacing a stored fingerprint. Profile exports omit keys, passwords, and host trust, but can include server/account names and optional routing app package names. Keep a separate encrypted key backup; uninstalling the app removes its private copies.

Use [private vulnerability reporting](https://github.com/mmgghh/ssh-proxy-android/security/advisories/new) if GitHub offers the form. Otherwise, ask the maintainer for a private reporting channel without posting the vulnerability itself. Include the app version, Android version, affected connection mode, and a minimal reproduction with disposable credentials. Do not share private keys, live credentials, or unredacted connection logs.
