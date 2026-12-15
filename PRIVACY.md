# Privacy

SSH Proxy does not include analytics, advertising, or a maintainer-operated account service. It connects to the SSH endpoints you enter. Profile settings and trusted host fingerprints are stored on your device. Passwords and key passphrases are not written to disk. A key copied into the app is encrypted with Android Keystore and removed if you clear the app’s storage or uninstall.

In VPN mode, the selected apps’ supported traffic exits through the final SSH server. Ordinary DNS goes through that tunnel to the configured resolvers (currently Cloudflare at 1.1.1.1 and 1.0.0.1). Your network may resolve the SSH entry hostname before the tunnel is available. The final SSH server and DNS resolver are separate services with their own policies. The app does not send logs or profiles to the maintainer. If you export a profile or copy diagnostics, you choose where to save or share it.
