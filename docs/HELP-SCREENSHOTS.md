# Capture screenshots for the in-app help

Use the current candidate APK on a disposable Android 10+ emulator. Capture the actual app UI; do not substitute a mockup, reuse a stale preview screenshot, or use a profile from a real device.

| Drawable resource | Screen and example data |
| --- | --- |
| `help_profile` | Open Add profile (or the guided profile setup); show a sample name such as “Reading” and one jump host, using only `.example.com` addresses and dummy usernames. Do not import or display a real key. |
| `help_dashboard` | Show the saved-profile dashboard with Direct enabled for a harmless test app and two clearly named checked profiles in order. Include their routing summaries. If it does not fit, capture the smallest complete crop that shows Direct and the ordered profiles. |
| `help_diagnostics` | Open Diagnostics after an attempt against two disposable SSH endpoints. Ensure the real trace distinguishes the jump and destination stages; do not expose credentials, IP addresses, fingerprints, external filenames or notification content. |

Capture portrait screenshots in a consistent theme, default text size, and narrow-phone viewport. Crop system status/navigation bars and incidental blank margins if needed, without altering depicted controls. Keep the resulting image legible at mobile width; aim for images no wider than 1080 pixels. Convert to WebP or optimized PNG and place in `res/drawable-nodpi/` (use exactly the resource names above, one file per name). The app already includes descriptive captions and working standalone text without any image files. If a screen cannot be captured truthfully, leave that resource absent.

Before release, verify all supplied images load without horizontal scrolling, that captions match the actual capture, and that the guide can be opened, scrolled and closed with large fonts and TalkBack. Record the candidate tag or commit and the Android API level used for capture.
