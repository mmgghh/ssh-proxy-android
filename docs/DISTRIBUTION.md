# Distribution

## Available now

- [GitHub Releases](https://github.com/mmgghh/ssh-proxy-android/releases) hosts the maintainer’s preview APKs, SHA-256 checksums, and signing-certificate fingerprints.
- [Obtainium](https://obtainium.imranr.dev/) can track those same APKs directly. In **Add App**, enter `https://github.com/mmgghh/ssh-proxy-android` and enable **Include prereleases**. This does not depend on a listing in the crowdsourced configuration directory.

## Before a stable or store release

- Decide the app-wide license. Dependency notices do not license the app. New previews starting with 0.7.0 are signed with an owner-controlled release key; preserve that identity for future updates and document transitions from older preview keys. Android updates require a compatible signing identity; export your profiles and retain a separate key backup before switching signing channels.
- The [main F-Droid repository](https://f-droid.org/docs/Inclusion_Policy/) requires an appropriate open-source license, accepted/source-built dependencies, and normally six months of active public development unless an exception applies. The current build verifies a pinned upstream HEV AAR. Add a source build using the pinned upstream code and native dependencies before submitting. Provide screenshots, metadata, a release tag, and a tested build recipe. If the intent is to keep the upstream signature on F-Droid, verify the release is [reproducible](https://f-droid.org/docs/Reproducible_Builds/).
- The [Obtainium directory criteria](https://github.com/ImranR98/apps.obtainium.imranr.dev/blob/main/APP_CRITERIA.md) include a repository-age and popularity threshold; direct update tracking is available regardless. [Accrescent](https://accrescent.app/docs/guide/getting-started/new-app/) is not taking new developer requests under its current policy. No store listing is claimed here.
- Google Play requires a separate developer setup, an app bundle, and a VPN declaration. The preview targets API 34; new phone apps must meet the [current target API requirement](https://support.google.com/googleplay/android-developer/answer/11926878) before submitting. Read the [VPN policy](https://support.google.com/googleplay/android-developer/answer/12564964) before preparing the store listing.
