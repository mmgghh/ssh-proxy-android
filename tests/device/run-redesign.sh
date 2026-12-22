#!/usr/bin/env bash
# Use a dedicated disposable emulator: this harness replaces test profile settings.
set -euo pipefail
cd "$(dirname "$0")/../.."
: "${ANDROID_SERIAL:?set a disposable emulator serial}"
: "${BUILD_TOOLS:?set Android build-tools path}"
: "${ANDROID_JAR:?set Android SDK android.jar path}"
: "${ECJ_JAR:?set Eclipse Java compiler path}"
: "${APK_DEBUG_KEYSTORE:?set matching test-only keystore}"
: "${PREVIEW_APK:?set absolute path to the locally signed app APK}"
: "${CAPTURE_DIR:?set absolute directory for disposable-fixture screenshots}"
adb=${ADB:-adb}
[[ "$ANDROID_SERIAL" == emulator-* ]] || { echo "Use a disposable emulator"; exit 1; }
[[ "$("$adb" shell getprop ro.kernel.qemu | tr -d '\r')" == 1 || "$("$adb" shell getprop ro.boot.qemu | tr -d '\r')" == 1 ]] || { echo "Not an emulator"; exit 1; }
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
mkdir -p "$tmp/classes" "$tmp/dex" "$CAPTURE_DIR"
java -jar "$ECJ_JAR" -1.8 -nowarn -classpath "$ANDROID_JAR" -d "$tmp/classes" tests/device/RedesignSmoke.java
(cd "$tmp/classes"; zip -q -r "$tmp/test.jar" .)
"$BUILD_TOOLS/d8" --min-api 28 --lib "$ANDROID_JAR" --output "$tmp/dex" "$tmp/test.jar"
"$BUILD_TOOLS/aapt2" link -I "$ANDROID_JAR" --manifest tests/device/RedesignManifest.xml -o "$tmp/unsigned.apk"
(cd "$tmp/dex"; zip -q "$tmp/unsigned.apk" classes.dex)
"$BUILD_TOOLS/zipalign" -f 4 "$tmp/unsigned.apk" "$tmp/aligned.apk"
"$BUILD_TOOLS/apksigner" sign --ks "$APK_DEBUG_KEYSTORE" --ks-pass pass:android --key-pass pass:android --out "$tmp/test.apk" "$tmp/aligned.apk"
"$adb" install -r "$PREVIEW_APK"
"$adb" install -r "$tmp/test.apk"
"$adb" shell am instrument -w ir.mmgghh.sshproxy.redesign.test/ir.mmgghh.sshproxy.test.RedesignSmoke | tee "$tmp/result.log"
grep -q 'PASS redesign' "$tmp/result.log"
for name in help_dashboard help_profile help_diagnostics; do
    "$adb" pull "/sdcard/Android/data/ir.mmgghh.sshproxy/files/$name.png" "$CAPTURE_DIR/$name.png"
done
