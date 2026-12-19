#!/usr/bin/env bash
# Use a disposable Android 10+ emulator. The fixture replaces profiles in that instance.
set -euo pipefail
cd "$(dirname "$0")/../.."
: "${ANDROID_SERIAL:?set a disposable emulator serial}"
: "${BUILD_TOOLS:?set Android build-tools path}"
: "${ANDROID_JAR:?set Android SDK android.jar path}"
: "${ECJ_JAR:?set Eclipse Java compiler path}"
: "${APK_DEBUG_KEYSTORE:?set matching test-only keystore}"
: "${PREVIEW_APK:?set absolute path to the locally signed app APK}"
adb=${ADB:-adb}
[[ "$ANDROID_SERIAL" == emulator-* ]] || { echo "Use a disposable emulator"; exit 1; }
[[ "$("$adb" shell getprop ro.kernel.qemu | tr -d '\r')" == 1 || "$("$adb" shell getprop ro.boot.qemu | tr -d '\r')" == 1 ]] || { echo "Not an emulator"; exit 1; }
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
mkdir -p "$tmp/classes" "$tmp/dex"
java -jar "$ECJ_JAR" -1.8 -nowarn -classpath "$ANDROID_JAR" -d "$tmp/classes" tests/device/PreferenceSmoke.java
(cd "$tmp/classes"; zip -q -r "$tmp/test.jar" .)
"$BUILD_TOOLS/d8" --min-api 28 --lib "$ANDROID_JAR" --output "$tmp/dex" "$tmp/test.jar"
"$BUILD_TOOLS/aapt2" link -I "$ANDROID_JAR" --manifest tests/device/PreferenceManifest.xml -o "$tmp/unsigned.apk"
(cd "$tmp/dex"; zip -q "$tmp/unsigned.apk" classes.dex)
"$BUILD_TOOLS/zipalign" -f 4 "$tmp/unsigned.apk" "$tmp/aligned.apk"
"$BUILD_TOOLS/apksigner" sign --ks "$APK_DEBUG_KEYSTORE" --ks-pass pass:android --key-pass pass:android --out "$tmp/test.apk" "$tmp/aligned.apk"
"$adb" install -r "$PREVIEW_APK"
"$adb" install -r "$tmp/test.apk"
run() {
    "$adb" shell am instrument -w -e phase "$1" ir.mmgghh.sshproxy.preference.test/ir.mmgghh.sshproxy.test.PreferenceSmoke | tee "$tmp/$1.log"
    grep -q "PASS preferences $1" "$tmp/$1.log"
}
run select
"$adb" shell am force-stop ir.mmgghh.sshproxy
run restore
