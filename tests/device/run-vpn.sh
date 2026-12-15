#!/usr/bin/env bash
# Runs against a disposable, booted emulator. Does not launch an emulator.
set -euo pipefail
cd "$(dirname "$0")/../.."
apk=$(realpath "${1:?usage: run-vpn.sh /absolute/path/to/preview.apk}")
: "${ANDROID_SERIAL:?set to the adb serial of a disposable emulator}"
: "${ANDROID_JAR:?set absolute path to the Android SDK android.jar}"
: "${BUILD_TOOLS:?set absolute path to the SDK Build Tools}"
: "${ECJ_JAR:?set absolute path to the Eclipse ECJ JAR}"
adb_bin=${ADB:-adb}
and() { "$adb_bin" -s "$ANDROID_SERIAL" "$@"; }
[[ "$ANDROID_SERIAL" == emulator-* ]] && [[ "$(and shell getprop sys.boot_completed | tr -d '\r')" == 1 ]] || {
    printf 'Refusing to run against anything other than a booted emulator.\n' >&2; exit 1;
}
tmp=$(mktemp -d)
keystore=$(realpath "${APK_DEBUG_KEYSTORE:-build/debug.keystore}")
pid= jump= cut=
cleanup() {
    [[ -z "$jump" ]] || and reverse --remove "tcp:$jump" >/dev/null 2>&1 || true
    [[ -z "$cut" ]] || and reverse --remove "tcp:$cut" >/dev/null 2>&1 || true
    [[ -z "$pid" ]] || kill "$pid" 2>/dev/null || true
    rm -rf -- "$tmp"
}
trap cleanup EXIT
mkdir "$tmp/classes" "$tmp/dex"
cp "$ANDROID_JAR" "$tmp/android-compile.jar"
zip -qd "$tmp/android-compile.jar" "java/*" "javax/*" "org/w3c/dom/*" "org/xml/sax/*" || true
java -jar "$ECJ_JAR" -1.8 -nowarn -classpath "$tmp/android-compile.jar" -d "$tmp/classes" tests/device/VpnSmoke.java
(cd "$tmp/classes"; zip -qr "$tmp/classes.jar" .)
"$BUILD_TOOLS/d8" --min-api 28 --lib "$ANDROID_JAR" --output "$tmp/dex" "$tmp/classes.jar"
"$BUILD_TOOLS/aapt2" link -I "$ANDROID_JAR" --manifest tests/device/VpnManifest.xml -o "$tmp/unsigned.apk"
(cd "$tmp/dex"; zip -q "$tmp/unsigned.apk" classes.dex)
"$BUILD_TOOLS/zipalign" -f 4 "$tmp/unsigned.apk" "$tmp/aligned.apk"
"$BUILD_TOOLS/apksigner" sign --ks "$keystore" --ks-pass pass:android --key-pass pass:android --out "$tmp/test.apk" "$tmp/aligned.apk"
"${PYTHON:-python3}" tests/device/vpn_fixture.py "$tmp/ready" &
pid=$!
for i in {1..100}; do [[ -s "$tmp/ready" ]] && break; kill -0 "$pid"; sleep .1; done
read -r jump dest web udp cut jumpPin destPin < "$tmp/ready"
and reverse "tcp:$jump" "tcp:$jump"
and reverse "tcp:$cut" "tcp:$cut"
# Avoid reinstalling a byte-identical app when only the harness is being rerun.
installed=$(and shell pm path ir.mmgghh.sshproxy | tr -d '\r' | sed -n 's/^package:\(\/data\/app\/.*\/base\.apk\)$/\1/p')
if [[ -n "$installed" ]] && and pull "$installed" "$tmp/installed.apk" >/dev/null 2>&1 && cmp -s "$apk" "$tmp/installed.apk"; then
    printf 'Using the identical APK already installed on the emulator.\n'
else
    and install --no-incremental -r -g "$apk"
fi
and install --no-incremental -r "$tmp/test.apk"
and shell cmd appops set ir.mmgghh.sshproxy ACTIVATE_VPN allow
and shell settings put global private_dns_mode off
# Warm the disposable emulator's underlying network before measuring direct fallback.
and shell cmd connectivity airplane-mode disable || true
and shell svc data enable || true
and shell svc wifi enable || true
and emu gsm data home || true
and shell cmd wifi connect-network AndroidWifi open || true
and shell svc power stayon true
and shell settings put global window_animation_scale 0
and shell settings put global transition_animation_scale 0
and shell settings put global animator_duration_scale 0
and shell input keyevent KEYCODE_WAKEUP
and shell wm dismiss-keyguard
and shell am start -W -n ir.mmgghh.sshproxy/.MainActivity
and shell am instrument -w -e jump "$jump" -e dest "$dest" -e web "$web" -e udp "$udp" -e cut "$cut" \
    -e jumpPin "$jumpPin" -e destPin "$destPin" ir.mmgghh.sshproxy.test/.VpnSmoke | tee "$tmp/instrumentation.log"
grep -q '^PASS Android VPN:.*Direct baseline: true\.' "$tmp/instrumentation.log"
