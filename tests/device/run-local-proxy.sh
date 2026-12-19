#!/usr/bin/env bash
# Use a disposable Android 14+ TUN-capable emulator only. Real VPN consent is
# exercised; the fixtures listen on the test host loopback, via ADB reverse.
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
fixture= instrument=
cleanup() {
    [[ -z "$fixture" ]] || kill "$fixture" 2>/dev/null || true
    [[ -z "$instrument" ]] || kill "$instrument" 2>/dev/null || true
    "$adb" reverse --remove tcp:24621 >/dev/null 2>&1 || true
    "$adb" reverse --remove tcp:24622 >/dev/null 2>&1 || true
    rm -rf -- "$tmp"
}
trap cleanup EXIT
mkdir -p "$tmp/classes" "$tmp/dex"
java -jar "$ECJ_JAR" -1.8 -nowarn -classpath "$ANDROID_JAR" -d "$tmp/classes" tests/device/LocalProxy{ServiceSmoke,Probe}.java tests/device/VpnSmoke.java
(cd "$tmp/classes"; zip -q -r "$tmp/test.jar" .)
"$BUILD_TOOLS/d8" --min-api 34 --lib "$ANDROID_JAR" --output "$tmp/dex" "$tmp/test.jar"
for kind in Service Probe; do
    "$BUILD_TOOLS/aapt2" link -I "$ANDROID_JAR" --manifest "tests/device/LocalProxy${kind}Manifest.xml" -o "$tmp/$kind.unsigned.apk"
    (cd "$tmp/dex"; zip -q "$tmp/$kind.unsigned.apk" classes.dex)
    "$BUILD_TOOLS/zipalign" -f 4 "$tmp/$kind.unsigned.apk" "$tmp/$kind.aligned.apk"
    "$BUILD_TOOLS/apksigner" sign --ks "$APK_DEBUG_KEYSTORE" --ks-pass pass:android --key-pass pass:android \
        --out "$tmp/$kind.apk" "$tmp/$kind.aligned.apk"
done
"$adb" install -r "$PREVIEW_APK"
"$adb" install -r "$tmp/Service.apk"
"$adb" install -r "$tmp/Probe.apk"
if [[ ${CHECK_PROXY_SETTINGS_UI:-0} == 1 ]]; then
    "$adb" shell am instrument -w -e localSocksUi true ir.mmgghh.sshproxy.proxytest/ir.mmgghh.sshproxy.test.VpnSmoke | tee "$tmp/ui.log"
    grep -q "^PASS Android profile local SOCKS5 settings" "$tmp/ui.log"
fi
"${PYTHON:-python3}" tests/device/local_proxy_fixture.py "$tmp/fixture" &
fixture=$!
for n in $(seq 1 50); do
    if [[ -f "$tmp/fixture" ]]; then break; fi; sleep .2
done
mapfile -t ports < "$tmp/fixture"
"$adb" reverse tcp:24621 "tcp:${ports[1]}"
"$adb" reverse tcp:24622 "tcp:${ports[3]}"
common=(-e port0 24631 -e port1 24632 -e password0 fixture_app_password_A -e password1 fixture_app_password_B)
"$adb" shell am instrument -w "${common[@]}" -e ssh0 24621 -e ssh1 24622 -e pin "${ports[0]}" \
    ir.mmgghh.sshproxy.proxytest/ir.mmgghh.sshproxy.test.LocalProxyServiceSmoke > "$tmp/service.log" &
instrument=$!
for n in $(seq 1 100); do
    if grep -q '^READY excluded-app SOCKS probes' "$tmp/service.log"; then break; fi
    if ! kill -0 "$instrument" 2>/dev/null; then cat "$tmp/service.log"; exit 1; fi
    sleep 1
done
grep '^READY excluded-app SOCKS probes' "$tmp/service.log"
probe() {
    "$adb" shell am instrument -w "${common[@]}" -e phase "$1" -e web0 "${ports[2]}" -e web1 "${ports[4]}" \
        ir.mmgghh.sshproxy.proxyprobe/ir.mmgghh.sshproxy.test.LocalProxyProbe | tee "$tmp/$1.log"
    grep -q "^PASS excluded Android app $1" "$tmp/$1.log"
}
probe connected
"$adb" shell am broadcast -a ir.mmgghh.sshproxy.test.PREFERENCES_PROXY_DONE -p ir.mmgghh.sshproxy >/dev/null
wait "$instrument"
cat "$tmp/service.log"
grep -q '^PASS optional SOCKS Android service and Disconnect' "$tmp/service.log"
probe closed
