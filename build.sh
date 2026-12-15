#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
: "${ANDROID_JAR:?set path to android-35/android.jar}"
: "${BUILD_TOOLS:?set path to Android build-tools 35.0.0}"
: "${ECJ_JAR:?set path to Eclipse ECJ 3.40.0 jar}"
: "${JSCH_JAR:?set path to com.github.mwiede:jsch:2.28.9 jar}"
: "${HEV_AAR:?set path to verified hev-socks5-tunnel.aar 2.21.0}"
: "${BCPROV_JAR:?set path to org.bouncycastle:bcprov-jdk18on:1.87 jar}"
HEV_AAR=$(realpath "$HEV_AAR")
printf '%s  %s\n' "$(cut -d ' ' -f 1 vendor/hev.sha256)" "$HEV_AAR" | sha256sum -c -
build=$(realpath -m "${APK_BUILD_DIR:-build}")
mkdir -p "$build"/{classes,dex,lib}
rm -f -- "$build"/dex/classes*.dex "$build"/bcprov-android.jar "$build"/jsch-android.jar
# Use the Android-compatible base classes; Java SE 9+ multi-release overrides
# are not needed. Keep dependency licenses in the APK.
unzip -p "$JSCH_JAR" META-INF/LICENSE.txt > "$build/lib/jsch-LICENSE.txt"
unzip -p "$JSCH_JAR" META-INF/LICENSE.JZlib.txt > "$build/lib/JZlib-LICENSE.txt"
unzip -p "$JSCH_JAR" META-INF/LICENSE.jBCrypt.txt > "$build/lib/jBCrypt-LICENSE.txt"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
unzip -q "$JSCH_JAR" 'com/*' -d "$tmp"
(cd "$tmp"; zip -q -r "$build/jsch-android.jar" com)
unzip -q "$BCPROV_JAR" 'org/*' -d "$tmp"
(cd "$tmp"; zip -q -r "$build/bcprov-android.jar" org)
unzip -p "$BCPROV_JAR" META-INF/LICENSE.md > "$build/lib/bouncycastle-LICENSE.txt"
cp "$ANDROID_JAR" "$build/android-compile.jar"
zip -q -d "$build/android-compile.jar" "java/*" "javax/*" "org/w3c/dom/*" "org/xml/sax/*" || true
cp vendor/*-LICENSE.txt "$build/lib/"
unzip -q "$HEV_AAR" 'jni/*/*.so' -d "$tmp"
(cd "$tmp"; mv jni lib)
"$BUILD_TOOLS/aapt2" compile --dir res -o "$tmp/resources.zip"
"$BUILD_TOOLS/aapt2" link -I "$ANDROID_JAR" --manifest AndroidManifest.xml -A "$build/lib" -o "$build/unsigned.apk" "$tmp/resources.zip" --java "$tmp/generated"
mapfile -t sources < <(find src "$tmp/generated" -name '*.java' -print | sort)
java -jar "$ECJ_JAR" -1.8 -proc:none -nowarn -classpath "$build/android-compile.jar:$build/jsch-android.jar" -d "$build/classes" "${sources[@]}"
(cd "$build/classes"; zip -q -r "$build/classes.jar" .)
"$BUILD_TOOLS/d8" --release --min-api 28 --lib "$ANDROID_JAR" --output "$build/dex" "$build/classes.jar" "$build/jsch-android.jar" "$build/bcprov-android.jar"
(cd "$build/dex"; zip -q "$build/unsigned.apk" classes*.dex)
(cd "$tmp"; zip -q -0 -r "$build/unsigned.apk" lib)
"$BUILD_TOOLS/zipalign" -f -P 16 4 "$build/unsigned.apk" "$build/aligned.apk"
keystore=${APK_DEBUG_KEYSTORE:-"$build/debug.keystore"}
if [[ -n ${APK_DEBUG_KEYSTORE:-} && ! -f $keystore ]]; then
    printf 'Configured debug keystore does not exist.\n' >&2
    exit 1
fi
if [[ ! -f $keystore ]]; then
    keytool -genkeypair -keystore "$keystore" -storepass android -keypass android \
      -alias androiddebugkey -keyalg RSA -keysize 2048 -validity 10000 -dname "CN=Android Debug,O=Android,C=US"
fi
"$BUILD_TOOLS/apksigner" sign --ks "$keystore" --ks-pass pass:android --key-pass pass:android \
  --out "$build/ssh-proxy-android-preview.apk" "$build/aligned.apk"
"$BUILD_TOOLS/apksigner" verify --verbose "$build/ssh-proxy-android-preview.apk"
sha256sum "$build/ssh-proxy-android-preview.apk"
