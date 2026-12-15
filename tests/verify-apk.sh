#!/usr/bin/env bash
set -euo pipefail
: "${BUILD_TOOLS:?set absolute path to Android Build Tools}"
apk=${1:?usage: verify-apk.sh PATH [expected certificate SHA-256]}
"$BUILD_TOOLS/apksigner" verify --verbose --print-certs "$apk"
"$BUILD_TOOLS/zipalign" -c -P 16 4 "$apk"
badging=$("$BUILD_TOOLS/aapt2" dump badging "$apk")
grep -q "^package: name='ir.mmgghh.sshproxy'" <<< "$badging"
grep -q "^application-icon-" <<< "$badging"
if grep -q '^application-debuggable' <<< "$badging"; then
    printf 'Refusing a debuggable APK.\n' >&2; exit 1
fi
entries=$(zipinfo -1 "$apk")
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
for abi in arm64-v8a armeabi-v7a x86 x86_64; do
    path="lib/$abi/libhev-socks5-tunnel.so"
    grep -Fxq "$path" <<< "$entries"
    unzip -p "$apk" "$path" > "$tmp/native.so"
    mapfile -t alignments < <(readelf -lW "$tmp/native.so" | awk '$1=="LOAD" {print $NF}')
    (( ${#alignments[@]} > 0 ))
    for alignment in "${alignments[@]}"; do
        [[ "$alignment" =~ ^0x[[:xdigit:]]+$ ]] && (( alignment >= 0x4000 )) || {
            printf 'Native library for %s lacks 16 KiB ELF alignment.\n' "$abi" >&2; exit 1;
        }
    done
done
if grep -Eiq '\.(keystore|jks|pem|p12|py|sh)$|(^|/)\.env$' <<< "$entries"; then
    printf 'Unexpected private key or build/test script in APK.\n' >&2; exit 1
fi
if [[ -n ${2:-} ]]; then
    cert=$("$BUILD_TOOLS/apksigner" verify --print-certs "$apk" | awk -F ': ' '/Signer #1 certificate SHA-256 digest:/ {print $2}')
    [[ "$cert" == "$2" ]] || { printf 'APK signer does not match the previous release.\n' >&2; exit 1; }
fi
printf 'PASS: signed non-debuggable Android APK, launcher icon, four ABIs, 16 KiB APK and ELF alignment.\n'
