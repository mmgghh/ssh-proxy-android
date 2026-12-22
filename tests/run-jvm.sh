#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
: "${JSCH_JAR:?set absolute path to the JSch JAR}"
: "${BCPROV_JAR:?set absolute path to the Bouncy Castle provider JAR}"
: "${JSON_JAR:?set absolute path to the org.json JAR}"
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
cp="$tmp:$JSCH_JAR:$BCPROV_JAR:$JSON_JAR"
sources=(src/ir/mmgghh/sshproxy/{Diagnostics,Endpoint,Reachability,Profile,GuidedProfileValues,ProfileBackup,KeyVault,Reconnect,RoutePreference,AppProfileRoutes,AppPacket,ConnectionLoop,DnsTcpRelay,Tunnel}.java tests/*.java)
if [[ -n ${ECJ_JAR:-} ]]; then
    java -jar "$ECJ_JAR" -1.8 -nowarn -cp "$cp" -d "$tmp" "${sources[@]}"
else
    javac --release 8 -cp "$cp" -d "$tmp" "${sources[@]}"
fi
for test in GuidedProfileSmoke AppProfileRoutesSmoke RouteSmoke RoutePreferenceSmoke ProfileBackupSmoke VaultBackupSmoke DnsTcpRelaySmoke SocksAuthSmoke RedactionSmoke ReachabilitySmoke; do
    java -cp "$cp" "ir.mmgghh.sshproxy.$test"
done
"${PYTHON:-python3}" tests/smoke.py "$cp"
