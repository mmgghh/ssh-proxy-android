package ir.mmgghh.sshproxy;

import java.nio.charset.StandardCharsets;
import java.util.*;
import org.json.JSONException;

public final class ProfileBackupSmoke {
    public static void main(String[] args) throws Exception {
        Profile p = Profile.parse("Work ✨", "ssh -J jump@proxy.example:2222 user@[2001:db8::1]:2200", "1082");
        Profile q = Profile.parse("Unconfigured","user@next.example","1090");
        Profile r = Profile.parse("Minimal","user@direct.example","7000");
        ProfileBackup.Routing first = new ProfileBackup.Routing(RoutePreference.INCLUDE,
            names("com.termux", "app.not.installed"), names("com.example.excluded"), true);
        ProfileBackup.Routing second = new ProfileBackup.Routing(RoutePreference.UNKNOWN,
            names("com.example.remembered"), names(), false);
        ProfileBackup.Document source = new ProfileBackup.Document(Arrays.asList(
            new ProfileBackup.Entry(p, first, true), new ProfileBackup.Entry(q, second, false),
            new ProfileBackup.Entry(r, null, null, false)),
            new ProfileBackup.DirectConfig(true, names("android", "com.example.bypass")));
        byte[] bytes = ProfileBackup.writeDocument(source);
        String json = new String(bytes, StandardCharsets.UTF_8);
        ProfileBackup.Document result = ProfileBackup.readDocument(bytes);
        check(result.version == 2 && result.entries.size() == 3 && result.direct.enabled, "header");
        check(result.direct.packages.equals(source.direct.packages), "Direct package set");
        ProfileBackup.Entry one = result.entries.get(0), two = result.entries.get(1), three = result.entries.get(2);
        check(one.profile.name.equals(p.name) && one.profile.command.equals(p.command)
            && one.profile.localPort == 1082 && one.localPortIncluded && Boolean.TRUE.equals(one.vpnLocalSocks), "first profile");
        check(one.routing.mode == RoutePreference.INCLUDE && one.routing.selected
            && one.routing.included.equals(first.included) && one.routing.excluded.equals(first.excluded), "routing choices");
        check(two.profile.name.equals(q.name) && two.routing.mode == RoutePreference.UNKNOWN
            && !two.routing.selected && Boolean.FALSE.equals(two.vpnLocalSocks), "order and tri-state");
        check(three.profile.name.equals(r.name) && three.profile.localPort == 1080 && !three.localPortIncluded
            && three.routing == null && three.vpnLocalSocks == null && !json.contains("7000"), "optional omissions");
        check(Arrays.equals(bytes, ProfileBackup.writeDocument(result)), "canonical round trip");
        ProfileBackup.Document minimal = new ProfileBackup.Document(Collections.singletonList(
            new ProfileBackup.Entry(r, null, null, false)), null);
        check(ProfileBackup.readDocument(ProfileBackup.writeDocument(minimal)).direct == null, "omit Direct");
        check(!json.matches("(?is).*(password|passphrase|privateKey|trust|vault:|fingerprint|token).*"), "no credentials in schema");
        byte[] v1 = ProfileBackup.write(Collections.singletonList(p));
        ProfileBackup.Document legacy = ProfileBackup.readDocument(v1);
        ProfileBackup.Entry old = legacy.entries.get(0);
        check(legacy.version == 1 && old.profile.localPort == 1082 && old.localPortIncluded
            && old.routing == null && old.vpnLocalSocks == null && legacy.direct == null, "legacy backup");
        check(ProfileBackup.read(v1).get(0).command.equals(p.command), "legacy API");

        reject(json + "[]");
        reject(json.replace("\"version\": 2", "\"version\": 2, \"version\": 2"));
        reject(json.replace("\"version\": 2", "\"version\": \"2\""));
        reject(json.replace("\"localPort\": 1082", "\"localPort\": 1082.0"));
        reject(json.replace("\"localPort\": 1082", "\"localPort\": 124"));
        reject(json.replace("\"localPort\": 1082,", ""));
        reject(json.replace("\"selected\": true", "\"selected\": 1"));
        reject(json.replace("\"mode\": 1", "\"mode\": 99"));
        reject(json.replace("\"mode\": 1", "\"mode\": -2"));
        reject(json.replace("\"com.termux\"", "\"\""));
        reject(json.replace("\"com.termux\"", "\"com..termux\""));
        reject(json.replace("\"com.termux\"", "\"app.not.installed\""));
        reject(json.replace("\"routing\": {", "\"routing\": null, \"evil\": {"));
        reject(json.replace("\"localPort\": 1082", "\"localPort\": 1082, \"password\": \"hidden\""));
        reject(json.replace("\"connection\": \"ssh -J", "\"connection\": \"ssh -D 1081 -J"));
        reject(json.replace("\"format\"", "'format'"));
        try {
            ProfileBackup.readDocument(new byte[]{(byte)0xc3, (byte)0x28});
            throw new AssertionError("invalid UTF-8 accepted");
        } catch (JSONException expected) {}
        try {
            ProfileBackup.readDocument(new byte[ProfileBackup.MAX_BYTES + 1]);
            throw new AssertionError("oversized import accepted");
        } catch (JSONException expected) {}
        try {
            ProfileBackup.writeDocument(new ProfileBackup.Document(Collections.nCopies(ProfileBackup.MAX_PROFILES+1,
                one), null));
            throw new AssertionError("oversized export accepted");
        } catch (JSONException expected) {}
        try {
            ProfileBackup.writeDocument(new ProfileBackup.Document(Collections.singletonList(
                new ProfileBackup.Entry(r, null, true, false)), null));
            throw new AssertionError("SOCKS flag without port accepted");
        } catch (JSONException expected) {}
        System.out.println("PASS backup v1 compatibility, v2 routing and port round trip, omissions and strict validation");
    }

    private static Set<String> names(String... values) { return new LinkedHashSet<>(Arrays.asList(values)); }
    private static void check(boolean ok, String detail) { if (!ok) throw new AssertionError(detail); }
    private static void reject(String text) throws Exception {
        try {
            ProfileBackup.readDocument(text.getBytes(StandardCharsets.UTF_8));
            throw new AssertionError("Accepted malformed backup: " + text);
        } catch (JSONException expected) {}
    }
}
