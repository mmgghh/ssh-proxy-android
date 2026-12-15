package ir.mmgghh.sshproxy;

import org.json.*;
import java.util.*;
import java.nio.charset.StandardCharsets;

final class ProfileBackup {
    static final int MAX_BYTES = 1048576;
    static final int MAX_PROFILES = 200;
    static final String FORMAT = "ssh-proxy-profiles";
    static byte[] write(List<Profile> saved) throws JSONException {
        JSONArray array = new JSONArray();
        for (Profile p : saved) array.put(new JSONObject().put("name",p.name)
            .put("connection",p.command).put("localPort",p.localPort));
        return (new JSONObject().put("format",FORMAT).put("version",1)
            .put("profiles",array).toString(2) + "\n").getBytes(StandardCharsets.UTF_8);
    }
    static List<Profile> read(byte[] json) throws JSONException {
        JSONObject root = new JSONObject(new String(json,StandardCharsets.UTF_8));
        if (!FORMAT.equals(root.optString("format")) || root.optInt("version",-1) != 1)
            throw new JSONException("Unsupported SSH Proxy backup format");
        JSONArray array = root.getJSONArray("profiles");
        if (array.length() > MAX_PROFILES) throw new JSONException("Too many profiles");
        List<Profile> parsed = new ArrayList<>();
        for (int i = 0; i < array.length(); ++i) {
            JSONObject item = array.getJSONObject(i);
            Object name = item.get("name"), connection = item.get("connection"), port = item.get("localPort");
            if (!(name instanceof String) || !(connection instanceof String) || !(port instanceof Integer))
                throw new JSONException("Invalid profile at position " + (i + 1));
            // No imported passwords, keys, key paths, or trust records are read.
            parsed.add(Profile.parse((String) name,(String) connection,port.toString()));
        }
        return parsed;
    }
    static List<Profile> mergeNew(List<Profile> existing,List<Profile> coming) {
        Set<String> names = new HashSet<>();
        Set<String> routes = new HashSet<>();
        for (Profile p : existing) {
            names.add(p.name.toLowerCase(Locale.ROOT));
            routes.add(identity(p));
        }
        List<Profile> fresh = new ArrayList<>();
        importProfiles: for (Profile p : coming) {
            String name = p.name;
            for (int copy=2; names.contains(name.toLowerCase(Locale.ROOT)); ++copy) {
                if (routes.contains(identity(name,p))) continue importProfiles;
                String suffix = " (" + copy + ")";
                int limit = Math.min(p.name.length(),80-suffix.length());
                if (limit > 0 && Character.isHighSurrogate(p.name.charAt(limit-1))) limit--;
                name = p.name.substring(0,limit) + suffix;
            }
            if (fresh.size()+existing.size() >= MAX_PROFILES)
                throw new IllegalArgumentException("Import would exceed " + MAX_PROFILES + " profiles");
            Profile next = Profile.parse(name,p.command,Integer.toString(p.localPort));
            fresh.add(next);
            names.add(name.toLowerCase(Locale.ROOT));
            routes.add(identity(next));
        }
        return fresh;
    }
    private static String identity(Profile p) {
        return identity(p.name,p);
    }
    private static String identity(String name,Profile p) {
        return name.toLowerCase(Locale.ROOT) + "\n" + p.command + "\n" + p.localPort;
    }
}
