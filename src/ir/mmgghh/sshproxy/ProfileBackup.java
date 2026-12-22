package ir.mmgghh.sshproxy;

import org.json.*;
import java.util.*;
import java.nio.charset.*;
import java.nio.ByteBuffer;
import java.util.regex.Pattern;

final class ProfileBackup {
    static final int MAX_BYTES = 1048576;
    static final int MAX_PROFILES = 200;
    static final String FORMAT = "ssh-proxy-profiles";
    static final int DEFAULT_LOCAL_PORT = 1080;
    private static final int MAX_PACKAGES = 10000;
    // Android permits the platform package "android" as well as dotted application IDs.
    private static final Pattern PACKAGE = Pattern.compile("[A-Za-z][A-Za-z0-9_]*(?:\\.[A-Za-z][A-Za-z0-9_]*)*");

    static final class Document {
        final int version;
        final List<Entry> entries;
        final DirectConfig direct;
        Document(List<Entry> entries, DirectConfig direct) { this(2, entries, direct); }
        private Document(int version, List<Entry> entries, DirectConfig direct) {
            this.version = version;
            this.entries = Collections.unmodifiableList(new ArrayList<>(entries));
            this.direct = direct;
        }
    }

    static final class Entry {
        final Profile profile;
        final Routing routing;
        final Boolean vpnLocalSocks;
        final boolean localPortIncluded;
        Entry(Profile profile, Routing routing, Boolean vpnLocalSocks) {
            this(profile, routing, vpnLocalSocks, true);
        }
        Entry(Profile profile, Routing routing, Boolean vpnLocalSocks, boolean localPortIncluded) {
            this.profile = Objects.requireNonNull(profile);
            this.routing = routing;
            this.vpnLocalSocks = vpnLocalSocks;
            this.localPortIncluded = localPortIncluded;
        }
    }

    static final class Routing {
        final int mode;
        final Set<String> included, excluded;
        final boolean selected;
        Routing(int mode, Set<String> included, Set<String> excluded, boolean selected) {
            this.mode = mode;
            this.included = Collections.unmodifiableSet(new LinkedHashSet<>(included));
            this.excluded = Collections.unmodifiableSet(new LinkedHashSet<>(excluded));
            this.selected = selected;
        }
    }

    static final class DirectConfig {
        final boolean enabled;
        final Set<String> packages;
        DirectConfig(boolean enabled, Set<String> packages) {
            this.enabled = enabled;
            this.packages = Collections.unmodifiableSet(new LinkedHashSet<>(packages));
        }
    }

    static byte[] writeDocument(Document document) throws JSONException {
        if (document.entries.size() > MAX_PROFILES) throw new JSONException("Too many profiles");
        JSONArray profiles = new JSONArray();
        for (Entry entry : document.entries) {
            Profile p = entry.profile;
            JSONObject item = new JSONObject().put("name", p.name).put("connection", p.command);
            if (entry.localPortIncluded) item.put("localPort", p.localPort);
            if (entry.vpnLocalSocks != null) {
                if (!entry.localPortIncluded) throw new JSONException("VPN SOCKS option requires a local port");
                item.put("vpnLocalSocks", entry.vpnLocalSocks);
            }
            if (entry.routing != null) {
                Routing r = entry.routing;
                checkMode(r.mode);
                item.put("routing", new JSONObject().put("mode", r.mode)
                    .put("included", writePackages(r.included)).put("excluded", writePackages(r.excluded))
                    .put("selected", r.selected));
            }
            profiles.put(item);
        }
        JSONObject root = new JSONObject().put("format", FORMAT).put("version", 2).put("profiles", profiles);
        if (document.direct != null) root.put("direct", new JSONObject().put("enabled", document.direct.enabled)
            .put("packages", writePackages(document.direct.packages)));
        byte[] encoded = (root.toString(2) + "\n").getBytes(StandardCharsets.UTF_8);
        if (encoded.length > MAX_BYTES) throw new JSONException("Backup is too large");
        return encoded;
    }

    static Document readDocument(byte[] json) throws JSONException {
        if (json == null || json.length > MAX_BYTES) throw new JSONException("Backup is too large");
        final String text;
        try {
            text = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(json)).toString();
        } catch (CharacterCodingException e) {
            throw new JSONException("Backup is not valid UTF-8");
        }
        JSONObject root = new StrictJson(text).read();
        if (!FORMAT.equals(root.get("format"))) throw new JSONException("Unsupported SSH Proxy backup format");
        int version = integer(root, "version");
        if (version == 1) {
            List<Entry> entries = new ArrayList<>();
            for (Profile p : read(json)) entries.add(new Entry(p, null, null));
            return new Document(1, entries, null);
        }
        if (version != 2) throw new JSONException("Unsupported SSH Proxy backup version");
        fields(root, "format", "version", "profiles", "direct");
        JSONArray profiles = root.getJSONArray("profiles");
        if (profiles.length() > MAX_PROFILES) throw new JSONException("Too many profiles");

        List<Entry> entries = new ArrayList<>();
        for (int i = 0; i < profiles.length(); i++) {
            JSONObject item = profiles.getJSONObject(i);
            fields(item, "name", "connection", "localPort", "routing", "vpnLocalSocks");
            boolean portIncluded = item.has("localPort");
            int port = portIncluded ? integer(item, "localPort") : DEFAULT_LOCAL_PORT;
            Boolean socks = item.has("vpnLocalSocks") ? bool(item, "vpnLocalSocks") : null;
            if (socks != null && !portIncluded) throw new JSONException("VPN SOCKS option requires a local port");
            String name = string(item, "name"), command = string(item, "connection");
            Profile p;
            try {
                p = Profile.parse(name, command, Integer.toString(port));
            } catch (IllegalArgumentException e) {
                throw new JSONException("Invalid connection settings in profile " + (i + 1));
            }
            if (!p.command.equals(command) || !p.name.equals(name))
                throw new JSONException("Noncanonical connection settings in profile " + (i + 1));
            Routing routing = null;
            if (item.has("routing")) {
                JSONObject r = item.getJSONObject("routing");
                fields(r, "mode", "included", "excluded", "selected");
                int mode = integer(r, "mode");
                checkMode(mode);
                routing = new Routing(mode, readPackages(r.getJSONArray("included")),
                    readPackages(r.getJSONArray("excluded")), bool(r, "selected"));
            }
            entries.add(new Entry(p, routing, socks, portIncluded));
        }
        DirectConfig direct = null;
        if (root.has("direct")) {
            JSONObject d = root.getJSONObject("direct");
            fields(d, "enabled", "packages");
            direct = new DirectConfig(bool(d, "enabled"), readPackages(d.getJSONArray("packages")));
        }
        return new Document(entries, direct);
    }

    private static void fields(JSONObject item, String... allowed) throws JSONException {
        Set<String> names = new HashSet<>(Arrays.asList(allowed));
        for (Iterator<String> it = item.keys(); it.hasNext();) {
            if (!names.contains(it.next())) throw new JSONException("Unknown backup field");
        }
    }
    private static int integer(JSONObject item, String name) throws JSONException {
        Object value = item.get(name);
        if (!(value instanceof Integer)) throw new JSONException("Expected an integer: " + name);
        return (Integer) value;
    }
    private static boolean bool(JSONObject item, String name) throws JSONException {
        Object value = item.get(name);
        if (!(value instanceof Boolean)) throw new JSONException("Expected a boolean: " + name);
        return (Boolean) value;
    }
    private static String string(JSONObject item, String name) throws JSONException {
        Object value = item.get(name);
        if (!(value instanceof String)) throw new JSONException("Expected a string: " + name);
        return (String) value;
    }
    private static void checkMode(int mode) throws JSONException {
        if (mode != RoutePreference.UNKNOWN && RoutePreference.mode(mode) == RoutePreference.UNKNOWN)
            throw new JSONException("Invalid routing mode");
    }
    private static String checkPackage(Object pkg) throws JSONException {
        if (!(pkg instanceof String) || ((String) pkg).length() > 255 || !PACKAGE.matcher((String) pkg).matches())
            throw new JSONException("Invalid Android package name");
        return (String) pkg;
    }
    private static JSONArray writePackages(Set<String> packages) throws JSONException {
        if (packages.size() > MAX_PACKAGES) throw new JSONException("Too many Android packages");
        List<String> sorted = new ArrayList<>(packages.size());
        for (String pkg : packages) sorted.add(checkPackage(pkg));
        Collections.sort(sorted);
        JSONArray result = new JSONArray();
        for (String pkg : sorted) result.put(pkg);
        return result;
    }
    private static Set<String> readPackages(JSONArray array) throws JSONException {
        if (array.length() > MAX_PACKAGES) throw new JSONException("Too many Android packages");
        Set<String> result = new LinkedHashSet<>();
        for (int i = 0; i < array.length(); ++i)
            if (!result.add(checkPackage(array.get(i)))) throw new JSONException("Duplicate Android package");
        return result;
    }

    /** Android's org.json parser accepts non-JSON syntax and overrides duplicate keys. */
    private static final class StrictJson {
        private static final Pattern NUMBER = Pattern.compile("-?(?:0|[1-9][0-9]*)(?:[.][0-9]+)?(?:[eE][+-]?[0-9]+)?");
        private final String input;
        private int index;
        StrictJson(String input) { this.input = input; }

        JSONObject read() throws JSONException {
            Object value = value(0);
            skip();
            if (!(value instanceof JSONObject) || index != input.length()) throw invalid();
            return (JSONObject) value;
        }

        private Object value(int depth) throws JSONException {
            if (depth > 8) throw invalid();
            skip();
            if (index >= input.length()) throw invalid();
            char c = input.charAt(index);
            if (c == '{') {
                index++;
                JSONObject result = new JSONObject();
                if (take('}')) return result;
                do {
                    skip();
                    String name = quoted();
                    if (result.has(name) || !take(':')) throw invalid();
                    result.put(name, value(depth + 1));
                } while (take(','));
                if (!take('}')) throw invalid();
                return result;
            }
            if (c == '[') {
                index++;
                JSONArray result = new JSONArray();
                if (take(']')) return result;
                do { result.put(value(depth + 1)); } while (take(','));
                if (!take(']')) throw invalid();
                return result;
            }
            if (c == '"') return quoted();
            if (input.startsWith("true", index)) { index += 4; return Boolean.TRUE; }
            if (input.startsWith("false", index)) { index += 5; return Boolean.FALSE; }
            if (input.startsWith("null", index)) { index += 4; return JSONObject.NULL; }
            java.util.regex.Matcher number = NUMBER.matcher(input).region(index, input.length());
            if (!number.lookingAt()) throw invalid();
            String token = number.group();
            index = number.end();
            try { return Integer.valueOf(token); }
            catch (NumberFormatException ignored) {
                // Duplicate semantics remain defined; schema's integer fields reject this sentinel.
                return new Object();
            }
        }

        private String quoted() throws JSONException {
            if (index >= input.length() || input.charAt(index++) != '"') throw invalid();
            StringBuilder result = new StringBuilder();
            while (index < input.length()) {
                char c = input.charAt(index++);
                if (c == '"') {
                    for (int i = 0; i < result.length(); i++) {
                        char ch = result.charAt(i);
                        if (Character.isHighSurrogate(ch)) {
                            if (++i >= result.length() || !Character.isLowSurrogate(result.charAt(i))) throw invalid();
                        } else if (Character.isLowSurrogate(ch)) throw invalid();
                    }
                    return result.toString();
                }
                if (c < 0x20) throw invalid();
                if (c == '\\') {
                    if (index == input.length()) throw invalid();
                    switch (input.charAt(index++)) {
                        case '"': c = '"'; break;
                        case '\\': c = '\\'; break;
                        case '/': c = '/'; break;
                        case 'b': c = '\b'; break;
                        case 'f': c = '\f'; break;
                        case 'n': c = '\n'; break;
                        case 'r': c = '\r'; break;
                        case 't': c = '\t'; break;
                        case 'u':
                            int code = 0;
                            for (int j = 0; j < 4; j++) {
                                if (index == input.length()) throw invalid();
                                char digit = input.charAt(index++);
                                int n = digit >= '0' && digit <= '9' ? digit - '0'
                                    : digit >= 'a' && digit <= 'f' ? digit - 'a' + 10
                                    : digit >= 'A' && digit <= 'F' ? digit - 'A' + 10 : -1;
                                if (n < 0) throw invalid();
                                code = code * 16 + n;
                            }
                            c = (char) code;
                            break;
                        default: throw invalid();
                    }
                }
                result.append(c);
            }
            throw invalid();
        }

        private void skip() {
            while (index < input.length() && " \t\r\n".indexOf(input.charAt(index)) >= 0) index++;
        }
        private boolean take(char c) {
            skip();
            if (index == input.length() || input.charAt(index) != c) return false;
            index++;
            return true;
        }
        private JSONException invalid() { return new JSONException("Invalid backup JSON at character " + index); }
    }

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
