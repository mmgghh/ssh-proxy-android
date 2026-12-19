package ir.mmgghh.sshproxy;

import java.util.*;

/** Device-local connection policy is keyed by profile identity, not its editable name. */
final class RoutePreference {
    static final int UNKNOWN=-1, ALL=0, INCLUDE=1, EXCLUDE=2, SOCKS=3;
    private RoutePreference() {}

    static String newId() { return UUID.randomUUID().toString(); }
    static boolean validId(String id) {
        try { return id != null && id.length()==36 && UUID.fromString(id).toString().equals(id); }
        catch (IllegalArgumentException e) { return false; }
    }
    static int mode(int raw) { return raw>=ALL && raw<=SOCKS ? raw : UNKNOWN; }
    static String remembered(String id) { return "route:" + id; }
    static String selected(String id,int mode) { return "apps:" + id + ":" + mode; }
    static String legacy(String profileName,int mode) { return mode + ":" + profileName; }

    static boolean matchesApp(String label,String packageName,String query) {
        String q=query.trim().toLowerCase(Locale.ROOT);
        return q.isEmpty() || label.toLowerCase(Locale.ROOT).contains(q)
            || packageName.toLowerCase(Locale.ROOT).contains(q);
    }

    static Set<String> restoreSelection(List<String> priority, Set<String> saved, int maxProfiles) {
        Set<String> restored=new LinkedHashSet<>();
        for (String id:priority) {
            if (restored.size()>=maxProfiles) break;
            if (saved.contains(id)) restored.add(id);
        }
        return restored;
    }

    /** Preserve alphabetical order within each group, and never mutate the selection on search. */
    static List<String> matchingApps(List<String> sortedPackages, Map<String,String> labels,
                                     Set<String> checked, String query) {
        List<String> first=new ArrayList<>(), rest=new ArrayList<>();
        for (String pkg:sortedPackages) if (matchesApp(labels.get(pkg),pkg,query)) {
            (checked.contains(pkg) ? first : rest).add(pkg);
        }
        first.addAll(rest);
        return first;
    }

    static String describe(int mode,int count,int port) {
        switch (mode) {
            case ALL: return "TCP VPN · all apps";
            case INCLUDE: return count<=0 ? "TCP VPN · choose apps before connecting"
                : "TCP VPN · " + count + (count==1 ? " included app" : " included apps");
            case EXCLUDE: return count<=0 ? "TCP VPN · all apps (none excluded)"
                : "TCP VPN · " + count + (count==1 ? " excluded app" : " excluded apps");
            case SOCKS: return "SOCKS5 only · 127.0.0.1:" + port;
            default: return "Choose a routing mode";
        }
    }
}
