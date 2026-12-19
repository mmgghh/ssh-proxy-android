package ir.mmgghh.sshproxy;

import java.util.*;

public final class RoutePreferenceSmoke {
    public static void main(String[] args) {
        String first=RoutePreference.newId(), second=RoutePreference.newId();
        if (!RoutePreference.validId(first) || first.equals(second) || RoutePreference.validId("same name"))
            throw new AssertionError("Invalid profile identity");
        if (RoutePreference.remembered(first).equals(RoutePreference.remembered(second))
            || RoutePreference.selected(first,RoutePreference.INCLUDE).equals(RoutePreference.selected(first,RoutePreference.EXCLUDE)))
            throw new AssertionError("Route settings collide");
        if (RoutePreference.mode(99)!=RoutePreference.UNKNOWN
            || !RoutePreference.describe(RoutePreference.INCLUDE,0,1080).contains("choose apps")
            || RoutePreference.describe(RoutePreference.SOCKS,0,8080).contains("VPN"))
            throw new AssertionError("Invalid or local-only route presented as a VPN");
        if (!RoutePreference.matchesApp("SSH Proxy","ir.mmgghh.sshproxy"," ssh ")
            || !RoutePreference.matchesApp("SSH Proxy","ir.mmgghh.sshproxy","IR.MMGGHH")
            || RoutePreference.matchesApp("SSH Proxy","ir.mmgghh.sshproxy","other"))
            throw new AssertionError("App search ignored a label or package filter");
        List<String> priority=Arrays.asList("a","b","c","d","e");
        Set<String> saved=new HashSet<>(Arrays.asList("c","a","b","removed"));
        assert new ArrayList<>(RoutePreference.restoreSelection(priority,saved,4)).equals(Arrays.asList("a","b","c"));
        assert RoutePreference.restoreSelection(priority,Collections.emptySet(),4).isEmpty();
        assert new ArrayList<>(RoutePreference.restoreSelection(priority,new HashSet<>(priority),4)).equals(Arrays.asList("a","b","c","d"));
        assert new ArrayList<>(RoutePreference.restoreSelection(Arrays.asList("c","b","a"),saved,4)).equals(Arrays.asList("c","b","a"));
        Map<String,String> names=new HashMap<>();
        names.put("app.a","Alpha"); names.put("app.b","Beta"); names.put("app.c","Gamma");
        List<String> sorted=Arrays.asList("app.a","app.b","app.c");
        Set<String> checked=new HashSet<>(Arrays.asList("app.c","app.b"));
        assert RoutePreference.matchingApps(sorted,names,checked,"").equals(Arrays.asList("app.b","app.c","app.a"));
        assert RoutePreference.matchingApps(sorted,names,checked,"alpha").equals(Collections.singletonList("app.a"));
        assert checked.equals(new HashSet<>(Arrays.asList("app.c","app.b")));
        checked.remove("app.b");
        assert RoutePreference.matchingApps(sorted,names,checked,"APP.").equals(Arrays.asList("app.c","app.a","app.b"));
        System.out.println("PASS: restore three selections in profile priority; prune deleted IDs; sort checked apps before unchecked without changing search selections.");
        System.out.println("PASS: routing preferences are scoped by immutable profile IDs and unknown/include modes never default to VPN-all");
    }
}
