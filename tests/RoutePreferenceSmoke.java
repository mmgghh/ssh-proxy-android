package ir.mmgghh.sshproxy;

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
        System.out.println("PASS: routing preferences are scoped by immutable profile IDs and unknown/include modes never default to VPN-all");
    }
}
