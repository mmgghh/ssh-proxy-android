package ir.mmgghh.sshproxy;

import java.util.*;

/** UID is the finest app identity Android exposes to a VPN. */
final class AppProfileRoutes {
    static final class Rule {
        private final int mode;
        private final Set<Integer> uids;

        Rule(int mode, Collection<Integer> uids) {
            if (mode<RoutePreference.ALL || mode>RoutePreference.EXCLUDE)
                throw new IllegalArgumentException("Invalid VPN scope.");
            this.mode=mode;
            this.uids=new HashSet<>(uids);
            for (int uid:this.uids) if (uid<0)
                throw new IllegalArgumentException("An app UID is unavailable.");
        }

        boolean matches(int uid) {
            return mode==RoutePreference.ALL
                || (mode==RoutePreference.INCLUDE ? uids.contains(uid) : !uids.contains(uid));
        }
    }

    private final List<Rule> rules;
    private final Map<Integer,Integer> explicitRoutes=new HashMap<>();
    private final int defaultProfile;
    private final int dnsProfile;
    private final Set<Integer> direct;

    AppProfileRoutes(List<Rule> rules,int dnsProfile,Collection<Integer> direct) {
        if (rules.isEmpty() || dnsProfile<0 || dnsProfile>=rules.size())
            throw new IllegalArgumentException("Select profiles and a DNS profile.");
        this.rules=new ArrayList<>(rules);
        this.dnsProfile=dnsProfile;
        this.direct=new HashSet<>(direct);
        int other=-1;
        for (int i=0;i<rules.size();i++) {
            Rule rule=rules.get(i);
            if (other<0 && rule.mode!=RoutePreference.INCLUDE) other=i;
            for (int uid:rule.uids) explicitRoutes.putIfAbsent(uid,match(uid));
        }
        defaultProfile=other;
    }

    private int match(int uid) {
        for (int i=0;i<rules.size();i++) if (rules.get(i).matches(uid)) return i;
        return -1;
    }

    int profile(int uid,boolean resolver) {
        if (direct.contains(uid)) return -1;
        int route=uid<0 ? -1 : explicitRoutes.getOrDefault(uid,defaultProfile);
        // Unknown ownership on the configured DNS destinations can be Android’s
        // shared resolver. A known, unassigned UID is never eligible for this fallback.
        return route>=0 ? route : resolver && uid<0 ? dnsProfile : -1;
    }
}
