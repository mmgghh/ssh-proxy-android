package ir.mmgghh.sshproxy;

final class GuidedProfileSmoke {
    public static void main(String[] args) {
        Profile simple=GuidedProfileValues.build("mg","example.com","22",false,"","","","1080");
        check(simple.command.equals("ssh mg@example.com") && simple.jump==null && simple.localPort==1080,
            "Direct profile");
        Profile old=GuidedProfileValues.read("ssh -NT -J [2001:db8::2]:2201 -p 2222 -D localhost:18080 mg@[2001:db8::1]","1080");
        Profile edited=GuidedProfileValues.build(old.target.user,old.target.host,String.valueOf(old.target.port),true,
            old.jump.user,old.jump.host,String.valueOf(old.jump.port),String.valueOf(old.localPort));
        check(edited.command.equals("ssh -J mg@[2001:db8::2]:2201 mg@[2001:db8::1]:2222") &&
            edited.localPort==18080 && edited.command.equals(old.command),
            "Raw options canonicalize without losing the destination, jump, or local port");
        Profile scoped=GuidedProfileValues.build("mg","fe80::abcd%wlan0","22",false,"","","","1080");
        check(scoped.command.equals("ssh mg@[fe80::abcd%wlan0]"),"Retain IPv6 scope");
        Profile mapped=GuidedProfileValues.build("mg","[::ffff:192.0.2.1]","22",false,"","","","1080");
        check(mapped.target.host.equals("::ffff:192.0.2.1"),"Accept IPv4-mapped IPv6");
        bad(() -> GuidedProfileValues.build("","example.com","22",false,"","","","1080"));
        bad(() -> GuidedProfileValues.build("mg","abcd:1","22",false,"","","","1080"));
        bad(() -> GuidedProfileValues.build("mg","[example.com]","22",false,"","","","1080"));
        bad(() -> GuidedProfileValues.build("mg","host:22","22",false,"","","","1080"));
        bad(() -> GuidedProfileValues.build("mg","example.com","65536",false,"","","","1080"));
        bad(() -> GuidedProfileValues.build("mg","example.com","22",true,"mg","EXAMPLE.com","22","1080"));
        bad(() -> GuidedProfileValues.build("mg","example.com","22",false,"","","","80"));
        bad(() -> GuidedProfileValues.read("ssh -L 1080:example.com:80 mg@example.com","1080"));
        bad(() -> GuidedProfileValues.read("ssh mg@example.com; test","1080"));
        System.out.println("PASS: guided profile round-trips supported SSH options, preserves ports, and validates IPv6.");
    }

    private static void bad(Runnable work) {
        try { work.run(); }
        catch (IllegalArgumentException expected) { return; }
        throw new AssertionError("Invalid guided profile was accepted");
    }

    private static void check(boolean pass,String what) {
        if (!pass) throw new AssertionError(what);
    }
}
