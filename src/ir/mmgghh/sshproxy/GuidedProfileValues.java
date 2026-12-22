package ir.mmgghh.sshproxy;

import java.net.InetAddress;
import java.net.UnknownHostException;

/** Projects the guided fields into the same validated format as the raw SSH editor. */
final class GuidedProfileValues {
    private GuidedProfileValues() {}

    static Profile read(String command,String localPort) {
        return Profile.parse("Guided profile",command,localPort);
    }

    static Profile build(String user,String host,String sshPort,boolean useJump,
                         String jumpUser,String jumpHost,String jumpPort,String localPort) {
        String target=endpoint(user,host,sshPort,"Destination");
        String jump=useJump ? "-J "+endpoint(jumpUser,jumpHost,jumpPort,"Jump host")+" " : "";
        return read("ssh "+jump+target,localPort);
    }

    private static String endpoint(String user,String host,String port,String role) {
        user=user.trim();
        host=host.trim();
        port=port.trim();
        if (!user.matches("[^\\s@,/:]+")) throw new IllegalArgumentException(role+": enter an SSH username.");
        if (!port.matches("[0-9]{1,5}") || Integer.parseInt(port)<1 || Integer.parseInt(port)>65535)
            throw new IllegalArgumentException(role+": SSH port must be 1–65535.");
        boolean bracketed=host.startsWith("[") && host.endsWith("]");
        if (bracketed) host=host.substring(1,host.length()-1);
        boolean ipv6=host.contains(":");
        if (ipv6) {
            String[] scoped=host.split("%",-1);
            // The colon and character check restrict the parser to an IP literal;
            // it does not look up a hostname. Scope names are retained as typed.
            if (scoped.length>2 || !scoped[0].matches("[0-9A-Fa-f:.]+")
                    || (scoped.length==2 && !scoped[1].matches("[A-Za-z0-9._-]+")))
                throw new IllegalArgumentException(role+": enter a valid IPv6 address, without a port.");
            try { InetAddress.getByName(scoped[0]); }
            catch (UnknownHostException e) {
                throw new IllegalArgumentException(role+": enter a valid IPv6 address, without a port.");
            }
        } else if (bracketed || !host.matches("[A-Za-z0-9._-]+") || host.startsWith("-")) {
            throw new IllegalArgumentException(role+": enter a hostname or IP address, without a port.");
        }
        return user+"@"+(ipv6 ? "["+host+"]" : host)+":"+port;
    }
}
