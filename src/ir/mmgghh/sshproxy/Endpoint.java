package ir.mmgghh.sshproxy;

import java.util.Locale;

final class Endpoint {
    final String user, host;
    final int port;
    Endpoint(String user, String host, int port) {
        this.user = user; this.host = host; this.port = port;
        if (!user.matches("[^\\s@,/:]+") || !host.matches("[A-Za-z0-9._:%-]+")
                || host.startsWith("-") || port < 1 || port > 65535)
            throw new IllegalArgumentException("Use user@host or user@host:port.");
    }
    String key() { return "[" + host.toLowerCase(Locale.ROOT) + "]:" + port; }
    String display() { return user + "@" + (host.contains(":") ? "[" + host + "]" : host) + (port == 22 ? "" : ":" + port); }

    static Endpoint parse(String text, int defaultPort) {
        int at = text.indexOf('@');
        if (at < 1) throw new IllegalArgumentException("Include the SSH username: user@host.");
        String u = text.substring(0, at), h = text.substring(at + 1);
        int p = defaultPort;
        try {
            if (h.startsWith("[")) {
                int end = h.indexOf(']');
                if (end < 0 || (end + 1 < h.length() && h.charAt(end + 1) != ':'))
                    throw new IllegalArgumentException("Use brackets for IPv6: user@[address]:port.");
                if (end + 1 < h.length()) p = Integer.parseInt(h.substring(end + 2));
                h = h.substring(1, end);
            } else if (h.indexOf(':') != h.lastIndexOf(':')) {
                throw new IllegalArgumentException("Use brackets around IPv6 addresses.");
            } else if (h.indexOf(':') >= 0) {
                int colon = h.indexOf(':');
                p = Integer.parseInt(h.substring(colon + 1)); h = h.substring(0, colon);
            }
        } catch (NumberFormatException e) { throw new IllegalArgumentException("SSH port must be a number from 1 to 65535."); }
        return new Endpoint(u, h, p);
    }
}
