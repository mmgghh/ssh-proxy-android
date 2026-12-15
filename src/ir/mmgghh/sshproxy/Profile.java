package ir.mmgghh.sshproxy;

import java.util.*;

final class Profile {
    final String name, command;
    final Endpoint target, jump;
    final int localPort;
    private Profile(String name, String command, Endpoint target, Endpoint jump, int localPort) {
        this.name = name; this.command = command; this.target = target; this.jump = jump; this.localPort = localPort;
    }
    static Profile parse(String name, String text, String portDefault) {
        name = name.trim();
        if (name.isEmpty() || name.length() > 80) throw new IllegalArgumentException("Enter a profile name (up to 80 characters).");
        text = text.trim();
        if (text.isEmpty() || text.length() > 512 || text.matches("(?s).*[;&|<>`$\\\\\"'].*"))
            throw new IllegalArgumentException("Enter SSH connection options only, not a shell command.");
        String[] parts = text.split("\\s+");
        int idx = parts[0].equals("ssh") ? 1 : 0;
        String jump = null, target = null;
        int targetPort = 22;
        int port = parsePort(portDefault, true);
        boolean hasPort = false, hasDynamic = false;
        while (idx < parts.length) {
            String p = parts[idx++];
            if (p.equals("-N") || p.equals("-T") || p.equals("-NT") || p.equals("-TN")) continue;
            if (p.equals("-J") || p.equals("-p") || p.equals("-D")) {
                if (idx == parts.length) throw new IllegalArgumentException(p + " needs a value.");
                String value = parts[idx++];
                if (p.equals("-J")) {
                    if (jump != null || value.contains(",")) throw new IllegalArgumentException("This version supports one jump host.");
                    jump = value;
                } else if (p.equals("-p")) {
                    if (hasPort) throw new IllegalArgumentException("Use -p once.");
                    hasPort = true; targetPort = parsePort(value, false);
                } else {
                    if (hasDynamic) throw new IllegalArgumentException("Use -D once.");
                    hasDynamic = true;
                    if (value.startsWith("127.0.0.1:")) value = value.substring("127.0.0.1:".length());
                    else if (value.startsWith("localhost:")) value = value.substring("localhost:".length());
                    if (value.contains(":")) throw new IllegalArgumentException("The SOCKS listener is restricted to 127.0.0.1.");
                    port = parsePort(value, true);
                }
            } else if (p.startsWith("-")) {
                throw new IllegalArgumentException("Unsupported SSH option: " + p + ". Use -J, -p or -D.");
            } else if (target == null) target = p;
            else throw new IllegalArgumentException("Enter one destination. Remote commands are not supported.");
        }
        if (target == null) throw new IllegalArgumentException("Enter the destination as user@host.");
        Endpoint endpoint = Endpoint.parse(target, targetPort);
        if (hasPort && endpoint.port != targetPort) throw new IllegalArgumentException("Use -p or a port on the destination, not conflicting ports.");
        Endpoint gateway = jump == null ? null : Endpoint.parse(jump.contains("@") ? jump : endpoint.user + "@" + jump, 22);
        if (gateway != null && gateway.key().equals(endpoint.key()))
            throw new IllegalArgumentException("The jump host and destination must be different endpoints.");
        String canonical = "ssh " + (gateway == null ? "" : "-J " + gateway.display() + " ") + endpoint.display();
        return new Profile(name,canonical,endpoint,gateway,port);
    }
    private static int parsePort(String text, boolean local) {
        try {
            int p = Integer.parseInt(text.trim());
            if (p >= (local ? 1024 : 1) && p <= 65535) return p;
        } catch (NumberFormatException ignored) {}
        throw new IllegalArgumentException(local ? "SOCKS port must be 1024–65535." : "SSH port must be 1–65535.");
    }
}
