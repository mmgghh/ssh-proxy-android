package ir.mmgghh.sshproxy;

import com.jcraft.jsch.Logger;
import java.util.ArrayDeque;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Only explicitly interpreted events are retained. Never copy raw library messages. */
final class Diagnostics {
    private static final String ALG = "(?:ssh-(?:rsa|dss|ed25519|ed448)|rsa-sha2-(?:256|512)|ecdsa-sha2-nistp(?:256|384|521))(?:-cert-v01@openssh\\.com)?";
    private static final String AUTH = "(?:publickey|password|keyboard-interactive|hostbased|gssapi-with-mic|none)";
    private static final Pattern ALGORITHM = Pattern.compile("^" + ALG + "$");
    private static final Pattern SERVER_METHODS = Pattern.compile("(?:Auth fail for methods ')((" + AUTH + ")(?:," + AUTH + ")*|)'.*");
    private static final Pattern NEXT = Pattern.compile("^Next authentication method: (" + AUTH + ")$");
    private static final Pattern SUCCESS = Pattern.compile("^Authentication succeeded \\((" + AUTH + ")\\)\\.$");
    private static final Pattern KEY = Pattern.compile("^(" + ALG + ") (preauth success|preauth failure|signature failure|auth success|auth failure)$");
    private static final Pattern UNAVAILABLE = Pattern.compile("^(" + ALG + ") (?:is not available\\.|not available for identity .+|cannot be used as public key type for identity .+)$");
    private final ArrayDeque<String> lines = new ArrayDeque<>();
    private long began = System.nanoTime();

    synchronized void reset() { lines.clear(); began = System.nanoTime(); }
    synchronized void add(String role, String verifiedEvent) {
        if (lines.size() >= 120) lines.removeFirst();
        long elapsed = (System.nanoTime() - began) / 1000000000;
        lines.addLast("+" + elapsed + "s " + role + ": " + verifiedEvent);
    }
    synchronized boolean hasEvents() { return !lines.isEmpty(); }
    synchronized String export() {
        StringBuilder text = new StringBuilder("SSH Proxy 0.4.1 diagnostic log\n");
        for (String line : lines) text.append(line).append('\n');
        return text.toString();
    }
    static String algorithm(String guess) {
        return guess != null && ALGORITHM.matcher(guess).matches() ? guess : "other or unknown";
    }
    static String serverMethods(String reason) {
        if (reason == null) return null;
        Matcher m = SERVER_METHODS.matcher(reason);
        return m.matches() ? (m.group(1).isEmpty() ? "none" : m.group(1)) : null;
    }
    Logger logger(String role) {
        return new Logger() {
            @Override public boolean isEnabled(int level) { return level >= DEBUG; }
            @Override public void log(int level, String message) {
                if (message == null || message.length() > 300) return;
                Matcher m = NEXT.matcher(message);
                if (m.matches()) { add(role,"Trying " + m.group(1)); return; }
                m = SUCCESS.matcher(message);
                if (m.matches()) { add(role,"Authenticated using " + m.group(1)); return; }
                m = KEY.matcher(message);
                if (m.matches()) {
                    String meaning;
                    switch (m.group(2)) {
                        case "preauth success": meaning = "server accepted the public-key probe"; break;
                        case "preauth failure": meaning = "server rejected the public-key probe"; break;
                        case "signature failure": meaning = "device could not sign with the private key"; break;
                        case "auth success": meaning = "server accepted the signed login"; break;
                        default: meaning = "server rejected the signed login";
                    }
                    add(role,m.group(1) + " · " + meaning);
                    return;
                }
                m = UNAVAILABLE.matcher(message);
                if (m.matches()) add(role,m.group(1) + " is unavailable for this SSH client or key");
            }
        };
    }
}
