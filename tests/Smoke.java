package ir.mmgghh.sshproxy;
import java.io.*;
import java.nio.file.*;
public class Smoke {
    public static void main(String[] args) throws Exception {
        byte[] key = args.length >= 5 ? Files.readAllBytes(Paths.get(args[4])) : null;
        Diagnostics log = new Diagnostics();
        try (Tunnel t = new Tunnel(log)) {
            Thread control = new Thread(() -> {
                try { System.in.read(); t.close(); } catch (IOException ignored) {}
            });
            control.setDaemon(true);
            control.start();
            t.run("127.0.0.1", Integer.parseInt(args[0]), "test", args[1], key == null ? "loopback-only-test" : (args.length == 6 ? args[5] : ""),
                  key, Integer.parseInt(args[2]), s -> System.out.println("READY " + s));
        } finally {
            if ("1".equals(System.getenv("DIAGNOSTICS_TEST"))) System.out.print(log.export());
        }
    }
}
