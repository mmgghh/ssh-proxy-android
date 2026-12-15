package ir.mmgghh.sshproxy;
import java.io.*;
public class RouteSmoke {
    public static void main(String[] args) throws Exception {
        Profile p = Profile.parse("Test","ssh -NT -D 127.0.0.1:7654 -J jump.test:2201 target@destination.test -p 2222","1080");
        if (p.localPort != 7654 || p.jump.port != 2201 || p.target.port != 2222 || !p.jump.user.equals("target"))
            throw new AssertionError("incorrect SSH-like options");
        if (!Profile.parse(p.name,p.command,Integer.toString(p.localPort)).target.display().equals(p.target.display()))
            throw new AssertionError("profile could not round trip");
        for (String invalid : new String[]{"ssh -J a@b,c@d target@dest","ssh -D 0.0.0.0:1080 target@dest",
            "ssh target@dest uptime","ssh -o StrictHostKeyChecking=no target@dest","ssh target@dest; date"}) {
            try { Profile.parse("X",invalid,"1080"); throw new AssertionError("Accepted: " + invalid); }
            catch (IllegalArgumentException expected) {}
        }
        Reconnect retry = new Reconnect();
        for (int delay : new int[]{2,4,8,16,30,30})
            if (retry.nextDelay(0) != delay) throw new AssertionError("backoff");
        if (retry.nextDelay(30000) != 2) throw new AssertionError("backoff didn't reset");
        if (args.length == 0) { System.out.println("PASS profile parser, validation, and backoff"); return; }
        if (args.length == 7) {
            ed25519(args);
            return;
        }
        Tunnel.Login jump = new Tunnel.Login(new Endpoint("test","127.0.0.1",Integer.parseInt(args[0])),"loopback-only-test",null);
        Tunnel.Login target = new Tunnel.Login(new Endpoint("test","destination.invalid",Integer.parseInt(args[1])),"loopback-only-test",null);
        int port = Integer.parseInt(args[2]);
        final boolean shouldRetry = args.length == 6;
        if (!shouldRetry) {
            try (Tunnel t = new Tunnel()) {
                t.run(target,jump,port,(endpoint,role,presented) -> {
                    System.out.println("VERIFY " + role + " " + endpoint.key() + " " + presented);
                    return presented.equals("Jump host".equals(role) ? args[3] : args[4]);
                }, s -> System.out.println("READY " + s));
            }
            return;
        }
        Profile test = Profile.parse("Test","ssh -J " + jump.endpoint.display() + " " + target.endpoint.display(),Integer.toString(port));
        ConnectionLoop supervisor = new ConnectionLoop();
        Thread control = new Thread(() -> {
            try { System.in.read(); supervisor.stop(); } catch (IOException ignored) {}
        });
        control.setDaemon(true); control.start();
        String finalState = supervisor.run(test,target,jump,(endpoint,role,presented) -> {
            System.out.println("VERIFY " + role + " " + endpoint.key() + " " + presented);
            return presented.equals("Jump host".equals(role) ? args[3] : args[4]);
        }, msg -> {
            if (msg.startsWith("Retrying")) System.out.println("LOST " + msg);
            int i = msg.indexOf("SOCKS5 active");
            if (i >= 0) System.out.println("READY " + msg.substring(i));
        });
        if (!"Disconnected".equals(finalState)) throw new AssertionError(finalState);
    }
    private static void ed25519(String[] args) throws Exception {
        java.nio.file.Path scratch = java.nio.file.Files.createTempDirectory("ssh-vault-route-test");
        java.nio.file.Path staged = scratch.resolve("original.key");
        java.nio.file.Files.copy(java.nio.file.Paths.get(args[5]), staged);
        javax.crypto.KeyGenerator gen = javax.crypto.KeyGenerator.getInstance("AES"); gen.init(256);
        javax.crypto.SecretKey master = gen.generateKey();
        File directory = scratch.resolve("internal").toFile();
        String id;
        try (InputStream input = java.nio.file.Files.newInputStream(staged)) {
            byte[] original = KeyVault.bounded(input,KeyVault.MAX_KEY);
            try { id = new KeyVault(directory, master).copy(original); }
            finally { java.util.Arrays.fill(original,(byte)0); }
        }
        java.nio.file.Files.delete(staged);
        KeyVault fresh = new KeyVault(directory,master);
        byte[] key = fresh.read(id);
        fresh.delete(id);
        java.nio.file.Files.delete(directory.toPath());
        java.nio.file.Files.delete(scratch);
        Tunnel.Login jump = new Tunnel.Login(new Endpoint("test","127.0.0.1",Integer.parseInt(args[0])),args[6],key.clone());
        Tunnel.Login target = new Tunnel.Login(new Endpoint("test","destination.invalid",Integer.parseInt(args[1])),args[6],key.clone());
        java.util.Arrays.fill(key,(byte)0);
        Diagnostics log = new Diagnostics();
        try (Tunnel t = new Tunnel(log)) {
            if (!"com.jcraft.jsch.bc.SignatureEd25519".equals(com.jcraft.jsch.JSch.getConfig("ssh-ed25519")))
                throw new AssertionError("wrong Ed25519 implementation");
            Thread control = new Thread(() -> {
                try { System.in.read(); t.close(); } catch (IOException ignored) {}
            });
            control.setDaemon(true); control.start();
            t.run(target,jump,Integer.parseInt(args[2]),(e,role,pin) ->
                pin.equals("Jump host".equals(role) ? args[3] : args[4]),msg -> System.out.println("READY " + msg));
        } finally {
            target.erase(); jump.erase();
            System.out.print(log.export());
        }
    }
}
