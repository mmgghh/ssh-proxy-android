package ir.mmgghh.sshproxy;

import java.io.IOException;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

/** Network retry is independent of Android UI and uses a new SSH session per attempt. */
final class ConnectionLoop {
    private volatile boolean stopped;
    private volatile Tunnel active;
    private volatile Thread owner;
    private final Diagnostics trace;
    ConnectionLoop() { this(new Diagnostics()); }
    ConnectionLoop(Diagnostics trace) { this.trace = trace; }

    String run(Profile profile, Tunnel.Login destination, Tunnel.Login jump, Tunnel.Trust trust,
               Consumer<String> status) {
        return run(profile,destination,jump,trust,status,null,null,null);
    }
    String run(Profile profile, Tunnel.Login destination, Tunnel.Login jump, Tunnel.Trust trust,
               Consumer<String> status, com.jcraft.jsch.SocketFactory outside,
               java.net.ServerSocket local, String token) {
        return run(profile,destination,jump,trust,status,outside,local,token,null);
    }

    String run(Profile profile, Tunnel.Login destination, Tunnel.Login jump, Tunnel.Trust trust,
               Consumer<String> status, com.jcraft.jsch.SocketFactory outside,
               java.net.ServerSocket local, String token, String appProxyPassword) {
        owner = Thread.currentThread();
        Reconnect retry = new Reconnect();
        try {
            while (!stopped) {
                status.accept("Connecting " + profile.name + "…");
                Tunnel attempt = new Tunnel(trace,outside,local,token,appProxyPassword);
                active = attempt;
                final long[] ready = {-1};
                int seconds = 0;
                try {
                    if (stopped) break;
                    attempt.run(destination,jump,profile.localPort,trust,msg -> {
                        ready[0] = System.nanoTime();
                        status.accept(profile.name + " · " + msg);
                    });
                    break;
                } catch (Tunnel.Permanent e) {
                    if (!stopped) return e.getMessage();
                } catch (IOException e) {
                    if (stopped) break;
                    long lived = ready[0] < 0 ? 0 : TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - ready[0]);
                    seconds = retry.nextDelay(lived);
                    trace.add("Tunnel", "Connection interrupted; retry in " + seconds + "s");
                    status.accept("Retrying " + profile.name + " in " + seconds + "s · " + e.getMessage());
                } finally {
                    attempt.close();
                    active = null;
                }
                if (!stopped && seconds > 0) Thread.sleep(seconds * 1000L);
            }
            return "Disconnected";
        } catch (InterruptedException ignored) {
            Thread.currentThread().interrupt();
            return "Disconnected";
        } catch (Exception e) {
            return "Connection stopped: " + e.getMessage();
        } finally {
            owner = null;
        }
    }

    void cancel() {
        stopped = true;
        Thread w = owner;
        if (w != null) w.interrupt();
    }

    void closeActive() {
        Tunnel t = active;
        if (t != null) t.close();
    }

    void stop() {
        cancel();
        closeActive();
    }
}
