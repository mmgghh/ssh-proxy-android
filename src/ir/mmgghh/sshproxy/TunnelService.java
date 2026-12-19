package ir.mmgghh.sshproxy;

import android.app.*;
import android.content.*;
import android.os.*;
import android.net.*;
import java.net.*;
import java.io.*;
import java.util.ArrayList;
import java.util.List;
import java.util.HashSet;
import java.util.StringJoiner;
import java.util.Collections;
import java.util.concurrent.atomic.AtomicReferenceArray;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

public final class TunnelService extends VpnService {
    static final String STOP = "ir.mmgghh.sshproxy.STOP";
    private static final String CHANNEL = "ssh-tunnel";
    private static final int VPN_HEALTH_INTERVAL_MS = 5000;
    // Main-thread only: activities register only while resumed. No UI polling.
    private static final Set<Runnable> observers = new LinkedHashSet<>();
    static void observe(Runnable listener) { observers.add(listener); }
    static void unobserve(Runnable listener) { observers.remove(listener); }
    private static void notifyUi() {
        for (Runnable listener : new ArrayList<>(observers)) listener.run();
    }
    static volatile String status = "Not connected";
    static volatile String sessionRoute = "";
    static volatile boolean sessionVpn;
    static volatile boolean busy;
    static volatile Config pending;
    static volatile List<Config> pendingMulti;
    private volatile CountDownLatch multiStop;
    private final Object trustLock=new Object();
    static volatile Approval approval;
    static final Diagnostics trace = new Diagnostics();
    private volatile ConnectionLoop connection;
    private volatile String stopReason;
    private volatile boolean destroyed;
    private volatile VpnBridge bridge;
    private final Handler main = new Handler(Looper.getMainLooper());

    static final class Config {
        final Profile profile;
        final Tunnel.Login destination, jump;
        final VpnBridge.Scope scope;
        final String localSocksPassword;
        Config(Profile p, Tunnel.Login dest, Tunnel.Login jump, VpnBridge.Scope scope) {
            this(p,dest,jump,scope,null);
        }
        Config(Profile p, Tunnel.Login dest, Tunnel.Login jump, VpnBridge.Scope scope,
               String localSocksPassword) {
            profile = p; destination = dest; this.jump = jump; this.scope = scope;
            this.localSocksPassword=scope==null || !Tunnel.validAppProxyPassword(localSocksPassword)
                ? null : localSocksPassword;
        }
        void erase() { destination.erase(); if (jump != null) jump.erase(); }
    }
    static final class Approval {
        final Endpoint endpoint;
        final String role, fingerprint;
        private final CountDownLatch decision = new CountDownLatch(1);
        private final AtomicBoolean decided = new AtomicBoolean();
        volatile boolean accepted;
        Approval(Endpoint endpoint, String role, String fingerprint) {
            this.endpoint = endpoint; this.role = role; this.fingerprint = fingerprint;
        }
        void finish(boolean ok) {
            if (decided.compareAndSet(false,true)) { accepted = ok; decision.countDown(); }
        }
        boolean await() throws InterruptedException { return decision.await(3, TimeUnit.MINUTES) && accepted; }
    }

    @Override public IBinder onBind(Intent intent) { return super.onBind(intent); }

    @Override public void onRevoke() { main.post(() -> requestStop("Android revoked VPN permission.")); }
    private final Runnable monitor = new Runnable() {
        public void run() {
            if (destroyed || !busy || stopReason != null) return;
            VpnBridge active = bridge;
            if (active != null && !active.running()) {
                trace.add("VPN","Android packet bridge stopped");
                requestStop("VPN packet bridge stopped. Reconnect to restart it.");
                return;
            }
            main.postDelayed(this,VPN_HEALTH_INTERVAL_MS);
        }
    };

    @Override public int onStartCommand(Intent intent, int flags, int id) {
        if (intent != null && STOP.equals(intent.getAction())) {
            if (!busy) { discardPending(); notifyUi(); stopSelfResult(id); }
            else requestStop("Disconnected");
            return START_NOT_STICKY;
        }
        if (busy) { discardPending(); notifyUi(); return START_NOT_STICKY; }
        List<Config> multi=pendingMulti;
        pendingMulti=null;
        if (multi!=null) return startMulti(multi);
        Config cfg = pending;
        pending = null;
        if (cfg == null) { stopSelf(); return START_NOT_STICKY; }
        if (cfg.scope!=null && cfg.scope.mode!=VpnBridge.ALL) {
            if (Build.VERSION.SDK_INT>=29) return startMulti(Collections.singletonList(cfg));
            cfg.erase();
            stopSelf();
            status="App-specific VPN routing requires Android 10 or later.";
            notifyUi();
            return START_NOT_STICKY;
        }
        stopReason = null;
        final ConnectionLoop run = new ConnectionLoop(trace);
        connection = run;
        busy = true;
        sessionVpn = cfg.scope != null;
        int mode = sessionVpn ? cfg.scope.mode : RoutePreference.SOCKS;
        int count = sessionVpn ? cfg.scope.packages.size() : 0;
        sessionRoute = cfg.profile.name + " · " + RoutePreference.describe(mode,count,cfg.profile.localPort);
        status = "Connecting " + cfg.profile.name + "…";
        NotificationManager nm = getSystemService(NotificationManager.class);
        nm.createNotificationChannel(new NotificationChannel(CHANNEL, "SSH tunnel", NotificationManager.IMPORTANCE_LOW));
        startForeground(1, notification(status));
        if (cfg.scope != null) main.postDelayed(monitor,1000);
        notifyUi();
        new Thread(() -> run(cfg,run), "ssh-tunnel").start();
        return START_NOT_STICKY;
    }
    private int startMulti(List<Config> configs) {
        stopReason=null;
        busy=true;
        sessionVpn=true;
        status="Starting " + configs.size() + (configs.size()==1 ? " SSH tunnel…" : " SSH tunnels…");
        StringJoiner names=new StringJoiner(" → ");
        for (Config cfg:configs) names.add(cfg.profile.name);
        sessionRoute="Profile priority: " + names;
        getSystemService(NotificationManager.class).createNotificationChannel(
            new NotificationChannel(CHANNEL,"SSH tunnel",NotificationManager.IMPORTANCE_LOW));
        startForeground(1,notification(status));
        CountDownLatch stop=new CountDownLatch(1);
        multiStop=stop;
        notifyUi();
        new Thread(() -> runMulti(configs,stop),"ssh-multi-vpn").start();
        return START_NOT_STICKY;
    }

    private void runMulti(List<Config> configs,CountDownLatch stop) {
        String outcome="Disconnected";
        List<ConnectionLoop> loops=new ArrayList<>();
        Set<Config> started=new HashSet<>();
        AtomicReferenceArray<String> states=new AtomicReferenceArray<>(configs.size());
        try (MultiVpnBridge vpn=new MultiVpnBridge(this,configs)) {
            for (int i=0;i<configs.size() && stop.getCount()>0;i++) {
                final int slot=i;
                Config cfg=configs.get(i);
                ConnectionLoop loop=new ConnectionLoop(trace);
                loops.add(loop);
                states.set(slot,"Connecting " + cfg.profile.name + "…");
                Thread worker=new Thread(() -> {
                    java.util.function.Consumer<String> update=message -> {
                        if (stop.getCount()==0) return;
                        states.set(slot,message);
                        List<String> current=new ArrayList<>();
                        for(int j=0;j<states.length();j++) if(states.get(j)!=null) current.add(states.get(j));
                        publish(String.join("\n",current),stop);
                    };
                    try {
                        String ended=loop.run(cfg.profile,cfg.destination,cfg.jump,this::checkTrust,
                            update,outsideSocket(),vpn.listener(slot),vpn.token(slot),cfg.localSocksPassword);
                        update.accept(cfg.profile.name + " · " + ended + " (apps blocked)");
                    } finally { cfg.erase(); }
                },"ssh-profile-" + slot);
                worker.start();
                started.add(cfg);
            }
            try { stop.await(); } finally {
                for (ConnectionLoop loop:loops) {
                    loop.cancel();
                    new Thread(loop::closeActive,"ssh-profile-close").start();
                }
            }
        } catch (IOException | RuntimeException | LinkageError e) {
            outcome=e.getMessage()==null ? "Could not start multi-profile VPN." : e.getMessage();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } finally {
            for (Config cfg:configs) if (!started.contains(cfg)) cfg.erase();
        }
        final String result=outcome;
        main.post(() -> {
            multiStop=null;
            if(destroyed) return;
            finishRun(result);
        });
    }

    private static void discardPending() {
        Config single=pending; pending=null;
        if (single!=null) single.erase();
        List<Config> multiple=pendingMulti; pendingMulti=null;
        if (multiple!=null) for (Config cfg:multiple) cfg.erase();
    }

    private void finishRun(String result) {
        status=stopReason==null ? result : stopReason;
        sessionVpn=false; sessionRoute=""; busy=false;
        stopForeground(STOP_FOREGROUND_REMOVE);
        stopSelf();
        notifyUi();
    }

    private void requestStop(String reason) {
        if (!busy) { stopSelf(); return; }
        if (stopReason != null) return;
        stopReason = reason;
        status = "Disconnecting…";
        getSystemService(NotificationManager.class).notify(1,notification(status));
        notifyUi();
        Approval request = approval;
        if (request != null) request.finish(false);
        CountDownLatch stop=multiStop;
        if(stop!=null) stop.countDown();
        ConnectionLoop active = connection;
        // Android binds the VpnService while the TUN interface is up. Close the
        // connection and release the TUN before waiting for onDestroy().
        if (active != null) new Thread(active::stop,"ssh-close").start();
    }

    private void run(Config cfg, ConnectionLoop run) {
        String outcome;
        try {
            if (cfg.scope == null) outcome = run.run(cfg.profile,cfg.destination,cfg.jump,this::checkTrust,this::publish);
            else try (VpnBridge vpn = new VpnBridge(this,cfg.scope)) {
                if (destroyed) return;
                bridge = vpn;
                trace.add("VPN","TCP VPN routes established");
                outcome = run.run(cfg.profile,cfg.destination,cfg.jump,this::checkTrust,
                    this::publish,outsideSocket(),vpn.local,vpn.token,cfg.localSocksPassword);
            }
        } catch (IOException | RuntimeException | LinkageError e) {
            trace.add("VPN","Could not establish Android VPN");
            outcome = e instanceof IOException ? e.getMessage() : "Android VPN could not start.";
        } finally { bridge = null; cfg.erase(); }
        final String result = outcome;
        main.post(() -> {
            if (destroyed) return;
            main.removeCallbacks(monitor);
            connection = null;
            finishRun(result);
        });
    }

    private com.jcraft.jsch.SocketFactory outsideSocket() {
        return new com.jcraft.jsch.SocketFactory() {
            @Override public Socket createSocket(String host, int port) throws IOException {
                ConnectivityManager cm = getSystemService(ConnectivityManager.class);
                Network network = cm.getActiveNetwork();
                NetworkCapabilities cap = network == null ? null : cm.getNetworkCapabilities(network);
                if (cap == null || !cap.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) {
                    network = null;
                    for (Network candidate : cm.getAllNetworks()) {
                        NetworkCapabilities nc = cm.getNetworkCapabilities(candidate);
                        if (nc != null && nc.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                            && nc.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) {
                            if (network == null) network = candidate;
                            if (nc.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) { network = candidate; break; }
                        }
                    }
                }
                InetAddress[] addresses;
                // Numeric endpoints require no lookups; hostname bootstrap uses only the physical network.
                if (host.matches("[0-9.]+") || host.indexOf(':') >= 0) addresses = new InetAddress[]{InetAddress.getByName(host)};
                else if (network != null) addresses = network.getAllByName(host);
                else throw new IOException("No underlying network for SSH hostname");
                IOException last = new IOException("SSH connection unavailable");
                for (InetAddress ip : addresses) {
                    Socket socket = new Socket();
                    try {
                        socket.bind(new InetSocketAddress(0));
                        if (!protect(socket)) throw new IOException("Could not protect SSH socket from VPN loop");
                        if (network != null && !ip.isLoopbackAddress()) network.bindSocket(socket);
                        socket.connect(new InetSocketAddress(ip,port),Tunnel.TIMEOUT);
                        return socket;
                    } catch (IOException e) {
                        try { socket.close(); } catch (IOException ignored) {}
                        last = e;
                    }
                }
                throw last;
            }
            @Override public InputStream getInputStream(Socket socket) throws IOException { return socket.getInputStream(); }
            @Override public OutputStream getOutputStream(Socket socket) throws IOException { return socket.getOutputStream(); }
        };
    }

    private boolean checkTrust(Endpoint endpoint, String role, String presented) {
        synchronized(trustLock) { return checkTrustSerial(endpoint,role,presented); }
    }
    private boolean checkTrustSerial(Endpoint endpoint,String role,String presented) {
        if (destroyed || stopReason != null || Thread.currentThread().isInterrupted()) return false;
        SharedPreferences keys = getSharedPreferences("verified-hosts", MODE_PRIVATE);
        String existing = keys.getString(endpoint.key(), null);
        if (existing != null) return existing.equals(presented);
        Approval request = new Approval(endpoint, role, presented);
        approval = request;
        publish("Verify the " + role.toLowerCase(java.util.Locale.ROOT) + " host key in the app");
        try {
            if (!request.await() || destroyed) return false;
            return keys.edit().putString(endpoint.key(),presented).commit();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt(); return false;
        } finally {
            if (approval == request) approval = null;
            main.post(TunnelService::notifyUi);
        }
    }
    private void publish(String text) { publish(text,null); }
    private void publish(String text,CountDownLatch source) {
        main.post(() -> {
            if (destroyed || !busy || stopReason != null
                    || (source!=null && (source!=multiStop || source.getCount()==0))) return;
            status = text;
            getSystemService(NotificationManager.class).notify(1, notification(text));
            notifyUi();
        });
    }
    private Notification notification(String msg) {
        int f = PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT;
        PendingIntent open = PendingIntent.getActivity(this, 1, new Intent(this, MainActivity.class), f);
        PendingIntent stop = PendingIntent.getService(this, 2, new Intent(this, TunnelService.class).setAction(STOP), f);
        return new Notification.Builder(this, CHANNEL).setSmallIcon(R.drawable.ic_status_tunnel)
            .setContentTitle("SSH Proxy").setContentText(msg).setContentIntent(open).setOngoing(true)
            .addAction(new Notification.Action.Builder(null, "Disconnect", stop).build()).build();
    }
    @Override public void onDestroy() {
        destroyed = true;
        CountDownLatch stop=multiStop;
        if(stop!=null) stop.countDown();
        main.removeCallbacks(monitor);
        Approval a = approval;
        if (a != null) a.finish(false);
        ConnectionLoop active = connection;
        if (active != null) new Thread(active::stop, "ssh-close").start();
        if (busy) status = "Disconnected";
        busy = false;
        sessionRoute = ""; sessionVpn = false;
        notifyUi();
        stopForeground(STOP_FOREGROUND_REMOVE);
        super.onDestroy();
    }
}
