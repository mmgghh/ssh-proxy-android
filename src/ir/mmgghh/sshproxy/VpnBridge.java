package ir.mmgghh.sshproxy;

import android.content.Context;
import android.content.pm.PackageManager;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import hev.htproxy.TProxyService;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

final class VpnBridge implements AutoCloseable {
    static final String DNS = "1.1.1.1", DNS2 = "1.0.0.1";
    static final int ALL = 0, INCLUDE = 1, EXCLUDE = 2;
    static final class Scope {
        final int mode;
        final SortedSet<String> packages;
        Scope(int mode, Collection<String> packages) {
            if (mode < ALL || mode > EXCLUDE) throw new IllegalArgumentException("Invalid VPN scope");
            this.mode = mode;
            this.packages = Collections.unmodifiableSortedSet(new TreeSet<>(packages));
            if (mode == INCLUDE && this.packages.isEmpty()) throw new IllegalArgumentException("Select at least one app.");
        }
    }

    private static final Object NATIVE = new Object();
    private final File config;
    private ParcelFileDescriptor tun;
    private boolean started;
    final ServerSocket local;
    final String token = UUID.randomUUID().toString();

    VpnBridge(VpnService service, Scope scope) throws IOException {
        local = new ServerSocket();
        File file = null;
        try {
            local.bind(new InetSocketAddress(InetAddress.getByAddress(new byte[]{127,0,0,1}),0),64);
            local.setSoTimeout(1000);
            file = File.createTempFile("vpn-", ".yml", service.getCacheDir());
            config = file;
            VpnService.Builder b = service.new Builder().setSession("SSH Proxy · TCP")
                .setMtu(1500).addAddress("198.18.0.1",32).addAddress("fd5c:babd:1::1",128)
                .addRoute("0.0.0.0",0).addRoute("::",0).addDnsServer(DNS).addDnsServer(DNS2)
                .setBlocking(false);
            if (android.os.Build.VERSION.SDK_INT >= 29) b.setMetered(false);
            int included = 0;
            for (String pkg : scope.packages) {
                try {
                    if (scope.mode == INCLUDE) { b.addAllowedApplication(pkg); included++; }
                    if (scope.mode == EXCLUDE) b.addDisallowedApplication(pkg);
                } catch (PackageManager.NameNotFoundException e) {
                    // A removed package should never turn an include list into all apps.
                }
            }
            if (scope.mode == INCLUDE && included == 0) throw new IOException("None of the selected VPN apps are installed.");
            String body = "tunnel:\n  name: tun0\n  mtu: 1500\n  ipv4: 198.18.0.1\n  ipv6: 'fd5c:babd:1::1'\n"
                + "socks5:\n  address: 127.0.0.1\n  port: " + local.getLocalPort()
                + "\n  username: vpn\n  password: '" + token + "'\n  udp: tcp\n"
                + "misc:\n  log-level: error\n  max-session-count: 128\n  connect-timeout: 8000\n"
                + "  udp-new-timeout: 2000\n  udp-read-write-timeout: 8000\n";
            try (FileOutputStream stream = new FileOutputStream(file)) { stream.write(body.getBytes(StandardCharsets.US_ASCII)); }
            tun = b.establish();
            if (tun == null) throw new IOException("Android VPN permission was not granted.");
            synchronized (NATIVE) {
                if (!TProxyService.TProxyStartService(file.getAbsolutePath(),tun.getFd()))
                    throw new IOException("The VPN packet bridge could not start.");
                started = true;
            }
        } catch (IOException | RuntimeException | LinkageError e) {
            try { local.close(); } catch (IOException ignored) {}
            if (tun != null) try { tun.close(); } catch (IOException ignored) {}
            if (file != null) file.delete();
            throw e;
        }
    }
    boolean running() { return TProxyService.TProxyIsRunning(); }
    @Override public void close() {
        synchronized (NATIVE) {
            if (started) { TProxyService.TProxyStopService(); started = false; }
        }
        try { tun.close(); } catch (IOException ignored) {}
        try { local.close(); } catch (IOException ignored) {}
        config.delete();
    }
}
