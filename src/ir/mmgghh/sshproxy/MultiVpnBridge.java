package ir.mmgghh.sshproxy;

import android.content.ComponentName;
import android.content.Intent;
import android.content.ServiceConnection;
import android.content.pm.PackageManager;
import android.net.ConnectivityManager;
import android.net.VpnService;
import android.os.Bundle;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.Message;
import android.os.Messenger;
import android.os.ParcelFileDescriptor;
import android.os.RemoteException;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructPollfd;
import ir.mmgghh.sshproxy.AppProfileRoutes;
import ir.mmgghh.sshproxy.BridgeWorker;
import ir.mmgghh.sshproxy.TunnelService;
import java.io.File;
import java.io.FileDescriptor;
import java.io.IOException;
import java.io.InterruptedIOException;
import java.net.ServerSocket;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;

final class MultiVpnBridge implements AutoCloseable {
    static final int MAX_PROFILES = 4;
    private static final List<Class<? extends BridgeWorker>> WORKERS = Arrays.asList(BridgeWorker.class, BridgeWorker.Second.class, BridgeWorker.Third.class, BridgeWorker.Fourth.class);
    private volatile boolean closed;
    private final ConnectivityManager network;
    private Thread pump;
    private final AppProfileRoutes routes;
    private final VpnService service;
    private ParcelFileDescriptor tun;
    private FileDescriptor[] wake;
    private final List<Worker> workers = new ArrayList();

    MultiVpnBridge(VpnService vpnService, List<TunnelService.Config> list) throws IOException {
        this.service = vpnService;
        this.network = (ConnectivityManager) vpnService.getSystemService(ConnectivityManager.class);
        VpnService.Builder blocking = vpnService.new Builder().setSession("SSH Proxy · Multiple profiles").setMtu(1500).addAddress("198.18.0.1", 32).addAddress("fd5c:babd:1::1", 128).addRoute("0.0.0.0", 0).addRoute("::", 0).addDnsServer("1.1.1.1").addDnsServer("1.0.0.1").setMetered(false).setBlocking(false);
        try {
            if (list.isEmpty() || list.size() > 4) {
                throw new IOException("Choose between one and 4 profiles.");
            }
            List<AppProfileRoutes.Rule> arrayList = new ArrayList<>();
            HashSet<Integer> hashSet = new HashSet<>();
            for (TunnelService.Config config : list) {
                HashSet<Integer> hashSet2 = new HashSet<>();
                Iterator<String> it = config.scope.packages.iterator();
                while (it.hasNext()) {
                    try {
                        hashSet2.add(Integer.valueOf(vpnService.getPackageManager().getPackageUid(it.next(), 0)));
                    } catch (PackageManager.NameNotFoundException unused) {
                        if (config.scope.mode == 1) {
                            throw new IOException("A selected app is no longer installed.");
                        }
                    }
                }
                arrayList.add(new AppProfileRoutes.Rule(config.scope.mode, hashSet2));
                for (String str : config.scope.directPackages) {
                    try {
                        int packageUid = vpnService.getPackageManager().getPackageUid(str, 0);
                        blocking.addDisallowedApplication(str);
                        hashSet.add(Integer.valueOf(packageUid));
                    } catch (PackageManager.NameNotFoundException unused2) {
                    }
                }
            }
            this.routes = new AppProfileRoutes(arrayList, 0, hashSet);
            for (int i = 0; i < list.size(); i++) {
                this.workers.add(new Worker(WORKERS.get(i)));
            }
            ParcelFileDescriptor parcelFileDescriptorEstablish = blocking.establish();
            this.tun = parcelFileDescriptorEstablish;
            if (parcelFileDescriptorEstablish == null) {
                throw new IOException("Android VPN permission was not granted.");
            }
            Iterator<Worker> it2 = this.workers.iterator();
            while (it2.hasNext()) {
                it2.next().start();
            }
            this.wake = Os.pipe();
            Thread thread = new Thread(this::relay, "per-app-packet-router");
            this.pump = thread;
            thread.start();
        } catch (ErrnoException | IOException | RuntimeException e) {
            close();
            throw new IOException(e.getMessage(), e);
        }
    }

    ServerSocket listener(int i) {
        return this.workers.get(i).listener;
    }

    String token(int i) {
        return this.workers.get(i).token;
    }

    private void relay() {
        int size = this.workers.size();
        StructPollfd[] structPollfdArr = new StructPollfd[size + 2];
        FileDescriptor fileDescriptor = this.tun.getFileDescriptor();
        structPollfdArr[0] = poll(fileDescriptor);
        int i = 0;
        while (i < this.workers.size()) {
            int i2 = i + 1;
            structPollfdArr[i2] = poll(this.workers.get(i).router.getFileDescriptor());
            i = i2;
        }
        int i3 = size + 1;
        structPollfdArr[i3] = poll(this.wake[0]);
        int i4 = 1500;
        byte[] bArr = new byte[1500];
        long j = 0;
        while (!this.closed) {
            try {
                Os.poll(structPollfdArr, -1);
            } catch (ErrnoException e) {
                if (e.errno != OsConstants.EINTR) return;
                continue;
            }
            if ((structPollfdArr[i3].revents & OsConstants.POLLIN) != 0) {
                return;
            }
            int i5 = 0;
            while (i5 < i3 && !this.closed) {
                if ((structPollfdArr[i5].revents & OsConstants.POLLIN) != 0) {
                    try {
                        int i6 = Os.read(structPollfdArr[i5].fd, bArr, 0, i4);
                        if (i6 > 0) {
                            if (i5 != 0) {
                                Os.write(fileDescriptor, bArr, 0, i6);
                            } else {
                                AppPacket appPacketDecode = AppPacket.decode(bArr, i6);
                                if (appPacketDecode != null && (appPacketDecode.protocol != 17 || appPacketDecode.isSharedResolver())) {
                                    int connectionOwnerUid = this.network.getConnectionOwnerUid(appPacketDecode.protocol, appPacketDecode.source, appPacketDecode.destination);
                                    boolean z = appPacketDecode.protocol == 17 && appPacketDecode.isSharedResolver();
                                    int iProfile = this.routes.profile(connectionOwnerUid, z);
                                    if (iProfile >= 0 && this.workers.get(iProfile).ready) {
                                        Os.write(structPollfdArr[iProfile + 1].fd, bArr, 0, i6);
                                        if (connectionOwnerUid < 0 && z) {
                                            j++;
                                            if (j == 1 || j % 1024 == 0) {
                                                    TunnelService.trace.add("VPN", "Shared Android DNS packets sent to DNS profile: " + j);

                                            }
                                        }
                                    }
                                }
                            }
                        }
                    } catch (ErrnoException | InterruptedIOException | RuntimeException unused2) {
                    }
                }
                i5++;
                i4 = 1500;
            }
            i4 = 1500;
        }
    }

    private static StructPollfd poll(FileDescriptor fileDescriptor) {
        StructPollfd structPollfd = new StructPollfd();
        structPollfd.fd = fileDescriptor;
        structPollfd.events = (short) OsConstants.POLLIN;
        return structPollfd;
    }

    @Override // java.lang.AutoCloseable
    public void close() {
        this.closed = true;
        FileDescriptor[] fileDescriptorArr = this.wake;
        if (fileDescriptorArr != null) {
            try {
                Os.write(fileDescriptorArr[1], new byte[]{1}, 0, 1);
            } catch (ErrnoException | InterruptedIOException unused) {
            }
        }
        Thread thread = this.pump;
        if (thread != null && thread != Thread.currentThread()) {
            try {
                this.pump.join(1200L);
            } catch (InterruptedException unused2) {
                Thread.currentThread().interrupt();
            }
        }
        closeFd(this.tun);
        FileDescriptor[] fileDescriptorArr2 = this.wake;
        if (fileDescriptorArr2 != null) {
            for (FileDescriptor fileDescriptor : fileDescriptorArr2) {
                try {
                    Os.close(fileDescriptor);
                } catch (ErrnoException unused3) {
                }
            }
        }
        Iterator<Worker> it = this.workers.iterator();
        while (it.hasNext()) {
            it.next().close();
        }
    }

    private static void closeFd(ParcelFileDescriptor parcelFileDescriptor) {
        if (parcelFileDescriptor != null) {
            try {
                parcelFileDescriptor.close();
            } catch (IOException unused) {
            }
        }
    }

    final class Worker implements ServiceConnection {
        private boolean bound;
        private ParcelFileDescriptor bridge;
        final File config;
        final Intent intent;
        final ServerSocket listener;
        volatile boolean ready;
        final ParcelFileDescriptor router;
        final String token;

        Worker(Class<?> type) throws IOException,ErrnoException {
            intent=new Intent(service,type);
            token=java.util.UUID.randomUUID().toString();
            FileDescriptor a=new FileDescriptor(), b=new FileDescriptor();
            ParcelFileDescriptor ra=null, rb=null;
            ServerSocket socket=new ServerSocket();
            File file=null;
            try {
                Os.socketpair(OsConstants.AF_UNIX,OsConstants.SOCK_DGRAM,0,a,b);
                Os.fcntlInt(a,OsConstants.F_SETFL,OsConstants.O_NONBLOCK);
                ra=ParcelFileDescriptor.dup(a);
                rb=ParcelFileDescriptor.dup(b);
                socket.bind(new java.net.InetSocketAddress("127.0.0.1",0),64);
                file=File.createTempFile("vpn-router-", ".yml",service.getCacheDir());
                try (java.io.FileOutputStream stream=new java.io.FileOutputStream(file)) {
                    stream.write(VpnBridge.configText(socket.getLocalPort(),token).getBytes(java.nio.charset.StandardCharsets.US_ASCII));
                }
            } catch (IOException | ErrnoException | RuntimeException e) {
                closeFd(ra); closeFd(rb); socket.close();
                if (file!=null) file.delete();
                throw e;
            } finally {
                if(a.valid()) try { Os.close(a); } catch(ErrnoException ignored) {}
                if(b.valid()) try { Os.close(b); } catch(ErrnoException ignored) {}
            }
            listener=socket; config=file; router=ra; bridge=rb;
        }

        synchronized void start() throws IOException {
            boolean zBindService = MultiVpnBridge.this.service.bindService(this.intent, this, 1);
            this.bound = zBindService;
            if (!zBindService) {
                throw new IOException("Android could not start a packet bridge.");
            }
        }

        @Override // android.content.ServiceConnection
        public synchronized void onServiceConnected(ComponentName componentName, IBinder iBinder) {
            if (MultiVpnBridge.this.closed || this.bridge == null) {
                return;
            }
            try {
                Message messageObtain = Message.obtain((Handler) null, 1);
                messageObtain.replyTo=new Messenger(new Handler(Looper.getMainLooper(), reply -> {
                    ready=!closed && reply.what==1;
                    return true;
                }));
                Bundle bundle = new Bundle();
                bundle.putParcelable("fd", this.bridge);
                bundle.putString("config", this.config.getAbsolutePath());
                messageObtain.setData(bundle);
                new Messenger(iBinder).send(messageObtain);
            } catch (RemoteException unused) {
                this.ready = false;
            }
        }

        @Override // android.content.ServiceConnection
        public void onServiceDisconnected(ComponentName componentName) {
            this.ready = false;
        }

        @Override // android.content.ServiceConnection
        public void onBindingDied(ComponentName componentName) {
            this.ready = false;
        }

        synchronized void close() {
            this.ready = false;
            if (this.bound) {
                this.bound = false;
                try {
                    MultiVpnBridge.this.service.unbindService(this);
                } catch (IllegalArgumentException unused) {
                }
            }
            try {
                this.listener.close();
            } catch (IOException unused2) {
            }
            MultiVpnBridge.closeFd(this.bridge);
            this.bridge = null;
            MultiVpnBridge.closeFd(this.router);
            this.config.delete();
        }
    }
}
