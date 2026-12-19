package ir.mmgghh.sshproxy;

import com.jcraft.jsch.*;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.*;
import java.util.concurrent.*;
import java.util.function.Consumer;

final class Tunnel implements AutoCloseable {
    static {
        // JSch's desktop-JVM version heuristic does not establish that Android's
        // Java EdEC key-spec classes/providers work together. Use JSch's built-in
        // Bouncy Castle adapters for both session checks and KeyPair EdDSA signing.
        JSch.setConfig("ssh-ed25519", "com.jcraft.jsch.bc.SignatureEd25519");
        JSch.setConfig("ssh-ed448", "com.jcraft.jsch.bc.SignatureEd448");
        JSch.setConfig("keypairgen.eddsa", "com.jcraft.jsch.bc.KeyPairGenEdDSA");
        JSch.setConfig("keypairgen_fromprivate.eddsa", "com.jcraft.jsch.bc.KeyPairGenEdDSA");
    }
    static final int TIMEOUT = 10000;
    private static final int LIMIT = 16;
    private final Set<Socket> sockets = ConcurrentHashMap.newKeySet();
    private final ExecutorService pool;
    private final Semaphore slots;
    private final ScheduledExecutorService dnsTimers;
    private final com.jcraft.jsch.SocketFactory outside;
    private final ServerSocket shared;
    private final String vpnToken, appProxyPassword;
    private final ExecutorService appPool;
    private final Semaphore appSlots=new Semaphore(LIMIT);
    private final Object listenerGuard=new Object();
    private ServerSocket appListener;
    private volatile boolean closed;
    private volatile Session session;
    private final Diagnostics trace;

    Tunnel() { this(new Diagnostics()); }
    Tunnel(Diagnostics trace) { this(trace,null,null,null); }
    Tunnel(Diagnostics trace, com.jcraft.jsch.SocketFactory outside, ServerSocket shared, String vpnToken) {
        this(trace,outside,shared,vpnToken,null);
    }
    Tunnel(Diagnostics trace, com.jcraft.jsch.SocketFactory outside, ServerSocket shared,
           String vpnToken, String appProxyPassword) {
        this.trace = trace; this.outside = outside; this.shared = shared; this.vpnToken = vpnToken;
        if (appProxyPassword!=null && (shared==null || !validAppProxyPassword(appProxyPassword)))
            throw new IllegalArgumentException("Invalid local SOCKS5 configuration.");
        this.appProxyPassword=appProxyPassword;
        appPool=appProxyPassword==null ? null : Executors.newFixedThreadPool(LIMIT*2);
        int limit = shared == null ? LIMIT : 64;
        pool = Executors.newFixedThreadPool(limit * 2);
        slots = new Semaphore(limit);
        dnsTimers = shared == null ? null : Executors.newSingleThreadScheduledExecutor();
    }
    private volatile ServerSocket listener;

    static String fingerprint(byte[] raw) {
        try {
            return "SHA256:" + Base64.getEncoder().withoutPadding().encodeToString(
                MessageDigest.getInstance("SHA-256").digest(raw));
        } catch (NoSuchAlgorithmException e) { throw new AssertionError(e); }
    }

    static final class Login {
        final Endpoint endpoint;
        final String secret;
        final byte[] key;
        Login(Endpoint endpoint, String secret, byte[] key) {
            this.endpoint = endpoint; this.secret = secret; this.key = key;
        }
        void erase() { if (key != null) Arrays.fill(key, (byte)0); }
    }
    interface Trust { boolean check(Endpoint endpoint, String role, String presented); }
    static final class Permanent extends IOException {
        Permanent(String message, Throwable cause) { super(message, cause); }
    }
    private volatile Session jumpSession;

    private Session connect(Login login, Session via, String role, Trust trust) throws Exception {
        JSch jsch = new JSch();
        jsch.setInstanceLogger(trace.logger(role));
        trace.add(role, login.key == null ? "Password mode selected" : "Private key mode selected");
        Endpoint e = login.endpoint;
        final boolean[] rejected = {false};
        jsch.setHostKeyRepository(new HostKeyRepository() {
            public int check(String name, byte[] raw) {
                trace.add(role,"Host key received and checked");
                if (!closed && trust.check(e, role, fingerprint(raw))) {
                    trace.add(role,"Host verification passed");
                    return OK;
                }
                trace.add(role,"Host verification rejected or timed out");
                rejected[0] = true;
                return CHANGED;
            }
            public void add(HostKey key, UserInfo info) {}
            public void remove(String host, String type) {}
            public void remove(String host, String type, byte[] key) {}
            public String getKnownHostsRepositoryID() { return "verified SHA-256 host key"; }
            public HostKey[] getHostKey() { return new HostKey[0]; }
            public HostKey[] getHostKey(String host, String type) { return new HostKey[0]; }
        });
        if (login.key != null) {
            byte[] copy = login.key.clone();
            byte[] pass = login.secret.isEmpty() ? null : login.secret.getBytes(StandardCharsets.UTF_8);
            try {
                Identity key;
                try {
                    jsch.addIdentity("selected-key", copy, null, null);
                    Vector<Identity> keys = jsch.getIdentityRepository().getIdentities();
                    if (keys.size() != 1) throw new JSchException("No usable identity");
                    key = keys.get(0);
                } catch (JSchException ex) {
                    trace.add(role,"Could not parse the selected private key file");
                    throw new Permanent(role + " private key could not be read. Select the private key, not the .pub file.", ex);
                }
                if (key.isEncrypted()) {
                    if (pass == null) {
                        trace.add(role,"Key requires a passphrase; none supplied");
                        throw new Permanent(role + " key needs a passphrase. Enable the passphrase prompt in Edit profile.", null);
                    }
                    try {
                        if (!key.setPassphrase(pass) || key.isEncrypted()) {
                            trace.add(role,"Private-key unlock failed");
                            throw new Permanent(role + " key could not be unlocked. Check the key passphrase.", null);
                        }
                    } catch (JSchException ex) {
                        trace.add(role,"Private-key unlock failed; key encryption may be unsupported");
                        throw new Permanent(role + " key could not be unlocked. Check the passphrase or key format.", ex);
                    }
                }
                trace.add(role, "Loaded and unlocked " + Diagnostics.algorithm(key.getAlgName()) + " private key");
                if ("ssh-ed25519".equals(key.getAlgName()) || "ssh-ed448".equals(key.getAlgName()))
                    trace.add(role, "Using bundled EdDSA signing");

            } catch (Permanent ex) {
                try { jsch.removeAllIdentity(); } catch (JSchException ignored) {}
                throw ex;
            }
            finally {
                Arrays.fill(copy, (byte)0);
                if (pass != null) Arrays.fill(pass, (byte)0);
            }
        }
        Session ssh;
        if (via == null) {
            ssh = jsch.getSession(e.user, e.host, e.port);
            if (outside != null) ssh.setSocketFactory(outside);
        } else {
            // The destination TCP connection is made by the SSH jump server.
            trace.add(role,"Opening the destination connection through the verified jump server");
            int local = via.setPortForwardingL("127.0.0.1", 0, e.host, e.port);
            ssh = jsch.getSession(e.user, "127.0.0.1", local);
            ssh.setHostKeyAlias(e.key());
        }
        if ("Jump host".equals(role)) jumpSession = ssh; else session = ssh;
        ssh.setConfig("StrictHostKeyChecking", "yes");
        ssh.setConfig("PreferredAuthentications", login.key == null ? "password,keyboard-interactive" : "publickey");
        if (login.key == null) ssh.setPassword(login.secret);
        ssh.setServerAliveInterval(15000);
        ssh.setServerAliveCountMax(2);
        if (closed) throw new InterruptedIOException("Tunnel stopped");
        trace.add(role,"Starting SSH negotiation");
        try { ssh.connect(TIMEOUT); }
        catch (JSchException ex) {
            String m = String.valueOf(ex.getMessage()).toLowerCase(Locale.ROOT);
            if (rejected[0]) throw new Permanent(role + " host key was not approved or has changed.", ex);
            String methods = Diagnostics.serverMethods(ex.getMessage());
            if (methods != null) trace.add(role,"Server listed methods at failure: " + methods);
            if (m.contains("auth")) {
                trace.add(role,"Login was not accepted");
                throw new Permanent(role + " login failed. Open Diagnostics for details.", ex);
            }
            if (m.contains("algorithm negotiation") || m.contains("invalid server")) {
                trace.add(role,"SSH protocol or algorithm negotiation failed");
                throw new Permanent(role + " SSH negotiation failed. Open Diagnostics for details.", ex);
            }
            trace.add(role,"SSH connection did not complete");
            throw new IOException(role + " connection failed", ex);
        }
        return ssh;
    }

    void run(String host, int sshPort, String user, String pin, String secret,
             byte[] privateKey, int localPort, Consumer<String> ready) throws Exception {
        run(new Login(new Endpoint(user, host, sshPort), secret, privateKey), null,
            localPort, (e, role, candidate) -> pin.equals(candidate), ready);
    }

    void run(Login target, Login jump, int localPort, Trust trust, Consumer<String> ready) throws Exception {
        ServerSocket server = shared == null ? new ServerSocket() : shared;
        try {
            Session via = jump == null ? null : connect(jump, null, "Jump host", trust);
            Session ssh = connect(target, via, "Destination", trust);
            if (closed) return;
            if (shared == null) listener = server;
            try { if (shared == null) server.bind(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), localPort), LIMIT); }
            catch (BindException e) { throw new Permanent("Local SOCKS port is already in use.", e); }
            server.setSoTimeout(2000);
            trace.add("Tunnel",shared == null ? "Local SOCKS5 listener started" : "SSH connected for TCP VPN and DNS");
            String appStatus=appProxyPassword==null ? "" : startAppProxy(localPort,ssh);
            ready.accept(shared == null ? "SOCKS5 active on 127.0.0.1:" + server.getLocalPort()
                : "TCP VPN connected" + appStatus);
            while (!closed && ssh.isConnected() && (via == null || via.isConnected())) {
                Socket socket;
                try { socket = server.accept(); }
                catch (SocketTimeoutException ignored) { continue; }
                catch (SocketException e) { if (closed) break; throw e; }
                submit(socket,ssh,pool,slots,vpnToken,shared!=null);
            }
            if (!closed) throw new IOException("SSH connection closed");
        } finally {
            close();
        }
    }

    static boolean validAppProxyPassword(String password) {
        // App passwords are independent URL-safe random tokens generated on-device.
        return password!=null && password.matches("[A-Za-z0-9_-]{20,128}");
    }

    private String startAppProxy(int port,Session ssh) {
        ServerSocket local=null;
        try {
            local=new ServerSocket();
            local.bind(new InetSocketAddress(InetAddress.getByAddress(new byte[]{127,0,0,1}),port),LIMIT);
            synchronized(listenerGuard) {
                if (closed) { local.close(); return ""; }
                appListener=local;
            }
            final ServerSocket bound=local;
            new Thread(() -> {
                try {
                    while (!closed && ssh.isConnected())
                        submit(bound.accept(),ssh,appPool,appSlots,appProxyPassword,false);
                } catch (IOException e) {
                    if (!closed && ssh.isConnected())
                        trace.add("Tunnel","Local SOCKS5 listener stopped");
                } finally {
                    try { bound.close(); } catch(IOException ignored) {}
                }
            },"ssh-profile-local-socks").start();
            trace.add("Tunnel","Authenticated phone-local SOCKS5 listener started");
            return " · SOCKS5 127.0.0.1:" + port;
        } catch (IOException | RuntimeException e) {
            if (local!=null) try { local.close(); } catch(IOException ignored) {}
            trace.add("Tunnel","Could not bind optional phone-local SOCKS5 port");
            return " · SOCKS5 port " + port + " unavailable";
        }
    }

    private void submit(Socket socket,Session ssh,ExecutorService executor,Semaphore capacity,
                        String token,boolean bridge) throws IOException {
        if (closed || !capacity.tryAcquire()) { socket.close(); return; }
        sockets.add(socket);
        try { executor.submit(() -> proxy(socket,ssh,executor,capacity,token,bridge)); }
        catch (RejectedExecutionException e) {
            sockets.remove(socket); socket.close(); capacity.release();
        }
    }

    static final class Address {
        private final String host;
        private final int port;
        final boolean dns;
        Address(String host, int port) { this(host,port,false); }
        Address(String host, int port, boolean dns) { this.host = host; this.port = port; this.dns = dns; }
        String host() { return host; }
        int port() { return port; }
    }
    static Address request(InputStream in, OutputStream out) throws IOException {
        return request(in,out,null,false);
    }
    static Address request(InputStream in, OutputStream out, String token, boolean bridge) throws IOException {
        DataInputStream d = new DataInputStream(in);
        if (d.readUnsignedByte() != 5) throw new IOException("Expected SOCKS5");
        int count = d.readUnsignedByte();
        int desired = token == null ? 0 : 2;
        boolean offered = false;
        for (int i = 0; i < count; i++) offered |= d.readUnsignedByte() == desired;
        out.write(new byte[]{5, (byte)(offered ? desired : 255)}); out.flush();
        if (!offered) throw new IOException("No supported SOCKS authentication");
        if (token != null) {
            if (d.readUnsignedByte() != 1) throw new IOException("Invalid SOCKS authentication");
            byte[] user = new byte[d.readUnsignedByte()]; d.readFully(user);
            byte[] pass = new byte[d.readUnsignedByte()]; d.readFully(pass);
            boolean valid = Arrays.equals(user,bridge ? new byte[]{'v','p','n'} : new byte[]{'p','r','o','x','y'})
                && MessageDigest.isEqual(pass,token.getBytes(StandardCharsets.US_ASCII));
            out.write(new byte[]{1,(byte)(valid ? 0 : 1)}); out.flush();
            Arrays.fill(pass,(byte)0);
            if (!valid) throw new IOException("Invalid SOCKS authentication");
        }
        int version = d.readUnsignedByte(), cmd = d.readUnsignedByte(), reserved = d.readUnsignedByte();
        if (version != 5 || reserved != 0) throw new IOException("Invalid SOCKS5 request");
        if (cmd != 1 && (!bridge || token == null || cmd != 5)) { reply(out, 7); throw new IOException("Only TCP CONNECT is supported"); }
        int type = d.readUnsignedByte(), length;
        if (type == 1) length = 4;
        else if (type == 4) length = 16;
        else if (type == 3) length = d.readUnsignedByte();
        else { reply(out, 8); throw new IOException("Invalid address type"); }
        byte[] address = new byte[length];
        d.readFully(address);
        String target = type == 3 ? new String(address, StandardCharsets.US_ASCII)
            : InetAddress.getByAddress(address).getHostAddress();
        int port = d.readUnsignedShort();
        if (cmd == 5) return new Address("",0,true);
        if (target.trim().isEmpty() || target.chars().anyMatch(c -> c < 33 || c > 126) || port == 0) {
            reply(out, 8); throw new IOException("Invalid target");
        }
        return new Address(target, port);
    }
    static void reply(OutputStream out, int status) throws IOException {
        out.write(new byte[]{5, (byte) status, 0, 1, 0, 0, 0, 0, 0, 0}); out.flush();
    }
    static void relay(InputStream in, OutputStream out) throws IOException {
        byte[] buffer = new byte[16384];
        for (int n; (n = in.read(buffer)) != -1;) {
            out.write(buffer, 0, n);
            out.flush();
        }
    }
    private void proxy(Socket socket, Session ssh, ExecutorService executor, Semaphore capacity,
                       String token, boolean bridge) {
        ChannelDirectTCPIP channel = null;
        try (Socket client = socket) {
            client.setSoTimeout(TIMEOUT);
            InputStream fromClient = client.getInputStream();
            OutputStream toClient = client.getOutputStream();
            Address address = request(fromClient, toClient, token, bridge);
            if (address.dns) {
                reply(toClient,0);
                DnsTcpRelay.run(fromClient,toClient,(host,query) -> dns(ssh,host,query));
                return;
            }
            channel = (ChannelDirectTCPIP) ssh.openChannel("direct-tcpip");
            channel.setHost(address.host());
            channel.setPort(address.port());
            channel.setOrgIPAddress("127.0.0.1");
            channel.setOrgPort(client.getPort());
            InputStream fromHost = channel.getInputStream();
            OutputStream toHost = channel.getOutputStream();
            try { channel.connect(TIMEOUT); }
            catch (JSchException e) { reply(toClient, 5); return; }
            reply(toClient, 0);
            client.setSoTimeout(0);
            ChannelDirectTCPIP active = channel;
            executor.submit(() -> {
                try (OutputStream remote = toHost) { relay(fromClient, remote); }
                catch (IOException e) { active.disconnect(); }
            });
            relay(fromHost, toClient);
        } catch (IOException | JSchException | RejectedExecutionException ignored) {
            // A failed client request does not stop the tunnel.
        } finally {
            if (channel != null) channel.disconnect();
            sockets.remove(socket);
            capacity.release();
        }
    }
    private byte[] dns(Session ssh, String host, byte[] query) throws IOException {
        ChannelDirectTCPIP channel = null;
        ScheduledFuture<?> timer = null;
        try {
            channel = (ChannelDirectTCPIP)ssh.openChannel("direct-tcpip");
            final ChannelDirectTCPIP active = channel;
            channel.setHost(host); channel.setPort(53);
            channel.setOrgIPAddress("127.0.0.1"); channel.setOrgPort(0);
            DataInputStream in = new DataInputStream(channel.getInputStream());
            DataOutputStream out = new DataOutputStream(channel.getOutputStream());
            channel.connect(5000);
            timer = dnsTimers.schedule(active::disconnect,5,TimeUnit.SECONDS);
            out.writeShort(query.length); out.write(query); out.flush();
            byte[] answer = new byte[in.readUnsignedShort()]; in.readFully(answer); return answer;
        } catch (JSchException | RejectedExecutionException e) {
            throw new IOException("DNS through SSH failed",e);
        } finally {
            if (timer != null) timer.cancel(false);
            if (channel != null) channel.disconnect();
        }
    }
    public void close() {
        closed = true;
        ServerSocket server = listener;
        if (server != null) try { server.close(); } catch (IOException ignored) {}
        synchronized(listenerGuard) {
            if (appListener!=null) try { appListener.close(); } catch(IOException ignored) {}
            appListener=null;
        }
        for (Socket s : sockets) try { s.close(); } catch (IOException ignored) {}
        Session ssh = session;
        if (ssh != null) ssh.disconnect();
        Session via = jumpSession;
        if (via != null) via.disconnect();
        pool.shutdownNow();
        if (appPool!=null) appPool.shutdownNow();
        if (dnsTimers != null) dnsTimers.shutdownNow();
    }
}
