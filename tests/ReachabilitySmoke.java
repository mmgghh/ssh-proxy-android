package ir.mmgghh.sshproxy;

import java.net.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

/** No real user servers or resolvers; only loopback and deterministic injected failures. */
public final class ReachabilitySmoke {
    private static void require(boolean value,String what) {
        if(!value) throw new AssertionError(what);
    }

    private static void result(Reachability.Result actual,Reachability.Dns dns,Reachability.Tcp tcp) {
        require(actual.dns==dns && actual.tcp==tcp,"Expected "+dns+"/"+tcp+", got "+actual.dns+"/"+actual.tcp);
    }

    public static void main(String[] args) throws Exception {
        InetAddress loopback=InetAddress.getByAddress(new byte[]{127,0,0,1});
        try (ServerSocket server=new ServerSocket(0,1,loopback)) {
            server.setSoTimeout(2000);
            Endpoint endpoint=new Endpoint("never-display-user","127.0.0.1",server.getLocalPort());
            result(Reachability.probe(endpoint,new Reachability.Cancellation()),
                Reachability.Dns.RESOLVED,Reachability.Tcp.OPEN);
            try(Socket peer=server.accept()) {
                peer.setSoTimeout(500);
                require(peer.getInputStream().read()==-1,"TCP probe must close without sending a payload");
            }
        }

        Endpoint endpoint=new Endpoint("test","selected.invalid",23122);
        AtomicInteger connections=new AtomicInteger();
        Reachability.Connector neverConnect=(socket,address,timeout) -> connections.incrementAndGet();
        result(Reachability.probe(endpoint,new Reachability.Cancellation(),host -> {
            require(endpoint.host.equals(host),"Only the chosen host may be looked up");
            throw new UnknownHostException("not printed");
        },neverConnect,500,500),Reachability.Dns.NOT_FOUND,Reachability.Tcp.NOT_RUN);

        result(Reachability.probe(endpoint,new Reachability.Cancellation(),host -> {
            try { Thread.sleep(1000); } catch(InterruptedException ignored) { }
            return new InetAddress[]{loopback};
        },neverConnect,30,500),Reachability.Dns.TIMED_OUT,Reachability.Tcp.NOT_RUN);

        Reachability.Cancellation cancelled=new Reachability.Cancellation();
        cancelled.cancel();
        result(Reachability.probe(endpoint,cancelled,host -> {
            throw new AssertionError("Pre-cancelled probes must not resolve DNS");
        },neverConnect,500,500),Reachability.Dns.CANCELLED,Reachability.Tcp.NOT_RUN);
        require(connections.get()==0,"No TCP connection without a resolved endpoint");

        AtomicInteger attempts=new AtomicInteger();
        result(Reachability.probe(endpoint,new Reachability.Cancellation(),host ->
            new InetAddress[]{loopback,loopback,loopback,loopback},(socket,address,timeout) -> {
                require(address.getPort()==endpoint.port,"No probing other ports");
                require(address.getAddress().equals(loopback),"Only the chosen host's resolved addresses");
                require(timeout>0 && timeout<=500,"Each TCP attempt must be bounded");
                attempts.incrementAndGet();
                throw new ConnectException("not printed");
            },500,500),Reachability.Dns.RESOLVED,Reachability.Tcp.REFUSED);
        require(attempts.get()==3,"Address alternatives are limited");

        Reachability.Cancellation abort=new Reachability.Cancellation();
        CountDownLatch connecting=new CountDownLatch(1);
        AtomicReference<Reachability.Result> out=new AtomicReference<>();
        AtomicReference<Socket> seen=new AtomicReference<>();
        Thread worker=new Thread(() -> out.set(Reachability.probe(endpoint,abort,host ->
            new InetAddress[]{loopback},(socket,address,timeout) -> {
                seen.set(socket);
                connecting.countDown();
                long end=System.nanoTime()+TimeUnit.SECONDS.toNanos(2);
                while(!socket.isClosed() && System.nanoTime()<end) {
                    try { Thread.sleep(5); } catch(InterruptedException e) { Thread.currentThread().interrupt(); break; }
                }
                throw new SocketException("closed");
            },500,500)));
        worker.setDaemon(true);
        worker.start();
        require(connecting.await(1,TimeUnit.SECONDS),"Probe reached connect");
        abort.cancel();
        worker.join(1000);
        require(seen.get().isClosed() && !worker.isAlive(),"Cancellation closes the current socket");
        result(out.get(),Reachability.Dns.RESOLVED,Reachability.Tcp.CANCELLED);
        System.out.println("PASS connection diagnostics: selected endpoint only, TCP without payload, bounded DNS/TCP, cancellation closes socket.");
    }
}
