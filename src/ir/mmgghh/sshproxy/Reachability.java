package ir.mmgghh.sshproxy;

import java.io.IOException;
import java.net.*;
import java.util.concurrent.*;

/** A bounded, no-payload TCP preflight to a configured endpoint using default system routing. */
final class Reachability {
    private static final int DNS_TIMEOUT_MS=3500, CONNECT_TIMEOUT_MS=4000;
    private static final int MAX_ADDRESSES=3;

    // Android's blocking system resolver need not respond to interrupt. Limit the number of
    // outstanding native lookups even if a user repeatedly leaves and reopens Diagnostics.
    private static final ExecutorService DNS_WORKERS=new ThreadPoolExecutor(0,2,30,TimeUnit.SECONDS,
        new SynchronousQueue<>(),r -> {
            Thread t=new Thread(r,"ssh-diagnostic-dns");
            t.setDaemon(true);
            return t;
        });

    enum Dns { RESOLVED, NOT_FOUND, TIMED_OUT, BUSY, ERROR, CANCELLED }
    enum Tcp { NOT_RUN, OPEN, REFUSED, TIMED_OUT, NO_ROUTE, ERROR, CANCELLED }

    static final class Result {
        final Dns dns;
        final Tcp tcp;
        Result(Dns dns,Tcp tcp) { this.dns=dns; this.tcp=tcp; }
    }

    interface Resolver { InetAddress[] resolve(String host) throws UnknownHostException; }
    interface Connector { void connect(Socket socket,InetSocketAddress address,int timeout) throws IOException; }

    /** One token per run; may be cancelled from the UI thread during lookup or connect. */
    static final class Cancellation {
        private volatile boolean cancelled;
        private Future<?> lookup;
        private Socket socket;

        boolean cancelled() { return cancelled; }

        void cancel() {
            Future<?> pending;
            Socket active;
            synchronized(this) {
                cancelled=true;
                pending=lookup;
                active=socket;
                lookup=null;
                socket=null;
            }
            if(pending!=null) pending.cancel(true);
            if(active!=null) try { active.close(); } catch(IOException ignored) { }
        }

        synchronized boolean track(Future<?> pending) {
            if(cancelled) { pending.cancel(true); return false; }
            lookup=pending;
            return true;
        }

        synchronized boolean track(Socket active) {
            if(cancelled) return false;
            socket=active;
            return true;
        }

        synchronized void forgetLookup() { lookup=null; }
        synchronized void forgetSocket() { socket=null; }
    }

    static Result probe(Endpoint endpoint,Cancellation cancel) {
        return probe(endpoint,cancel,InetAddress::getAllByName,Socket::connect,DNS_TIMEOUT_MS,CONNECT_TIMEOUT_MS);
    }

    static Result probe(Endpoint endpoint,Cancellation cancel,Resolver resolver,Connector connector,
            int dnsTimeoutMs,int connectBudgetMs) {
        if(cancel.cancelled()) return new Result(Dns.CANCELLED,Tcp.NOT_RUN);
        Future<InetAddress[]> lookup;
        try {
            lookup=DNS_WORKERS.submit(() -> resolver.resolve(endpoint.host));
        } catch(RejectedExecutionException e) {
            return new Result(Dns.BUSY,Tcp.NOT_RUN);
        }
        if(!cancel.track(lookup)) return new Result(Dns.CANCELLED,Tcp.NOT_RUN);

        InetAddress[] addresses;
        try {
            addresses=lookup.get(dnsTimeoutMs,TimeUnit.MILLISECONDS);
        } catch(TimeoutException e) {
            lookup.cancel(true);
            return new Result(Dns.TIMED_OUT,Tcp.NOT_RUN);
        } catch(ExecutionException e) {
            return new Result(e.getCause() instanceof UnknownHostException ? Dns.NOT_FOUND : Dns.ERROR,Tcp.NOT_RUN);
        } catch(CancellationException e) {
            return new Result(Dns.CANCELLED,Tcp.NOT_RUN);
        } catch(InterruptedException e) {
            lookup.cancel(true);
            Thread.currentThread().interrupt();
            return new Result(Dns.CANCELLED,Tcp.NOT_RUN);
        } finally {
            cancel.forgetLookup();
        }

        if(addresses==null || addresses.length==0) return new Result(Dns.NOT_FOUND,Tcp.NOT_RUN);
        long deadline=System.nanoTime()+TimeUnit.MILLISECONDS.toNanos(connectBudgetMs);
        int count=Math.min(addresses.length,MAX_ADDRESSES);
        Tcp result=Tcp.ERROR;
        for(int i=0;i<count;i++) {
            if(cancel.cancelled()) return new Result(Dns.RESOLVED,Tcp.CANCELLED);
            long remaining=TimeUnit.NANOSECONDS.toMillis(deadline-System.nanoTime());
            if(remaining<=0) return new Result(Dns.RESOLVED,Tcp.TIMED_OUT);
            // Share the remaining budget so a slow IPv6 candidate cannot consume the entire
            // attempt before IPv4 (or another address for the same selected endpoint).
            int timeout=(int)Math.max(1,remaining/(count-i));
            try(Socket socket=new Socket()) {
                if(!cancel.track(socket)) return new Result(Dns.RESOLVED,Tcp.CANCELLED);
                connector.connect(socket,new InetSocketAddress(addresses[i],endpoint.port),timeout);
                return new Result(Dns.RESOLVED,cancel.cancelled() ? Tcp.CANCELLED : Tcp.OPEN);
            } catch(SocketTimeoutException e) {
                result=Tcp.TIMED_OUT;
            } catch(NoRouteToHostException e) {
                result=Tcp.NO_ROUTE;
            } catch(ConnectException e) {
                // Android's ConnectException may represent a refused or unreachable endpoint.
                result=Tcp.REFUSED;
            } catch(IOException | SecurityException e) {
                result=Tcp.ERROR;
            } finally {
                cancel.forgetSocket();
            }
        }
        return new Result(Dns.RESOLVED,cancel.cancelled() ? Tcp.CANCELLED : result);
    }

    private Reachability() { }
}
