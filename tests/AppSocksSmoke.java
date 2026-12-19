package ir.mmgghh.sshproxy;

import java.io.*;
import java.net.*;

public final class AppSocksSmoke {
    public static void main(String[] args) throws Exception {
        int sshPort=Integer.parseInt(args[0]), localPort=Integer.parseInt(args[2]);
        String pin=args[1], password="-".equals(args[3]) ? null : args[3];
        Profile profile=Profile.parse("Fixture","test@127.0.0.1:"+sshPort,String.valueOf(localPort));
        Tunnel.Login login=new Tunnel.Login(profile.target,"loopback-only-test",null);
        try (ServerSocket bridge=new ServerSocket(0,16,InetAddress.getByAddress(new byte[]{127,0,0,1}))) {
            ConnectionLoop loop=new ConnectionLoop();
            Thread control=new Thread(() -> {
                try { System.in.read(); loop.stop(); } catch(IOException ignored) {}
            });
            control.setDaemon(true);
            control.start();
            System.out.println("BRIDGE " + bridge.getLocalPort());
            loop.run(profile,login,null,(e,r,f)->pin.equals(f),System.out::println,
                null,bridge,"private-worker-fixture",password);
        }
    }
}
