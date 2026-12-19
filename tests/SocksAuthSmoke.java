package ir.mmgghh.sshproxy;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

public final class SocksAuthSmoke {
    private static final String TOKEN = "disposable-fixture-only";
    private static byte[] packet(int mode, String user, String secret, int command) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        bytes.write(new byte[]{5,1,(byte)mode});
        if (mode == 2) {
            byte[] handle = user.getBytes(StandardCharsets.US_ASCII), key = secret.getBytes(StandardCharsets.US_ASCII);
            bytes.write(1); bytes.write(handle.length); bytes.write(handle); bytes.write(key.length); bytes.write(key);
        }
        bytes.write(new byte[]{5,(byte)command,0,1,1,1,1,1,0,53});
        return bytes.toByteArray();
    }
    private static Tunnel.Address request(int mode,String user,String given,int command,
                                          String expected,boolean bridge,ByteArrayOutputStream response) throws Exception {
        return Tunnel.request(new ByteArrayInputStream(packet(mode,user,given,command)),response,expected,bridge);
    }
    private static void reject(int mode,String user,String given,int cmd,String expected,boolean bridge,byte... reply) throws Exception {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try { request(mode,user,given,cmd,expected,bridge,bytes); throw new AssertionError("Unexpected SOCKS authorization"); }
        catch (IOException expectedRejection) {}
        byte[] response = bytes.toByteArray();
        if (response.length < reply.length || !Arrays.equals(Arrays.copyOf(response,reply.length),reply))
            throw new AssertionError("Incorrect SOCKS rejection");
    }
    public static void main(String[] args) throws Exception {
        reject(0,"","",1,TOKEN,true,(byte)5,(byte)255);
        reject(2,"vpn","incorrect",1,TOKEN,true,(byte)5,(byte)2,(byte)1,(byte)1);
        reject(2,"proxy",TOKEN,1,TOKEN,true,(byte)5,(byte)2,(byte)1,(byte)1);
        reject(2,"vpn",TOKEN,3,TOKEN,true,(byte)5,(byte)2,(byte)1,(byte)0,(byte)5,(byte)7);
        reject(0,"","",5,null,false,(byte)5,(byte)0,(byte)5,(byte)7);
        reject(0,"","",1,TOKEN,false,(byte)5,(byte)255);
        reject(2,"vpn",TOKEN,1,TOKEN,false,(byte)5,(byte)2,(byte)1,(byte)1);
        for (int cmd:new int[]{3,5})
            reject(2,"proxy",TOKEN,cmd,TOKEN,false,(byte)5,(byte)2,(byte)1,(byte)0,(byte)5,(byte)7);
        Tunnel.Address connect = request(2,"proxy",TOKEN,1,TOKEN,false,new ByteArrayOutputStream());
        Tunnel.Address dns = request(2,"vpn",TOKEN,5,TOKEN,true,new ByteArrayOutputStream());
        if (connect.dns || connect.port()!=53 || !connect.host().equals("1.1.1.1") || !dns.dns)
            throw new AssertionError("Incorrect authenticated request behavior");
        System.out.println("PASS: optional app proxy requires independent credentials and accepts TCP only; VPN bridge retains private DNS");
    }
}
