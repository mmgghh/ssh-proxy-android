package ir.mmgghh.sshproxy;

import java.io.*;
import java.lang.reflect.*;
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
    private static Tunnel.Address request(Method m, int mode, String user, String given, int command,
                                          String expected, ByteArrayOutputStream response) throws Exception {
        try {
            return (Tunnel.Address)m.invoke(null,new ByteArrayInputStream(packet(mode,user,given,command)),response,expected);
        } catch (InvocationTargetException e) {
            if (e.getCause() instanceof IOException) throw (IOException)e.getCause();
            throw e;
        }
    }
    private static void reject(Method m,int mode,String user,String given,int cmd,String expected,byte... reply) throws Exception {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try { request(m,mode,user,given,cmd,expected,bytes); throw new AssertionError("Unexpected SOCKS authorization"); }
        catch (IOException expectedRejection) {}
        byte[] response = bytes.toByteArray();
        if (response.length < reply.length || !Arrays.equals(Arrays.copyOf(response,reply.length),reply))
            throw new AssertionError("Incorrect SOCKS rejection");
    }
    public static void main(String[] args) throws Exception {
        Method request = Tunnel.class.getDeclaredMethod("request",InputStream.class,OutputStream.class,String.class);
        request.setAccessible(true);
        reject(request,0,"","",1,TOKEN,(byte)5,(byte)255);
        reject(request,2,"vpn","incorrect",1,TOKEN,(byte)5,(byte)2,(byte)1,(byte)1);
        reject(request,2,"wrong",TOKEN,1,TOKEN,(byte)5,(byte)2,(byte)1,(byte)1);
        reject(request,2,"vpn",TOKEN,3,TOKEN,(byte)5,(byte)2,(byte)1,(byte)0,(byte)5,(byte)7);
        reject(request,0,"","",5,null,(byte)5,(byte)0,(byte)5,(byte)7);
        Tunnel.Address connect = request(request,2,"vpn",TOKEN,1,TOKEN,new ByteArrayOutputStream());
        Tunnel.Address dns = request(request,2,"vpn",TOKEN,5,TOKEN,new ByteArrayOutputStream());
        if (connect.dns || connect.port()!=53 || !connect.host().equals("1.1.1.1") || !dns.dns)
            throw new AssertionError("Incorrect authenticated request behavior");
        System.out.println("PASS: VPN listener requires its token; legacy SOCKS and VPN reject general UDP");
    }
}
