package ir.mmgghh.sshproxy.test;

import android.app.*;
import android.os.Bundle;
import java.net.*;
import java.io.*;
import java.nio.charset.StandardCharsets;

public final class LocalProxyProbe extends Instrumentation {
    private Bundle args;
    @Override public void onCreate(Bundle b) { args=b; start(); }
    @Override public void onStart() {
        Bundle result=new Bundle();
        try {
            for(int n=0;n<2;n++) {
                int port=Integer.parseInt(args.getString("port"+n));
                if("closed".equals(args.getString("phase"))) {
                    try (Socket s=connect(port)) { throw new AssertionError("Proxy still listening after Disconnect"); }
                    catch(ConnectException closed) { continue; }
                }
                check(call(port,args.getString("password"+n),args.getString("web"+n)),"wrong profile egress");
                check(!call(port,args.getString("password"+(1-n)),args.getString("web"+n)),"accepted sibling's password");
                check(!call(port,args.getString("password"+n),args.getString("web"+(1-n))),"unexpected fixture destination allowed");
            }
            result.putString("stream","\nPASS excluded Android app "+args.getString("phase")+"\n");
            finish(Activity.RESULT_OK,result);
        } catch(Throwable e) {
            result.putString("stream","\nFAIL excluded Android app: "+e+"\n");
            finish(Activity.RESULT_CANCELED,result);
        }
    }
    private static Socket connect(int port) throws IOException {
        Socket s=new Socket();
        try {
            s.connect(new InetSocketAddress(InetAddress.getByAddress(new byte[]{127,0,0,1}),port),3500);
            s.setSoTimeout(3500);
            return s;
        } catch(IOException e) { s.close(); throw e; }
    }
    private static boolean call(int port,String password,String destination) throws IOException {
        try (Socket s=connect(port)) {
            DataInputStream in=new DataInputStream(s.getInputStream());
            DataOutputStream out=new DataOutputStream(s.getOutputStream());
            out.write(new byte[]{5,1,2}); out.flush();
            if(in.readUnsignedShort()!=0x0502) return false;
            byte[] secret=password.getBytes(StandardCharsets.US_ASCII);
            out.write(new byte[]{1,5,'p','r','o','x','y'}); out.writeByte(secret.length); out.write(secret); out.flush();
            if(in.readUnsignedShort()!=0x0100) return false;
            out.write(new byte[]{5,1,0,1,127,0,0,1}); out.writeShort(Integer.parseInt(destination)); out.flush();
            byte[] response=new byte[10]; in.readFully(response);
            if(response[1]!=0) return false;
            out.write("GET / HTTP/1.1\r\nHost: fixture\r\nConnection: close\r\n\r\n".getBytes(StandardCharsets.US_ASCII)); out.flush();
            BufferedReader r=new BufferedReader(new InputStreamReader(in,StandardCharsets.US_ASCII));
            String line; while((line=r.readLine())!=null) if("TUNNELS".equals(line)) return true;
            return false;
        }
    }
    private static void check(boolean ok,String msg) { if(!ok) throw new AssertionError(msg); }
}
