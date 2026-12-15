package ir.mmgghh.sshproxy;

import java.io.*;
import java.util.Arrays;

public final class DnsTcpRelaySmoke {
    static byte[] input(byte[] address,int port) throws Exception {
        ByteArrayOutputStream b=new ByteArrayOutputStream();
        DataOutputStream d=new DataOutputStream(b);
        d.writeShort(12); d.writeByte(6+address.length); d.writeByte(address.length==4?1:4);
        d.write(address); d.writeShort(port);
        d.write(new byte[]{1,2,1,0,0,1,0,0,0,0,0,0});
        return b.toByteArray();
    }
    public static void main(String[] args) throws Exception {
        for(byte[] address : new byte[][]{DnsTcpRelay.PRIMARY,DnsTcpRelay.SECONDARY,
                {0,0,0,0,0,0,0,0,0,0,(byte)255,(byte)255,1,1,1,1}}) {
            ByteArrayOutputStream b=new ByteArrayOutputStream();
            byte[] request=input(address,53);
            int[] calls={0};
            try {
                DnsTcpRelay.run(new ByteArrayInputStream(request),b,(host,dns) -> {
                    calls[0]++;
                    if(!host.equals(address[1]==0&&address.length==4?"1.0.0.1":"1.1.1.1")) throw new AssertionError(host);
                    dns[2]|=(byte)0x80;return dns;
                });
            } catch(EOFException expected) {}
            request[request.length-10]|=(byte)0x80;
            if(calls[0]!=1 || !Arrays.equals(request,b.toByteArray())) throw new AssertionError("DNS wire response mismatch");
        }
        for(byte[] request:new byte[][]{input(new byte[]{9,9,9,9},53),input(DnsTcpRelay.PRIMARY,443)}) {
            try {
                DnsTcpRelay.run(new ByteArrayInputStream(request),new ByteArrayOutputStream(),(host,dns)->{
                    throw new AssertionError("An unapproved UDP destination reached the relay");
                });
                throw new AssertionError("Expected UDP to be dropped");
            } catch(IOException expected) {}
        }
        try {
            DnsTcpRelay.run(new ByteArrayInputStream(input(DnsTcpRelay.PRIMARY,53)),new ByteArrayOutputStream(),(host,dns)->{
                byte[] modified=dns.clone(); modified[0]++; modified[2]|=(byte)0x80; return modified;
            });
            throw new AssertionError("Mismatched DNS ID accepted");
        } catch(IOException expected) {}
        System.out.println("PASS: DNS TCP framing for IPv4 and IPv4-mapped addresses; rejects other UDP and mismatched DNS replies");
    }
}
