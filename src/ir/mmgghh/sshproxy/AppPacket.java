package ir.mmgghh.sshproxy;

import java.net.*;
import java.util.Arrays;

final class AppPacket {
    static final int TCP=6, UDP=17;
    final int protocol;
    final InetSocketAddress source,destination;
    private AppPacket(int protocol,InetSocketAddress source,InetSocketAddress destination) {
        this.protocol=protocol; this.source=source; this.destination=destination;
    }
    static int word(byte[] bytes,int index) {
        return ((bytes[index]&255)<<8) | (bytes[index+1]&255);
    }
    static AppPacket decode(byte[] bytes,int length) {
        if(length<20 || length>bytes.length) return null;
        int version=(bytes[0]&255)>>>4, pos, protocol, total, src, dst, width;
        if(version==4) {
            pos=(bytes[0]&15)*4; protocol=bytes[9]&255; total=word(bytes,2);
            if(pos<20 || (word(bytes,6)&0x3fff)!=0) return null;
            src=12; dst=16; width=4;
        } else if(version==6 && length>=40) {
            pos=40; protocol=bytes[6]&255; total=word(bytes,4)+40;
            while(protocol==0 || protocol==43 || protocol==60) {
                if(pos+2>length || pos+2>total || protocol==43) return null;
                protocol=bytes[pos]&255;
                pos+=((bytes[pos+1]&255)+1)*8;
            }
            src=8; dst=24; width=16;
        } else return null;
        if(total!=length || (protocol!=TCP && protocol!=UDP) || pos+(protocol==TCP?20:8)>total) return null;
        if(protocol==UDP && word(bytes,pos+4)!=total-pos) return null;
        if(protocol==TCP) {
            int header=((bytes[pos+12]&255)>>>4)*4;
            if(header<20 || pos+header>total) return null;
        }
        try {
            return new AppPacket(protocol,
                new InetSocketAddress(InetAddress.getByAddress(Arrays.copyOfRange(bytes,src,src+width)),word(bytes,pos)),
                new InetSocketAddress(InetAddress.getByAddress(Arrays.copyOfRange(bytes,dst,dst+width)),word(bytes,pos+2)));
        } catch(UnknownHostException e) { return null; }
    }
    boolean isSharedResolver() {
        return destination.getPort()==53 && ("1.1.1.1".equals(destination.getHostString())
            || "1.0.0.1".equals(destination.getHostString()));
    }
}
