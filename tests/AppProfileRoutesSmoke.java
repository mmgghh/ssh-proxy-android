package ir.mmgghh.sshproxy;

import java.util.*;

public final class AppProfileRoutesSmoke {
    public static void main(String[] args) {
        AppProfileRoutes.Rule include=new AppProfileRoutes.Rule(1,Arrays.asList(10001,10002));
        AppProfileRoutes.Rule lower=new AppProfileRoutes.Rule(1,Arrays.asList(10002,10003));
        AppProfileRoutes ordered=new AppProfileRoutes(Arrays.asList(include,lower),0,Collections.singleton(10001));
        assert ordered.profile(10001,false)==-1; // Direct is outside the VPN.
        assert ordered.profile(10002,false)==0 && ordered.profile(10003,false)==1;
        assert ordered.profile(10004,false)==-1 && ordered.profile(10004,true)==-1;
        assert ordered.profile(-1,false)==-1 && ordered.profile(-1,true)==0; // Shared Android resolver.
        AppProfileRoutes.Rule exclude=new AppProfileRoutes.Rule(2,Collections.singleton(10002));
        AppProfileRoutes mixed=new AppProfileRoutes(Arrays.asList(exclude,lower),0,Collections.emptySet());
        assert mixed.profile(10004,false)==0 && mixed.profile(10002,false)==1;
        byte[] ip=new byte[40];
        ip[0]=0x45; ip[3]=40; ip[9]=6; ip[12]=(byte)198; ip[13]=18; ip[15]=1;
        ip[16]=1; ip[17]=1; ip[18]=1; ip[19]=1; ip[20]=(byte)0xab; ip[21]=1;
        ip[23]=53; ip[32]=0x50;
        assert AppPacket.decode(ip,ip.length).isSharedResolver();
        ip[6]=0x20;
        assert AppPacket.decode(ip,ip.length)==null;
        System.out.println("PASS: ordered profile priority, explicit Direct, unmatched blocking and shared DNS boundary");
    }
}
