package ir.mmgghh.sshproxy;
import com.jcraft.jsch.Logger;
public final class RedactionSmoke {
    public static void main(String[] args) {
        Diagnostics trace=new Diagnostics();
        Logger log=trace.logger("Jump host");
        for (String line : new String[] {
            "Connecting to secret-host.example port 2222",
            "identity secret-user/private-key-filename",
            "Next authentication method: password,secret-payload",
            "ssh-rsa auth success secret-fingerprint",
            "ssh-ed25519 not available for identity SECRET-FILENAME"
        }) log.log(Logger.DEBUG,line);
        log.log(Logger.INFO,"Next authentication method: publickey");
        log.log(Logger.DEBUG,"rsa-sha2-512 preauth failure");
        String text=trace.export();
        if(!text.contains("Trying publickey") || !text.contains("server rejected the public-key probe")
           || !text.contains("ssh-ed25519 is unavailable") || text.contains("secret") || text.contains("SECRET"))
            throw new AssertionError(text);
        if (Diagnostics.serverMethods("Auth fail for methods 'publickey,SECRET'") != null)
            throw new AssertionError("Raw text passed method redaction");
        for (int i=0;i<140;i++) trace.add("Tunnel","test event "+i);
        if (trace.export().split("\n").length != 121) throw new AssertionError("Log is not bounded");
        trace.reset();
        if(trace.hasEvents()) throw new AssertionError("Reset failed");
    }
}
