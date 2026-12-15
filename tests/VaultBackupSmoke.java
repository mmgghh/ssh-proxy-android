package ir.mmgghh.sshproxy;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.util.*;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
public final class VaultBackupSmoke {
    public static void main(String[] args) throws Exception {
        Path dir=Files.createTempDirectory("vault-backup-smoke");
        KeyGenerator g=KeyGenerator.getInstance("AES"); g.init(256); SecretKey master=g.generateKey();
        File store=dir.resolve("internal").toFile();
        KeyVault vault=new KeyVault(store,master);
        Path external=dir.resolve("external-private-key");
        byte[] source="private fixture marker for redaction".getBytes(StandardCharsets.UTF_8);
        Files.write(external,source);
        String ref;
        try(InputStream in=Files.newInputStream(external)) { ref=vault.copy(KeyVault.bounded(in,KeyVault.MAX_KEY)); }
        Files.delete(external);
        KeyVault reopened=new KeyVault(store,master);
        if(!Arrays.equals(source,reopened.read(ref))) throw new AssertionError("Could not read the key after removing source");
        File[] files=store.listFiles();
        if(files==null || files.length!=1) throw new AssertionError("Vault not atomic");
        byte[] sealed=Files.readAllBytes(files[0].toPath());
        if(new String(sealed,StandardCharsets.ISO_8859_1).contains(new String(source,StandardCharsets.UTF_8)))
            throw new AssertionError("Private key saved in plaintext");
        sealed[sealed.length-1]^=1; Files.write(files[0].toPath(),sealed);
        try { reopened.read(ref); throw new AssertionError("Accepted tampered key"); }
        catch(GeneralSecurityException expected) {}
        try { vault.read("vault:../external"); throw new AssertionError("Accepted invalid reference"); }
        catch(IllegalArgumentException expected) {}
        vault.delete(ref);
        if(store.listFiles().length!=0) throw new AssertionError("Remove private key failed");
        Files.delete(store.toPath()); Files.delete(dir);

        Profile p=Profile.parse("Demo","ssh -J jump@proxy.example:22 a@target.example:2222","1082");
        Profile alt=Profile.parse("Demo","other@second.example","1080");
        byte[] encoded=ProfileBackup.write(Collections.singletonList(p));
        String json=new String(encoded,StandardCharsets.UTF_8);
        if(!json.contains("proxy.example") || !json.contains("1082") || json.contains("password") || json.contains("vault:"))
            throw new AssertionError("Unexpected export metadata");
        List<Profile> restored=ProfileBackup.read(encoded);
        if(!Arrays.equals(encoded,ProfileBackup.write(restored))) throw new AssertionError("Nonstable profile backup");
        if(!ProfileBackup.mergeNew(Collections.singletonList(p),restored).isEmpty()) throw new AssertionError("Duplicated profile");
        List<Profile> renamed=ProfileBackup.mergeNew(Collections.singletonList(p),Arrays.asList(alt,alt));
        if(renamed.size()!=1 || !renamed.get(0).name.equals("Demo (2)")) throw new AssertionError("Name conflict incorrectly resolved");
        try { ProfileBackup.read(json.replace("ssh-proxy-profiles","unexpected").getBytes(StandardCharsets.UTF_8)); throw new AssertionError("Accepted other data"); }
        catch(org.json.JSONException expected) {}
        System.out.println("PASS private key after deleting original, ciphertext protection and tamper rejection, profile round-trip and non-destructive import");
    }
}
