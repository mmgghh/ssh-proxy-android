package ir.mmgghh.sshproxy;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.UUID;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/** Encrypted key files, independent of the picker URI or original file. */
final class KeyVault {
    static final int MAX_KEY = 65536;
    private static final String PREFIX = "vault:";
    private static final byte VERSION = 1;
    private static final int IV_BYTES = 12;
    private final File directory;
    private final SecretKey master;

    KeyVault(File directory, SecretKey master) throws IOException {
        this.directory = directory; this.master = master;
        if (!directory.isDirectory() && !directory.mkdirs() && !directory.isDirectory())
            throw new IOException("Cannot create private key storage");
    }
    static boolean containsRef(String value) {
        return value != null && value.matches("vault:[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}");
    }
    private File path(String ref) {
        if (!containsRef(ref)) throw new IllegalArgumentException("Invalid private key reference");
        return new File(directory,ref.substring(PREFIX.length()) + ".key");
    }
    private Cipher cipher(int operation,String ref,byte[] iv) throws GeneralSecurityException {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        if (operation == Cipher.ENCRYPT_MODE) c.init(operation,master);
        else c.init(operation,master,new GCMParameterSpec(128,iv));
        c.updateAAD((VERSION + ":" + ref).getBytes(StandardCharsets.US_ASCII));
        return c;
    }
    String copy(byte[] plain) throws IOException, GeneralSecurityException {
        if (plain.length < 1 || plain.length > MAX_KEY) throw new IOException("Invalid key size");
        String ref = PREFIX + UUID.randomUUID();
        Cipher c = cipher(Cipher.ENCRYPT_MODE,ref,null);
        byte[] iv = c.getIV();
        if (iv == null || iv.length != IV_BYTES) throw new GeneralSecurityException("Unexpected encryption IV");
        byte[] sealed = c.doFinal(plain);
        File tmp = File.createTempFile("pending-", ".tmp", directory);
        try {
            try (FileOutputStream stream = new FileOutputStream(tmp)) {
                stream.write(VERSION); stream.write(iv); stream.write(sealed);
                stream.getFD().sync();
            }
            Files.move(tmp.toPath(),path(ref).toPath(),StandardCopyOption.ATOMIC_MOVE);
            return ref;
        } finally {
            if (tmp.exists()) Files.deleteIfExists(tmp.toPath());
            Arrays.fill(sealed,(byte)0);
        }
    }
    byte[] read(String ref) throws IOException, GeneralSecurityException {
        byte[] sealed;
        try (FileInputStream in = new FileInputStream(path(ref))) {
            sealed = bounded(in,MAX_KEY + 1 + IV_BYTES + 16);
        }
        try {
            if (sealed.length <= 1 + IV_BYTES + 16 || sealed[0] != VERSION)
                throw new IOException("Invalid encrypted private key");
            byte[] iv = Arrays.copyOfRange(sealed,1,1+IV_BYTES);
            return cipher(Cipher.DECRYPT_MODE,ref,iv).doFinal(sealed,1+IV_BYTES,sealed.length-1-IV_BYTES);
        } finally { Arrays.fill(sealed,(byte)0); }
    }
    void delete(String ref) throws IOException {
        if (containsRef(ref)) Files.deleteIfExists(path(ref).toPath());
    }
    static byte[] bounded(InputStream in,int max) throws IOException {
        byte[] bytes = new byte[max + 1];
        try {
            int n = 0;
            while (n < bytes.length) {
                int got = in.read(bytes,n,bytes.length-n);
                if (got < 0) break;
                if (got == 0) {
                    int one = in.read(); if (one < 0) break;
                    bytes[n++] = (byte) one;
                } else n += got;
            }
            if (n == 0 || n > max) throw new IOException("File is empty or too large");
            return Arrays.copyOf(bytes,n);
        } finally { Arrays.fill(bytes,(byte)0); }
    }
}
