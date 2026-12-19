package ir.mmgghh.sshproxy;

import android.content.Context;
import android.net.Uri;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import com.jcraft.jsch.JSch;
import com.jcraft.jsch.JSchException;
import com.jcraft.jsch.KeyPair;
import java.io.*;
import java.security.*;
import java.util.Arrays;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;

final class AndroidKeyVault {
    private static final String ALIAS = "sshproxy-private-keys-v1";
    private final Context context;

    AndroidKeyVault(Context ctx) { context = ctx.getApplicationContext(); }

    private static synchronized SecretKey master() throws IOException, GeneralSecurityException {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        Key key = ks.getKey(ALIAS,null);
        if (key instanceof SecretKey) return (SecretKey) key;
        KeyGenerator g = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES,"AndroidKeyStore");
        g.init(new KeyGenParameterSpec.Builder(ALIAS,KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256).setRandomizedEncryptionRequired(true).build());
        return g.generateKey();
    }
    private KeyVault storage() throws IOException, GeneralSecurityException {
        return new KeyVault(new File(context.getNoBackupFilesDir(),"ssh-keys"),master());
    }

    private KeyVault localSocksStorage() throws IOException, GeneralSecurityException {
        return new KeyVault(new File(context.getNoBackupFilesDir(),"local-socks"),master());
    }

    String storeLocalSocksPassword(byte[] password) throws IOException, GeneralSecurityException {
        return localSocksStorage().copy(password);
    }
    byte[] readLocalSocksPassword(String ref) throws IOException, GeneralSecurityException {
        return localSocksStorage().read(ref);
    }
    void deleteLocalSocksPassword(String ref) throws IOException, GeneralSecurityException {
        localSocksStorage().delete(ref);
    }

    static final class Imported {
        final String reference;
        final boolean requiresPassphrase;
        Imported(String reference,boolean requiresPassphrase) { this.reference = reference; this.requiresPassphrase = requiresPassphrase; }
    }

    Imported importKey(Uri document) throws IOException, GeneralSecurityException, JSchException {
        // Only the foreground file-picker result is needed; no persistent file permission is requested.
        try (InputStream in = context.getContentResolver().openInputStream(document)) {
            if (in == null) throw new IOException("Could not open selected file");
            return importStream(in);
        }
    }
    Imported importStream(InputStream in) throws IOException, GeneralSecurityException, JSchException {
        byte[] plain = KeyVault.bounded(in,KeyVault.MAX_KEY);
        byte[] check = plain.clone();
        KeyPair parsed = null;
        try {
            parsed = KeyPair.load(new JSch(),check,null);
            return new Imported(storage().copy(plain),parsed.isEncrypted());
        } finally {
            if (parsed != null) parsed.dispose();
            Arrays.fill(check,(byte)0); Arrays.fill(plain,(byte)0);
        }
    }
    byte[] read(String ref) throws IOException, GeneralSecurityException { return storage().read(ref); }
    void delete(String ref) throws IOException, GeneralSecurityException { storage().delete(ref); }
}
