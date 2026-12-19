package ir.mmgghh.sshproxy;

import android.content.Context;
import android.content.SharedPreferences;
import android.util.Base64;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;

/** Private, device-local VPN add-on settings; never part of a profile backup. */
final class LocalSocksSettings {
    private static final SecureRandom RANDOM = new SecureRandom();
    private final SharedPreferences preferences;
    private final AndroidKeyVault vault;

    LocalSocksSettings(Context context,AndroidKeyVault vault) {
        this.preferences=context.getSharedPreferences("vpn-local-socks",Context.MODE_PRIVATE);
        this.vault=vault;
    }

    private static String enabledKey(String id) { return id+":enabled"; }
    private static String referenceKey(String id) { return id+":secret"; }

    boolean enabled(String id) { return preferences.getBoolean(enabledKey(id),false); }

    synchronized void setEnabled(String id,boolean enabled) throws CredentialError {
        boolean prior=enabled(id);
        String ref=preferences.getString(referenceKey(id),"");
        String created=null;
        if (enabled && ref.isEmpty()) {
            byte[] random=new byte[24];
            byte[] password=null;
            try {
                RANDOM.nextBytes(random);
                password=Base64.encode(random,Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING);
                created=vault.storeLocalSocksPassword(password);
            } catch (IOException | GeneralSecurityException | RuntimeException e) {
                throw new CredentialError();
            } finally {
                Arrays.fill(random,(byte)0);
                if (password!=null) Arrays.fill(password,(byte)0);
            }
        }
        SharedPreferences.Editor change=preferences.edit().putBoolean(enabledKey(id),enabled);
        if (created!=null) change.putString(referenceKey(id),created);
        if (!change.commit()) {
            SharedPreferences.Editor restore=preferences.edit().putBoolean(enabledKey(id),prior);
            if (ref.isEmpty()) restore.remove(referenceKey(id)); else restore.putString(referenceKey(id),ref);
            restore.apply();
            delete(created);
            throw new CredentialError();
        }
    }

    String password(String id) throws CredentialError {
        if (!enabled(id)) return null;
        byte[] value=null;
        try {
            String ref=preferences.getString(referenceKey(id),"");
            if (!KeyVault.containsRef(ref)) throw new CredentialError();
            value=vault.readLocalSocksPassword(ref);
            String password=new String(value,StandardCharsets.US_ASCII);
            if (!password.matches("[A-Za-z0-9_-]{32}")) throw new CredentialError();
            return password;
        } catch (IOException | GeneralSecurityException | RuntimeException e) {
            throw new CredentialError();
        } finally {
            if (value!=null) Arrays.fill(value,(byte)0);
        }
    }

    synchronized void forget(String id) {
        String ref=preferences.getString(referenceKey(id),"");
        if (preferences.edit().remove(enabledKey(id)).remove(referenceKey(id)).commit()) delete(ref);
    }

    private void delete(String ref) {
        if (!KeyVault.containsRef(ref)) return;
        try { vault.deleteLocalSocksPassword(ref); }
        catch (IOException | GeneralSecurityException | RuntimeException ignored) {}
    }

    static final class CredentialError extends IOException {
        CredentialError() { super("Could not access the local SOCKS5 password."); }
    }
}
