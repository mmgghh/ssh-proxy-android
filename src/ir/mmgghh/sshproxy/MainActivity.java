package ir.mmgghh.sshproxy;

import android.Manifest;
import android.app.*;
import android.content.*;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.net.VpnService;
import android.content.pm.ResolveInfo;
import android.os.*;
import android.text.InputType;
import android.widget.*;
import java.io.*;
import java.util.*;
import org.json.*;

public final class MainActivity extends Activity {
    private static final int TEXT = InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS;
    private static final int PASSWORD = InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD;
    private final Handler ui = new Handler(Looper.getMainLooper());
    private final List<Saved> profiles = new ArrayList<>();
    private final List<Button> connects = new ArrayList<>();
    private LinearLayout list;
    private TextView status;
    private Button stop, diagnostics;
    private AuthEditor selecting;
    private AlertDialog editorDialog;
    private AndroidKeyVault vault;
    private static final int PICK_KEY = 1, EXPORT_PROFILES = 3, IMPORT_PROFILES = 4, VPN_CONSENT = 5;
    private Saved consentProfile;
    private VpnBridge.Scope consentScope;
    private static final String BACKUP_NAME = "ssh-proxy-profiles.json";
    private boolean starting, askedNotifications, observing;
    private AlertDialog trustDialog;
    private TunnelService.Approval visibleApproval;
    private final Runnable render = new Runnable() {
        public void run() {
            if (!observing) return;
            if (!TunnelService.status.contentEquals(status.getText())) status.setText(TunnelService.status);
            boolean busy = TunnelService.busy || TunnelService.pending != null || starting;
            for (Button b : connects) b.setEnabled(!busy);
            stop.setEnabled(TunnelService.busy);
            diagnostics.setEnabled(TunnelService.trace.hasEvents());
            TunnelService.Approval a = TunnelService.approval;
            if (a != visibleApproval) {
                if (trustDialog != null) { trustDialog.dismiss(); trustDialog = null; }
                visibleApproval = a;
                if (a != null) showApproval(a);
            }
        }
    };
    private static final class Saved {
        final Profile p;
        final String destKey, jumpKey;
        final boolean destPassphrase, jumpPassphrase;
        Saved(Profile p, String dest, boolean dp, String jump, boolean jp) {
            this.p = p; destKey = dest; destPassphrase = dp; jumpKey = jump; jumpPassphrase = jp;
        }
    }

    @Override public void onCreate(Bundle b) {
        super.onCreate(b);
        vault = new AndroidKeyVault(this);
        ScrollView scroll = new ScrollView(this);
        LinearLayout form = column();
        scroll.addView(form); setContentView(scroll);
        TextView title = label(form, "SSH Proxy");
        title.setTextSize(28);
        label(form, "Saved SSH profiles");
        status = label(form, TunnelService.status);
        stop = button(form, "Disconnect");
        stop.setOnClickListener(v -> startService(new Intent(this, TunnelService.class).setAction(TunnelService.STOP)));
        diagnostics = button(form, "Diagnostics");
        diagnostics.setOnClickListener(v -> showDiagnostics());
        button(form, "Add profile").setOnClickListener(v -> edit(-1));
        button(form, "Export profiles").setOnClickListener(v -> chooseBackup(true));
        button(form, "Import profiles").setOnClickListener(v -> chooseBackup(false));
        list = new LinearLayout(this);
        list.setOrientation(LinearLayout.VERTICAL);
        form.addView(list);
        label(form, "TCP VPN routes selected apps automatically and blocks their traffic during SSH retries. Other UDP is blocked; DNS is carried through SSH. SOCKS5 mode leaves Android’s routing unchanged.");
        button(form, "Author: MG on GitHub").setOnClickListener(v -> {
            try { startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse("https://github.com/mmgghh"))); }
            catch (ActivityNotFoundException e) { toast("No browser is available to open the author profile."); }
        });
        readProfiles();
        redraw();
    }
    private LinearLayout column() {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        int p = (int)(16 * getResources().getDisplayMetrics().density);
        box.setPadding(p,p,p,p);
        return box;
    }
    private TextView label(LinearLayout form, String value) {
        TextView t = new TextView(this); t.setText(value); t.setPadding(0,5,0,5); form.addView(t); return t;
    }
    private Button button(LinearLayout form, String text) {
        Button b = new Button(this); b.setText(text); form.addView(b); return b;
    }
    private EditText field(LinearLayout form, String title, String value, int type) {
        label(form,title);
        EditText e = new EditText(this);
        e.setInputType(type); e.setSingleLine(true); e.setSaveEnabled(false);
        e.setText(value); e.setContentDescription(title); form.addView(e);
        if (type == PASSWORD) e.setImportantForAutofill(android.view.View.IMPORTANT_FOR_AUTOFILL_NO);
        return e;
    }
    private void readProfiles() {
        try {
            SharedPreferences prefs = getPreferences(MODE_PRIVATE);
            String raw = prefs.getString("profiles", null);
            if (raw == null) {
                // Import only the old non-secret connection fields, not host trust.
                String host = prefs.getString("host",""), user = prefs.getString("user","");
                if (!host.isEmpty() && !user.isEmpty()) {
                    try {
                        Endpoint e = new Endpoint(user, host, Integer.parseInt(prefs.getString("sshPort","22")));
                        Profile p = Profile.parse("Imported profile", e.display(),prefs.getString("localPort","1080"));
                        profiles.add(new Saved(p,"",false,"",false));
                        saveProfiles();
                    } catch (IllegalArgumentException ignored) {}
                }
                return;
            }
            JSONArray items = new JSONArray(raw);
            for (int i = 0; i < items.length(); i++) {
                JSONObject o = items.getJSONObject(i);
                Profile p = Profile.parse(o.getString("name"),o.getString("command"),o.getString("local"));
                profiles.add(new Saved(p,o.optString("destKey"),o.optBoolean("destPassphrase"),
                    o.optString("jumpKey"),o.optBoolean("jumpPassphrase")));
            }
        } catch (JSONException | IllegalArgumentException e) { toast("Some saved profiles could not be loaded."); }
    }
    private boolean saveProfiles() {
        JSONArray array = new JSONArray();
        try {
            for (Saved s : profiles) {
                JSONObject o = new JSONObject();
                o.put("name",s.p.name).put("command",s.p.command).put("local",String.valueOf(s.p.localPort))
                    .put("destKey",s.destKey).put("destPassphrase",s.destPassphrase)
                    .put("jumpKey",s.jumpKey).put("jumpPassphrase",s.jumpPassphrase);
                array.put(o);
            }
            if (getPreferences(MODE_PRIVATE).edit().putString("profiles",array.toString()).commit()) return true;
        } catch (JSONException ignored) {}
        toast("Could not save profiles.");
        return false;
    }
    private void redraw() {
        list.removeAllViews(); connects.clear();
        if (profiles.isEmpty()) label(list,"No profiles yet. Tap Add profile to save a server.");
        for (int i = 0; i < profiles.size(); i++) {
            final int index = i; final Saved s = profiles.get(i);
            Button connect = button(list,s.p.name);
            connects.add(connect);
            connect.setOnClickListener(v -> connectionMode(s));
            label(list,s.p.target.display() + (s.p.jump == null ? "" : " via " + s.p.jump.display())
                + " · :" + s.p.localPort);
            button(list,"Edit " + s.p.name).setOnClickListener(v -> edit(index));
        }
        render.run();
    }

    private final class AuthEditor {
        String uri;
        final CheckBox encrypted;
        final TextView summary;
        final String role;
        final Set<String> staged = new HashSet<>();
        boolean copying, closed;
        AuthEditor(LinearLayout form,String role,String current,boolean ask) {
            uri = current; this.role = role;
            summary = label(form,"");
            button(form,"Copy " + role + " key into app").setOnClickListener(v -> {
                if (copying) return;
                selecting = this;
                Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
                i.addCategory(Intent.CATEGORY_OPENABLE);
                i.setType("*/*"); i.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
                startActivityForResult(i,PICK_KEY);
            });
            if (!current.isEmpty() && !KeyVault.containsRef(current)) {
                button(form,"Copy existing " + role + " key").setOnClickListener(v -> {
                    if (!copying && uri.equals(current)) copyKey(this,Uri.parse(current));
                });
            }
            button(form,"Use password for " + role).setOnClickListener(v -> {
                if (!copying) { uri = ""; sync(); }
            });
            encrypted = new CheckBox(MainActivity.this);
            encrypted.setText("Ask for " + role + " key passphrase");
            encrypted.setChecked(ask); form.addView(encrypted);
            sync();
        }
        void sync() {
            if (copying) summary.setText(role + ": copying key…");
            else if (uri.isEmpty()) summary.setText(role + ": password");
            else if (KeyVault.containsRef(uri)) summary.setText(role + ": private key stored in app");
            else summary.setText(role + ": using the original external file");
            encrypted.setEnabled(!copying && !uri.isEmpty());
        }
        void closeEditor() {
            closed = true;
            for (String ref : staged) deleteIfUnused(ref);
        }
    }

    private void copyKey(AuthEditor editor,Uri document) {
        editor.copying = true; editor.sync();
        new Thread(() -> {
            AndroidKeyVault.Imported result = null;
            boolean wrongFile = false;
            try { result = vault.importKey(document); }
            catch (com.jcraft.jsch.JSchException e) { wrongFile = true; }
            catch (Exception ignored) {}
            final String ref = result == null ? null : result.reference;
            final boolean protectedKey = result != null && result.requiresPassphrase;
            final boolean invalid = wrongFile;
            ui.post(() -> {
                editor.copying = false;
                if (editor.closed || isDestroyed()) {
                    if (ref != null) deleteIfUnused(ref);
                    return;
                }
                if (ref == null) {
                    editor.sync();
                    toast(invalid ? "Could not read this as an SSH private key. Choose the private key, not the .pub file."
                                  : "Could not copy this key. Check that the selected file is still available.");
                    return;
                }
                editor.uri = ref;
                editor.staged.add(ref);
                editor.encrypted.setChecked(protectedKey);
                editor.sync();
                toast("Key copied. Save the profile to keep it.");
            });
        },"ssh-key-copy").start();
    }
    private void deleteIfUnused(String ref) {
        if (!KeyVault.containsRef(ref)) return;
        for (Saved s : profiles) if (s.destKey.equals(ref) || s.jumpKey.equals(ref)) return;
        new Thread(() -> { try { vault.delete(ref); } catch (Exception ignored) {} },"ssh-key-cleanup").start();
    }

    private List<Profile> currentProfiles() {
        List<Profile> current = new ArrayList<>();
        for (Saved s : profiles) current.add(s.p);
        return current;
    }
    private void chooseBackup(boolean export) {
        if (export && profiles.isEmpty()) { toast("No profiles to export."); return; }
        Intent document = new Intent(export ? Intent.ACTION_CREATE_DOCUMENT : Intent.ACTION_OPEN_DOCUMENT);
        document.addCategory(Intent.CATEGORY_OPENABLE);
        document.setType(export ? "application/json" : "*/*");
        if (export) document.putExtra(Intent.EXTRA_TITLE,BACKUP_NAME);
        startActivityForResult(document,export ? EXPORT_PROFILES : IMPORT_PROFILES);
    }
    private void exportProfiles(Uri destination) {
        List<Profile> snapshot = currentProfiles();
        new Thread(() -> {
            try (OutputStream out = getContentResolver().openOutputStream(destination,"wt")) {
                if (out == null) throw new IOException("Cannot open destination");
                out.write(ProfileBackup.write(snapshot));
                out.flush();
            } catch (Exception e) {
                ui.post(() -> toast("Could not export profiles."));
                return;
            }
            ui.post(() -> toast("Profiles exported. No keys, passwords, or trust records included."));
        },"ssh-profile-export").start();
    }
    private void importProfiles(Uri source) {
        new Thread(() -> {
            try (InputStream in = getContentResolver().openInputStream(source)) {
                if (in == null) throw new IOException("Cannot open backup");
                List<Profile> parsed = ProfileBackup.read(KeyVault.bounded(in,ProfileBackup.MAX_BYTES));
                ui.post(() -> applyImport(parsed));
            } catch (Exception e) {
                ui.post(() -> toast("Not a valid SSH Proxy profile backup. Nothing was imported."));
            }
        },"ssh-profile-import").start();
    }
    private void applyImport(List<Profile> parsed) {
        if (isDestroyed()) return;
        List<Profile> additions;
        try { additions = ProfileBackup.mergeNew(currentProfiles(),parsed); }
        catch (IllegalArgumentException e) { toast(e.getMessage()); return; }
        if (additions.isEmpty()) { toast("No new profiles to import."); return; }
        int before = profiles.size();
        for (Profile p : additions) profiles.add(new Saved(p,"",false,"",false));
        if (!saveProfiles()) { profiles.subList(before,profiles.size()).clear(); return; }
        redraw();
        toast("Imported " + additions.size() + " profile(s). Add credentials before connecting.");
    }

    private void edit(int index) {
        final Saved old = index < 0 ? null : profiles.get(index);
        LinearLayout form = column();
        ScrollView scroll = new ScrollView(this); scroll.addView(form);
        EditText name = field(form,"Profile name",old == null ? "" : old.p.name,TEXT);
        EditText cmd = field(form,"SSH connection",old == null ? "" : old.p.command,TEXT);
        cmd.setHint("ssh -J user@jump user@server");
        label(form,"Direct: user@server. Jump: ssh -J user@jump:2222 user@server. Optional: -p for SSH port, -D for SOCKS port. Use real hostnames or IPs, not desktop aliases.");
        EditText port = field(form,"Local SOCKS port",old == null ? "1080" : String.valueOf(old.p.localPort),InputType.TYPE_CLASS_NUMBER);
        AuthEditor dest = new AuthEditor(form,"destination",old == null ? "" : old.destKey,old != null && old.destPassphrase);
        AuthEditor jump = new AuthEditor(form,"jump host",old == null ? "" : old.jumpKey,old != null && old.jumpPassphrase);
        if (old != null) {
            button(form,"Forget verified host keys…").setOnClickListener(v -> {
                if (TunnelService.busy) { toast("Disconnect before forgetting a host key."); return; }
                new AlertDialog.Builder(this).setTitle("Forget trusted host keys?")
                    .setMessage("This also affects any other profile using the same endpoints. On your next connection, verify the fingerprints again.")
                    .setNegativeButton("Cancel",null).setPositiveButton("Forget",(d,w) -> {
                        SharedPreferences.Editor clear = getSharedPreferences("verified-hosts",MODE_PRIVATE).edit().remove(old.p.target.key());
                        if (old.p.jump != null) clear.remove(old.p.jump.key());
                        clear.apply(); toast("Host keys forgotten.");
                    }).show();
            });
        }
        AlertDialog.Builder builder = new AlertDialog.Builder(this).setTitle(old == null ? "Add profile" : "Edit profile").setView(scroll)
            .setNegativeButton("Cancel",null).setPositiveButton("Save",null);
        if (old != null) builder.setNeutralButton("Delete",(d,w) -> {
            new AlertDialog.Builder(this).setTitle("Delete " + old.p.name + "?")
              .setNegativeButton("Cancel",null).setPositiveButton("Delete",(x,y) -> {
                  profiles.remove(old);
                  if (!saveProfiles()) { profiles.add(index,old); return; }
                  deleteIfUnused(old.destKey); deleteIfUnused(old.jumpKey); redraw();
              }).show();
        });
        AlertDialog dialog = builder.create();
        editorDialog = dialog;
        dialog.setOnDismissListener(d -> { editorDialog = null; selecting = null; dest.closeEditor(); jump.closeEditor(); });
        dialog.setOnShowListener(d -> dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
            try {
                if (dest.copying || jump.copying) { toast("Wait for the key copy to finish."); return; }
                if (old == null && profiles.size() >= ProfileBackup.MAX_PROFILES) {
                    toast("Maximum number of profiles reached."); return;
                }
                Profile p = Profile.parse(name.getText().toString(),cmd.getText().toString(),port.getText().toString());
                Saved s = new Saved(p,dest.uri,dest.encrypted.isChecked(),p.jump == null ? "" : jump.uri,jump.encrypted.isChecked());
                if (old == null) profiles.add(s); else profiles.set(index,s);
                if (!saveProfiles()) {
                    if (old == null) profiles.remove(s); else profiles.set(index,old);
                    return;
                }
                if (old != null) { deleteIfUnused(old.destKey); deleteIfUnused(old.jumpKey); }
                redraw(); dialog.dismiss();
            } catch (IllegalArgumentException e) { toast(e.getMessage()); }
        }));
        dialog.show();
    }

    private void connectionMode(Saved saved) {
        String[] options = {"VPN: all apps", "VPN: only selected apps", "VPN: exclude selected apps", "Local SOCKS5 only"};
        new AlertDialog.Builder(this).setTitle(saved.p.name).setItems(options,(dialog,index) -> {
            if (index == 3) begin(saved,null);
            else if (index == VpnBridge.ALL) consent(saved,new VpnBridge.Scope(index,Collections.emptySet()));
            else pickApps(saved,index);
        }).setNegativeButton("Cancel",null).show();
    }

    private void pickApps(Saved saved, int mode) {
        Intent launcher = new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER);
        PackageManager pm = getPackageManager();
        Map<String,String> labels = new HashMap<>();
        for (ResolveInfo app : pm.queryIntentActivities(launcher,0)) {
            String name = app.activityInfo.packageName;
            labels.put(name,app.loadLabel(pm).toString());
        }
        List<String> packages = new ArrayList<>(labels.keySet());
        packages.sort((a,b) -> {
            int byName = labels.get(a).compareToIgnoreCase(labels.get(b));
            return byName != 0 ? byName : a.compareTo(b);
        });
        String[] rows = new String[packages.size()];
        boolean[] checked = new boolean[packages.size()];
        SharedPreferences prefs = getSharedPreferences("vpn-scope",MODE_PRIVATE);
        String scopeKey = mode + ":" + saved.p.name;
        Set<String> old = prefs.getStringSet(scopeKey,Collections.emptySet());
        for (int n=0;n<packages.size();n++) {
            String name = packages.get(n); rows[n] = labels.get(name) + "\n" + name; checked[n] = old.contains(name);
        }
        AlertDialog picker = new AlertDialog.Builder(this).setTitle(mode == VpnBridge.INCLUDE ? "Apps to route through VPN" : "Apps to leave outside VPN")
            .setMultiChoiceItems(rows,checked,(d,n,value) -> checked[n]=value)
            .setNegativeButton("Cancel",null).setPositiveButton("Connect",null).create();
        picker.setOnShowListener(d -> picker.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
            Set<String> selected = new HashSet<>();
            for (int n=0;n<checked.length;n++) if (checked[n]) selected.add(packages.get(n));
            try {
                VpnBridge.Scope scope = new VpnBridge.Scope(mode,selected);
                prefs.edit().putStringSet(scopeKey,selected).apply();
                picker.dismiss();
                consent(saved,scope);
            } catch (IllegalArgumentException e) { toast(e.getMessage()); }
        }));
        picker.show();
    }

    private void consent(Saved saved, VpnBridge.Scope scope) {
        Intent request = VpnService.prepare(this);
        if (request == null) { begin(saved,scope); return; }
        consentProfile = saved; consentScope = scope;
        startActivityForResult(request,VPN_CONSENT);
    }

    @Override protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request,result,data);
        if (request == VPN_CONSENT) {
            Saved profile = consentProfile; VpnBridge.Scope scope = consentScope;
            consentProfile = null; consentScope = null;
            if (result == RESULT_OK && profile != null) begin(profile,scope);
            return;
        }
        if (result != RESULT_OK || data == null || data.getData() == null) return;
        Uri document = data.getData();
        if (request == EXPORT_PROFILES) { exportProfiles(document); return; }
        if (request == IMPORT_PROFILES) { importProfiles(document); return; }
        if (request != PICK_KEY) return;
        AuthEditor auth = selecting;
        selecting = null;
        if (auth != null && !auth.closed) copyKey(auth,document);
    }

    private void begin(Saved s,VpnBridge.Scope scope) {
        if (TunnelService.busy || TunnelService.pending != null || starting) return;
        boolean needTarget = s.destKey.isEmpty() || s.destPassphrase;
        boolean needJump = s.p.jump != null && (s.jumpKey.isEmpty() || s.jumpPassphrase);
        if (!needTarget && !needJump) { launch(s,"","",scope); return; }
        LinearLayout form = column();
        EditText target = needTarget ? field(form,s.destKey.isEmpty() ? "Destination SSH password" : "Destination key passphrase","",PASSWORD) : null;
        EditText jump = needJump ? field(form,s.jumpKey.isEmpty() ? "Jump host SSH password" : "Jump key passphrase","",PASSWORD) : null;
        AlertDialog dialog = new AlertDialog.Builder(this).setTitle(s.p.name).setView(form).setNegativeButton("Cancel",null)
            .setPositiveButton("Connect",null).create();
        dialog.setOnShowListener(d -> dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
            String ds = target == null ? "" : target.getText().toString(), js = jump == null ? "" : jump.getText().toString();
            if ((needTarget && ds.isEmpty()) || (needJump && js.isEmpty())) { toast("Enter the required credentials."); return; }
            if (target != null) target.setText("");
            if (jump != null) jump.setText("");
            dialog.dismiss(); launch(s,ds,js,scope);
        }));
        dialog.show();
    }
    private void launch(Saved s,String ds,String js,VpnBridge.Scope scope) {
        starting = true;
        TunnelService.trace.reset();
        TunnelService.trace.add("App","Starting connection on Android API " + Build.VERSION.SDK_INT);
        render.run();
        new Thread(() -> {
            byte[] d = null, j = null;
            String reading = "Destination";
            try {
                d = readKey(s.destKey);
                if (d != null) TunnelService.trace.add(reading,KeyVault.containsRef(s.destKey) ? "Loaded key from private app storage" : "Android opened the selected key file");
                reading = "Jump host";
                j = readKey(s.jumpKey);
                if (j != null) TunnelService.trace.add(reading,KeyVault.containsRef(s.jumpKey) ? "Loaded key from private app storage" : "Android opened the selected key file");
                TunnelService.Config cfg = new TunnelService.Config(s.p,new Tunnel.Login(s.p.target,ds,d),
                    s.p.jump == null ? null : new Tunnel.Login(s.p.jump,js,j),scope);
                ui.post(() -> {
                    starting = false;
                    if (isDestroyed() || TunnelService.busy || TunnelService.pending != null) { cfg.erase(); render.run(); return; }
                    TunnelService.pending = cfg;
                    render.run();
                    try { startForegroundService(new Intent(this,TunnelService.class)); }
                    catch (RuntimeException e) { TunnelService.pending = null; cfg.erase(); TunnelService.trace.add("App","Android could not start the tunnel service"); render.run(); toast("Could not start the tunnel."); return; }
                    if (Build.VERSION.SDK_INT >= 33 && !askedNotifications
                        && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                        askedNotifications = true;
                        requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS},2);
                    }
                });
            } catch (IOException | SecurityException e) {
                if (d != null) Arrays.fill(d,(byte)0);
                if (j != null) Arrays.fill(j,(byte)0);
                TunnelService.trace.add(reading,"Android could not read the selected key file");
                String role = reading;
                ui.post(() -> {
                    starting = false;
                    if (!isDestroyed()) {
                        TunnelService.status = role + " key file could not be read. Choose it again in Edit profile.";
                        render.run();
                        toast(TunnelService.status);
                    }
                });
            }
        },"ssh-credentials").start();
    }
    private byte[] readKey(String ref) throws IOException {
        if (ref.isEmpty()) return null;
        if (KeyVault.containsRef(ref)) {
            try { return vault.read(ref); }
            catch (java.security.GeneralSecurityException e) { throw new IOException("Cannot unlock app key storage",e); }
        }
        // Profiles from older versions continue to use their existing read grant
        // until the user explicitly copies the key into the app.
        try (InputStream in = getContentResolver().openInputStream(Uri.parse(ref))) {
            if (in == null) throw new IOException("Cannot open selected key");
            return KeyVault.bounded(in,KeyVault.MAX_KEY);
        }
    }

    private void showDiagnostics() {
        ScrollView scroll = new ScrollView(this);
        LinearLayout form = column(); scroll.addView(form);
        String snapshot = TunnelService.trace.export();
        TextView log = label(form,snapshot);
        log.setTextIsSelectable(true);
        log.setTypeface(android.graphics.Typeface.MONOSPACE);
        new AlertDialog.Builder(this).setTitle("Connection diagnostics").setView(scroll)
            .setNegativeButton("Close",null).setPositiveButton("Copy log",(d,w) -> {
                ClipboardManager clipboard = getSystemService(ClipboardManager.class);
                clipboard.setPrimaryClip(ClipData.newPlainText("SSH diagnostics",snapshot));
                if (Build.VERSION.SDK_INT < 33) toast("Diagnostics copied.");
            }).show();
    }

    private void showApproval(TunnelService.Approval a) {
        LinearLayout form = column();
        label(form,a.endpoint.display());
        TextView fingerprint = label(form,a.fingerprint);
        fingerprint.setTextIsSelectable(true);
        label(form,"Compare this fingerprint with the one from a source you already trust, such as the server console. If it does not match, reject it.");
        trustDialog = new AlertDialog.Builder(this).setTitle("Verify " + a.role.toLowerCase(Locale.ROOT))
            .setView(form).setPositiveButton("Trust and connect",(d,w) -> a.finish(true))
            .setNegativeButton("Reject",(d,w) -> a.finish(false)).setOnCancelListener(d -> a.finish(false)).show();
    }
    private void toast(String message) { Toast.makeText(this,message,Toast.LENGTH_LONG).show(); }
    @Override protected void onResume() {
        super.onResume();
        observing = true;
        TunnelService.observe(render);
        render.run();
    }
    @Override protected void onPause() {
        observing = false;
        TunnelService.unobserve(render);
        super.onPause();
    }
    @Override protected void onDestroy() { if (trustDialog != null) trustDialog.dismiss(); if (editorDialog != null) editorDialog.dismiss(); super.onDestroy(); }
}
