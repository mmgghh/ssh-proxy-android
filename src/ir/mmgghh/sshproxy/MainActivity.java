package ir.mmgghh.sshproxy;

import android.Manifest;
import android.app.*;
import android.content.*;
import android.content.res.ColorStateList;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.net.VpnService;
import android.content.pm.ResolveInfo;
import android.os.*;
import android.text.InputType;
import android.text.Editable;
import android.text.TextWatcher;
import android.view.WindowManager;
import android.widget.*;
import android.view.View;
import android.view.Gravity;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.graphics.drawable.StateListDrawable;
import java.io.*;
import java.util.*;
import org.json.*;

public final class MainActivity extends Activity {
    private static final int BACKGROUND=0xff14212c, CARD=0xff203241, SECONDARY=0xff304655;
    private static final int TEXT_MAIN=0xffeff6fa, TEXT_MUTED=0xffbdcdd5, ACCENT=0xff8be1ce;
    private static final int HERO=0xff102f39, RETRY=0xffffd09b, STROKE=0xff3f5362;
    private static final int TEXT = InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS;
    private static final int PASSWORD = InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD;
    private final Handler ui = new Handler(Looper.getMainLooper());
    private final List<Saved> profiles = new ArrayList<>();
    private final List<Button> connects = new ArrayList<>();
    private LinearLayout list;
    private TextView status, routeSummary, routingHelp, stopHint;
    private LinearLayout connectionDock;
    private Button stop, startSelected;
    private final Set<String> selectedProfiles = new HashSet<>();
    private final List<CheckBox> profileToggles = new ArrayList<>();
    private static final String DIRECT_ENABLED="direct-enabled", DIRECT_APPS="direct-apps";
    private MultiSelection pendingMultiConsent;
    private static final int MULTI_CONSENT=6;
    private AuthEditor selecting;
    private AlertDialog editorDialog, connectionDialog;
    private AndroidKeyVault vault;
    private LocalSocksSettings localSocks;
    private AlertDialog localSocksCredentials;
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
            boolean busy = TunnelService.busy || TunnelService.pending != null || TunnelService.pendingMulti != null || starting;
            for (Button b : connects) b.setEnabled(!busy);
            startSelected.setEnabled(!busy && !selectedProfiles.isEmpty());
            for (CheckBox toggle:profileToggles) toggle.setEnabled(!busy);
            stop.setEnabled(TunnelService.busy);
            routeSummary.setVisibility(TunnelService.sessionRoute.isEmpty() ? View.GONE : View.VISIBLE);
            if (!TunnelService.sessionRoute.contentEquals(routeSummary.getText())) routeSummary.setText(TunnelService.sessionRoute);
            boolean vpnRetry = TunnelService.sessionVpn && TunnelService.status.contains("Retrying ");
            routingHelp.setVisibility(vpnRetry ? View.VISIBLE : View.GONE);
            status.setTextColor(vpnRetry ? RETRY : TEXT_MAIN);
            connectionDock.setVisibility(TunnelService.busy ? View.VISIBLE : View.GONE);
            stopHint.setText(vpnRetry ? "VPN retry in progress" : "Current session");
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
        final String id;
        final String destKey, jumpKey;
        final boolean destPassphrase, jumpPassphrase;
        Saved(Profile p, String dest, boolean dp, String jump, boolean jp) {
            this(RoutePreference.newId(),p,dest,dp,jump,jp);
        }
        Saved(String id,Profile p,String dest,boolean dp,String jump,boolean jp) {
            this.id=id; this.p=p; destKey=dest; destPassphrase=dp; jumpKey=jump; jumpPassphrase=jp;
        }
    }

    @Override public void onCreate(Bundle b) {
        super.onCreate(b);
        if (b!=null) exportBackupFlags=b.getInt("export-backup-flags",0);
        vault = new AndroidKeyVault(this);
        localSocks = new LocalSocksSettings(this,vault);
        LinearLayout shell = new LinearLayout(this);
        shell.setOrientation(LinearLayout.VERTICAL);
        shell.setBackgroundColor(BACKGROUND);
        ScrollView scroll = new ScrollView(this);
        LinearLayout form = column();
        scroll.setFillViewport(true);
        getWindow().setStatusBarColor(BACKGROUND);
        getWindow().setNavigationBarColor(BACKGROUND);
        scroll.addView(form);
        shell.addView(scroll,new LinearLayout.LayoutParams(-1,0,1));
        setContentView(shell);

        TextView title = label(form,"SSH Proxy");
        title.setTextSize(34);
        title.setTypeface(Typeface.create("sans-serif-medium",Typeface.NORMAL));
        title.setAccessibilityHeading(true);
        label(form,"Route apps through your SSH servers.").setTextColor(TEXT_MUTED);

        LinearLayout dashboard=panel(form);
        GradientDrawable connectionFill=rounded(HERO,20);
        connectionFill.setStroke(dp(1),0xff3a6970);
        dashboard.setBackground(connectionFill);
        dashboard.setPadding(dp(18),dp(15),dp(18),dp(17));
        TextView stateHeading = label(dashboard,"Connection");
        stateHeading.setTextColor(ACCENT);
        stateHeading.setAccessibilityHeading(true);
        status = label(dashboard,TunnelService.status);
        status.setTextSize(25);
        status.setTypeface(Typeface.create("sans-serif-medium",Typeface.NORMAL));
        status.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        routeSummary = label(dashboard,TunnelService.sessionRoute);
        routeSummary.setTextColor(TEXT_MUTED);
        routingHelp = label(dashboard,"Apps covered by the VPN stay blocked during SSH retries.");
        routingHelp.setTextColor(RETRY);

        LinearLayout topActions=new LinearLayout(this);
        form.addView(topActions);
        Button tools = smallAction(topActions,"Tools","Diagnostics and profile backups");
        tools.setOnClickListener(v -> showTools(tools));
        Button add=smallAction(topActions,"Add profile","Add profile");
        styleAction(add,true);
        add.setOnClickListener(v -> edit(-1));
        Button help=smallAction(topActions,"Help","Open the connection and troubleshooting guide");
        help.setOnClickListener(v -> HelpScreen.show(this));
        TextView heading = label(form,"Saved profiles");
        heading.setPadding(0,dp(22),0,dp(4));
        heading.setTextSize(22);
        heading.setTypeface(Typeface.create("sans-serif-medium",Typeface.NORMAL));
        heading.setAccessibilityHeading(true);
        if (Build.VERSION.SDK_INT>=29)
            label(form,"Select profiles and start them together. For each app, the topmost matching profile wins.").setTextColor(TEXT_MUTED);
        startSelected=button(form,"Start selected profiles");
        styleAction(startSelected,false);
        startSelected.setEnabled(false);
        startSelected.setVisibility(Build.VERSION.SDK_INT>=29 ? View.VISIBLE : View.GONE);
        startSelected.setOnClickListener(v -> connectSelected());
        list = new LinearLayout(this);
        list.setOrientation(LinearLayout.VERTICAL);
        form.addView(list);
        label(form, "In VPN mode, only Direct apps use the normal connection. Traffic without a matching SSH profile is blocked. Other UDP is blocked; DNS is carried through SSH. SOCKS5 mode leaves Android’s routing unchanged.").setTextColor(TEXT_MUTED);
        Button author=button(form, "Author: MG on GitHub");
        styleAction(author,false);
        author.setOnClickListener(v -> {
            try { startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse("https://github.com/mmgghh"))); }
            catch (ActivityNotFoundException e) { toast("No browser is available to open the author profile."); }
        });

        connectionDock = new LinearLayout(this);
        connectionDock.setGravity(Gravity.CENTER_VERTICAL);
        connectionDock.setPadding(dp(16),dp(6),dp(16),dp(8));
        connectionDock.setBackgroundColor(HERO);
        stopHint = label(connectionDock,"Current session");
        stopHint.setLayoutParams(new LinearLayout.LayoutParams(0,-2,1));
        stopHint.setTextColor(TEXT_MUTED);
        stop = smallAction(connectionDock,"Disconnect","Disconnect VPN or proxy");
        styleAction(stop,true);
        stop.setOnClickListener(v -> startService(new Intent(this,TunnelService.class).setAction(TunnelService.STOP)));
        shell.addView(connectionDock,new LinearLayout.LayoutParams(-1,-2));
        readProfiles();
        restoreProfileSelection();
        restoreConsent(b);
        redraw();
    }
    private void showTools(View anchor) {
        PopupMenu tools = new PopupMenu(this,anchor);
        tools.getMenu().add(0,4,0,"Check server");
        tools.getMenu().add(0,1,1,"Diagnostics");
        tools.getMenu().add(0,2,2,"Export profiles");
        tools.getMenu().add(0,3,3,"Import profiles").setEnabled(!importBlocked());
        tools.setOnMenuItemClickListener(item -> {
            switch (item.getItemId()) {
                case 1: showDiagnostics(); return true;
                case 2: chooseBackup(true); return true;
                case 3: chooseBackup(false); return true;
                case 4: chooseServerCheck(); return true;
                default: return false;
            }
        });
        tools.show();
    }

    private void chooseServerCheck() {
        if (profiles.isEmpty()) { toast("Add a profile first, or check a server from the profile editor."); return; }
        final List<Saved> snapshot=new ArrayList<>(profiles);
        String[] names=new String[snapshot.size()];
        for (int i=0;i<names.length;i++) names[i]=snapshot.get(i).p.name;
        new AlertDialog.Builder(this).setTitle("Check server")
            .setItems(names,(dialog,index) -> ConnectionDiagnostics.show(this,snapshot.get(index).p))
            .setNegativeButton("Cancel",null).show();
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }

    private LinearLayout column() {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        int p = (int)(16 * getResources().getDisplayMetrics().density);
        box.setPadding(p,p,p,p);
        return box;
    }
    private GradientDrawable rounded(int color,int radius) {
        GradientDrawable shape=new GradientDrawable();
        shape.setColor(color);
        shape.setCornerRadius(dp(radius));
        return shape;
    }
    private LinearLayout panel(LinearLayout parent) {
        LinearLayout card=new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(13),dp(10),dp(13),dp(10));
        GradientDrawable boundary=rounded(CARD,12);
        boundary.setStroke(dp(1),STROKE);
        card.setBackground(boundary);
        LinearLayout.LayoutParams size=new LinearLayout.LayoutParams(-1,-2);
        size.setMargins(0,dp(7),0,dp(9));
        parent.addView(card,size);
        return card;
    }
    private void styleAction(Button button,boolean primary) {
        StateListDrawable fill=new StateListDrawable();
        fill.addState(new int[]{-android.R.attr.state_enabled},rounded(0xff243644,9));
        fill.addState(new int[]{},rounded(primary ? ACCENT : SECONDARY,9));
        button.setBackground(new RippleDrawable(ColorStateList.valueOf(0x3371a6ad),fill,rounded(0xffffffff,9)));
        button.setTextColor(new ColorStateList(new int[][]{new int[]{-android.R.attr.state_enabled},new int[]{}},
            new int[]{0xffa4b2be,primary ? 0xff10292a : TEXT_MAIN}));
        button.setPadding(dp(10),dp(9),dp(10),dp(9));
        button.setMinHeight(dp(48));
    }
    private TextView label(LinearLayout form, String value) {
        TextView t = new TextView(this); t.setText(value); t.setTextColor(TEXT_MAIN); t.setPadding(0,dp(3),0,dp(3)); form.addView(t); return t;
    }
    private Button button(LinearLayout form, String text) {
        Button b = new Button(this); b.setText(text); b.setAllCaps(false); b.setMinHeight(dp(48)); form.addView(b); return b;
    }
    private EditText field(LinearLayout form, String title, String value, int type) {
        TextView caption = label(form,title);
        EditText e = new EditText(this);
        e.setId(View.generateViewId());
        caption.setLabelFor(e.getId());
        e.setInputType(type); e.setSingleLine(true); e.setSaveEnabled(false);
        e.setText(value); form.addView(e);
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
            Set<String> ids = new HashSet<>();
            boolean needsIds = false;
            for (int i = 0; i < items.length(); i++) {
                JSONObject o = items.getJSONObject(i);
                Profile p = Profile.parse(o.getString("name"),o.getString("command"),o.getString("local"));
                String id = o.optString("id");
                boolean migrate = !RoutePreference.validId(id) || !ids.add(id);
                if (migrate) {
                    id = RoutePreference.newId();
                    ids.add(id);
                    needsIds = true;
                }
                Saved saved = new Saved(id,p,o.optString("destKey"),o.optBoolean("destPassphrase"),
                    o.optString("jumpKey"),o.optBoolean("jumpPassphrase"));
                profiles.add(saved);
                if (migrate) migrateLegacyAppChoices(saved);
            }
            if (needsIds) saveProfiles();
        } catch (JSONException | IllegalArgumentException e) { toast("Some saved profiles could not be loaded."); }
    }
    private boolean saveProfiles() {
        JSONArray array = new JSONArray();
        try {
            for (Saved s : profiles) {
                JSONObject o = new JSONObject();
                o.put("id",s.id).put("name",s.p.name).put("command",s.p.command).put("local",String.valueOf(s.p.localPort))
                    .put("destKey",s.destKey).put("destPassphrase",s.destPassphrase)
                    .put("jumpKey",s.jumpKey).put("jumpPassphrase",s.jumpPassphrase);
                array.put(o);
            }
            if (getPreferences(MODE_PRIVATE).edit().putString("profiles",array.toString()).commit()) return true;
        } catch (JSONException ignored) {}
        toast("Could not save profiles.");
        return false;
    }
    private SharedPreferences routes() {
        return getSharedPreferences("vpn-scope",MODE_PRIVATE);
    }

    private void migrateLegacyAppChoices(Saved saved) {
        SharedPreferences prefs=routes();
        SharedPreferences.Editor change=prefs.edit();
        for (int mode:new int[]{RoutePreference.INCLUDE,RoutePreference.EXCLUDE}) {
            String key=RoutePreference.selected(saved.id,mode), legacy=RoutePreference.legacy(saved.p.name,mode);
            if (!prefs.contains(key) && prefs.contains(legacy)) {
                change.putStringSet(key,new HashSet<>(prefs.getStringSet(legacy,Collections.emptySet())));
            }
        }
        change.apply();
    }

    private int rememberedMode(Saved saved) {
        return RoutePreference.mode(routes().getInt(RoutePreference.remembered(saved.id),RoutePreference.UNKNOWN));
    }

    private Set<String> chosenApps(Saved saved,int mode) {
        return new HashSet<>(routes().getStringSet(RoutePreference.selected(saved.id,mode),Collections.emptySet()));
    }

    private void rememberRoute(Saved saved,VpnBridge.Scope scope) {
        int mode=scope==null ? RoutePreference.SOCKS : scope.mode;
        SharedPreferences.Editor change=routes().edit().putInt(RoutePreference.remembered(saved.id),mode);
        if (scope!=null && (mode==RoutePreference.INCLUDE || mode==RoutePreference.EXCLUDE)) {
            change.putStringSet(RoutePreference.selected(saved.id,mode),new HashSet<>(scope.packages));
        }
        change.apply();
        redraw();
    }

    private void forgetRoute(Saved saved) {
        localSocks.forget(saved.id);
        routes().edit().remove(RoutePreference.remembered(saved.id))
            .remove(RoutePreference.selected(saved.id,RoutePreference.INCLUDE))
            .remove(RoutePreference.selected(saved.id,RoutePreference.EXCLUDE)).apply();
    }

    private void quickConnect(Saved saved) {
        int mode=rememberedMode(saved);
        if (Build.VERSION.SDK_INT<29 && (mode==RoutePreference.INCLUDE || mode==RoutePreference.EXCLUDE)) {
            toast("App-specific VPN routing requires Android 10 or later.");
            connectionMode(saved,true);
            return;
        }
        if (mode==RoutePreference.UNKNOWN) { connectionMode(saved,true); return; }
        if (mode==RoutePreference.SOCKS) { begin(saved,null); return; }
        Set<String> apps=mode==RoutePreference.ALL ? Collections.emptySet() : chosenApps(saved,mode);
        if (mode==RoutePreference.INCLUDE && !hasInstalledChoice(apps)) {
            toast("None of this profile’s included apps are installed. Choose apps first.");
            pickApps(saved,mode,true);
            return;
        }
        consent(saved,new VpnBridge.Scope(mode,apps));
    }

    private boolean hasInstalledChoice(Set<String> apps) {
        for (String id:apps) {
            try { getPackageManager().getApplicationInfo(id,0); return true; }
            catch (PackageManager.NameNotFoundException ignored) {}
        }
        return false;
    }

    // Store IDs, not profile names or the order in which boxes were checked.
    private static final String DASHBOARD_SELECTION = "dashboard-selected-profiles";
    private void restoreProfileSelection() {
        Set<String> stored=routes().getStringSet(DASHBOARD_SELECTION,Collections.emptySet());
        List<String> priority=new ArrayList<>();
        for (Saved profile:profiles) priority.add(profile.id);
        selectedProfiles.addAll(RoutePreference.restoreSelection(priority,stored,MultiVpnBridge.MAX_PROFILES));
        if (!selectedProfiles.equals(stored)) saveProfileSelection();
    }
    private void saveProfileSelection() {
        // This is a small, explicit user choice. Complete the disk write before
        // returning so immediately force-stopping the app cannot lose the choice.
        if (!routes().edit().putStringSet(DASHBOARD_SELECTION,new HashSet<>(selectedProfiles)).commit())
            toast("Could not save your selected profiles.");
    }

    private void redraw() {
        list.removeAllViews(); connects.clear(); profileToggles.clear();
        Set<String> existing = new HashSet<>();
        for (Saved saved:profiles) existing.add(saved.id);
        if (selectedProfiles.retainAll(existing)) saveProfileSelection();
        LinearLayout direct=panel(list);
        TextView directTitle=label(direct,"Direct");
        directTitle.setAccessibilityHeading(true);
        directTitle.setTextSize(19);
        directTitle.setTypeface(Typeface.create("sans-serif-medium",Typeface.NORMAL));
        GradientDrawable directBackground=rounded(BACKGROUND,12);
        directBackground.setStroke(dp(1),STROKE);
        direct.setBackground(directBackground);
        label(direct,"Highest priority. Selected apps bypass every SSH profile.").setTextColor(TEXT_MUTED);
        CheckBox useDirect=new CheckBox(this);
        int directCount=directChoices().size();
        useDirect.setText("Use Direct for " + directCount + (directCount==1 ? " app" : " apps"));
        useDirect.setChecked(routes().getBoolean(DIRECT_ENABLED,false));
        useDirect.setOnCheckedChangeListener((box,checked) -> routes().edit().putBoolean(DIRECT_ENABLED,checked).apply());
        useDirect.setMinHeight(dp(48));
        useDirect.setButtonTintList(dashboardCheckColors());
        direct.addView(useDirect);
        profileToggles.add(useDirect);
        Button directApps=button(direct,"Choose Direct apps");
        styleAction(directApps,false); connects.add(directApps);
        directApps.setOnClickListener(v -> pickAppList("Apps that always go Direct","Save",directChoices(), choices -> {
            routes().edit().putStringSet(DIRECT_APPS,new HashSet<>(choices)).putBoolean(DIRECT_ENABLED,!choices.isEmpty()).apply();
            redraw();
        }));
        if (profiles.isEmpty()) label(list,"Add a server to start. Your first connection asks which traffic to route.");
        for (int i = 0; i < profiles.size(); i++) {
            final int index = i; final Saved s = profiles.get(i);
            LinearLayout card=panel(list);
            TextView title=label(card,s.p.name);
            title.setTextSize(18);
            title.setTypeface(Typeface.DEFAULT,Typeface.BOLD);
            title.setAccessibilityHeading(true);
            TextView target=label(card,s.p.target.display());
            target.setTypeface(Typeface.MONOSPACE);
            target.setTextColor(TEXT_MUTED);
            if (s.p.jump != null) label(card,"Via " + s.p.jump.display()).setTextColor(TEXT_MUTED);
            if (Build.VERSION.SDK_INT>=29 && profiles.size()>1)
                label(card,"Priority " + (i+1) + " of " + profiles.size()).setTextColor(ACCENT);
            int mode=rememberedMode(s);
            label(card,RoutePreference.describe(mode,chosenApps(s,mode).size(),s.p.localPort)).setTextColor(TEXT_MUTED);
            if (localSocks.enabled(s.id)) {
                Button login=button(card,"Show VPN SOCKS5 login · 127.0.0.1:" + s.p.localPort);
                login.setContentDescription("Show VPN SOCKS5 login for " + s.p.name);
                styleAction(login,false);
                // Credential viewing does not alter an active connection.
                login.setOnClickListener(v -> showLocalSocksPassword(s));
            }
            if (Build.VERSION.SDK_INT>=29) {
                CheckBox select=new CheckBox(this);
                select.setText("Select " + s.p.name);
                select.setMinHeight(dp(48));
                select.setButtonTintList(dashboardCheckColors());
                select.setChecked(selectedProfiles.contains(s.id));
                select.setOnCheckedChangeListener((box,checked) -> {
                    if (checked && selectedProfiles.size()>=MultiVpnBridge.MAX_PROFILES) {
                        box.setChecked(false);
                        toast("Select up to " + MultiVpnBridge.MAX_PROFILES + " profiles.");
                        return;
                    }
                    boolean changed=checked ? selectedProfiles.add(s.id) : selectedProfiles.remove(s.id);
                    if (changed) saveProfileSelection();
                    render.run();
                });
                profileToggles.add(select);
                card.addView(select);
            }
            Button connect=button(card,"Connect");
            styleAction(connect,true);
            connect.setContentDescription("Connect " + s.p.name);
            connects.add(connect);
            connect.setOnClickListener(v -> quickConnect(s));
            LinearLayout actions=new LinearLayout(this);
            actions.setOrientation(LinearLayout.HORIZONTAL);
            card.addView(actions);
            Button route=smallAction(actions,"Routing","Configure routing for " + s.p.name);
            route.setOnClickListener(v -> connectionMode(s,false));
            connects.add(route);
            Button edit=smallAction(actions,"Edit","Edit " + s.p.name);
            edit.setOnClickListener(v -> edit(index));
            if (Build.VERSION.SDK_INT>=29 && profiles.size()>1) {
                LinearLayout priority=new LinearLayout(this);
                card.addView(priority);
                if (index>0) {
                    Button move=smallAction(priority,"Move up","Increase priority of " + s.p.name);
                    move.setOnClickListener(v -> moveProfile(index,index-1));
                    connects.add(move);
                }
                if (index+1<profiles.size()) {
                    Button move=smallAction(priority,"Move down","Decrease priority of " + s.p.name);
                    move.setOnClickListener(v -> moveProfile(index,index+1));
                    connects.add(move);
                }
            }

        }
        render.run();
    }

    private void moveProfile(int from,int to) {
        Collections.swap(profiles,from,to);
        if (!saveProfiles()) Collections.swap(profiles,from,to);
        redraw();
    }

    private ColorStateList dashboardCheckColors() {
        return new ColorStateList(new int[][]{
            new int[]{-android.R.attr.state_enabled},new int[]{android.R.attr.state_checked},new int[]{}
        },new int[]{0xffa4b2be,ACCENT,TEXT_MUTED});
    }

    private Button smallAction(LinearLayout row,String text,String contract) {
        Button b=new Button(this);
        b.setAllCaps(false); b.setText(text); b.setContentDescription(contract);
        styleAction(b,false);
        LinearLayout.LayoutParams target=new LinearLayout.LayoutParams(0,-2,1);
        target.setMargins(dp(2),dp(5),dp(2),0);
        row.addView(b,target);
        return b;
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
    private static final int BACKUP_ROUTING=1, BACKUP_DIRECT=2, BACKUP_SOCKS=4, BACKUP_MATCH=8;
    private static final String[] EXPORT_BACKUP_OPTIONS={"App routing and profile selection",
        "Direct apps (bypass SSH)", "Local SOCKS5 ports and add-ons"};
    private static final String[] IMPORT_BACKUP_OPTIONS={"Restore app routing and profile selection",
        "Restore Direct apps (bypass SSH)", "Restore local SOCKS5 ports and add-ons", "Update settings on matching profiles"};
    private int exportBackupFlags;

    private boolean importBlocked() {
        return TunnelService.busy || TunnelService.pending!=null || TunnelService.pendingMulti!=null
            || starting || consentProfile!=null || pendingMultiConsent!=null || connectionDialog!=null;
    }
    private boolean mayImport() {
        if (isDestroyed() || isFinishing()) return false;
        if (!importBlocked()) return true;
        toast("Disconnect or cancel the pending connection before importing.");
        return false;
    }

    private void chooseBackup(boolean export) {
        if (!export) {
            if (mayImport()) openBackupDocument(false);
            return;
        }
        if (profiles.isEmpty()) { toast("No profiles to export."); return; }
        backupOptions(true,"Names and SSH connections are always included. Options are off by default. "
            +"No credentials or saved host trust are included. App lists and server details can be sensitive.",
            Arrays.asList(0,1,2), flags -> { exportBackupFlags=flags; openBackupDocument(true); });
    }
    private void backupOptions(boolean export,String details,List<Integer> choices,
                               java.util.function.IntConsumer onAccept) {
        LinearLayout form=column();
        ScrollView scroll=new ScrollView(this);
        scroll.addView(form);
        label(form,details).setTextColor(TEXT_MUTED);
        List<CheckBox> boxes=new ArrayList<>();
        for (int bit:choices) {
            CheckBox box=new CheckBox(this);
            box.setText((export ? EXPORT_BACKUP_OPTIONS : IMPORT_BACKUP_OPTIONS)[bit]);
            box.setTextColor(TEXT_MAIN);
            box.setMinHeight(dp(48));
            form.addView(box); boxes.add(box);
        }
        new AlertDialog.Builder(this).setTitle(export ? "Export profiles" : "Import profiles")
            .setView(scroll).setNegativeButton("Cancel",null)
            .setPositiveButton(export ? "Choose location" : "Import",(dialog,which) -> {
                int flags=0;
                for (int i=0;i<choices.size();i++) if (boxes.get(i).isChecked()) flags|=1<<choices.get(i);
                onAccept.accept(flags);
            }).show();
    }
    private void openBackupDocument(boolean export) {
        Intent document=new Intent(export ? Intent.ACTION_CREATE_DOCUMENT : Intent.ACTION_OPEN_DOCUMENT);
        document.addCategory(Intent.CATEGORY_OPENABLE);
        document.setType(export ? "application/json" : "*/*");
        if (export) document.putExtra(Intent.EXTRA_TITLE,BACKUP_NAME);
        startActivityForResult(document,export ? EXPORT_PROFILES : IMPORT_PROFILES);
    }
    private void exportProfiles(Uri destination) {
        int flags=exportBackupFlags; exportBackupFlags=0;
        List<ProfileBackup.Entry> entries=new ArrayList<>();
        for (Saved saved:profiles) {
            ProfileBackup.Routing route=(flags&BACKUP_ROUTING)==0 ? null
                : new ProfileBackup.Routing(rememberedMode(saved),chosenApps(saved,RoutePreference.INCLUDE),
                    chosenApps(saved,RoutePreference.EXCLUDE),selectedProfiles.contains(saved.id));
            boolean port=(flags&BACKUP_SOCKS)!=0;
            entries.add(new ProfileBackup.Entry(saved.p,route,port ? localSocks.enabled(saved.id) : null,port));
        }
        ProfileBackup.DirectConfig direct=(flags&BACKUP_DIRECT)==0 ? null
            : new ProfileBackup.DirectConfig(routes().getBoolean(DIRECT_ENABLED,false),directChoices());
        ProfileBackup.Document snapshot=new ProfileBackup.Document(entries,direct);
        List<String> optional=new ArrayList<>();
        if ((flags&BACKUP_ROUTING)!=0) optional.add("app routing and checked profiles");
        if ((flags&BACKUP_DIRECT)!=0) optional.add("Direct apps");
        if ((flags&BACKUP_SOCKS)!=0) optional.add("local SOCKS5 configuration");
        String contents=optional.isEmpty() ? "Includes profile names and SSH connections only."
            : "Includes profile names, SSH connections, and: "+String.join(", ",optional)+".";
        new Thread(() -> {
            try {
                byte[] json=ProfileBackup.writeDocument(snapshot);
                if (json.length>ProfileBackup.MAX_BYTES) throw new IOException("Backup is too large");
                try (OutputStream out=getContentResolver().openOutputStream(destination,"wt")) {
                    if (out==null) throw new IOException("Cannot open destination");
                    out.write(json); out.flush();
                }
            } catch (Exception e) {
                ui.post(() -> toast("Could not export profiles."));
                return;
            }
            String filename=BACKUP_NAME;
            try (android.database.Cursor cursor=getContentResolver().query(destination,
                    new String[]{android.provider.OpenableColumns.DISPLAY_NAME},null,null,null)) {
                if (cursor!=null && cursor.moveToFirst() && !cursor.isNull(0)) filename=cursor.getString(0);
            } catch (Exception ignored) { /* A provider need not expose a display name. */ }
            final String savedName=filename;
            ui.post(() -> {
                if (isDestroyed() || isFinishing()) return;
                new AlertDialog.Builder(this).setTitle("Profiles exported")
                    .setMessage(entries.size()+" profile(s) saved in "+savedName+
                        ". Find it in the location you chose in Android’s file picker. "+contents+" "+
                        "Keys, passwords, SOCKS5 passwords and saved server trust are not included.")
                    .setNegativeButton("Done",null)
                    .setPositiveButton("Open backup",(dialog,which) -> {
                        try {
                            startActivity(new Intent(Intent.ACTION_VIEW).setDataAndType(destination,"application/json")
                                .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION));
                        } catch (ActivityNotFoundException | SecurityException ex) {
                            toast("Open "+savedName+" in your file manager.");
                        }
                    }).show();
            });
        },"ssh-profile-export").start();
    }
    private void importProfiles(Uri source) {
        if (!mayImport()) return;
        new Thread(() -> {
            try (InputStream in=getContentResolver().openInputStream(source)) {
                if (in==null) throw new IOException("Cannot open backup");
                ProfileBackup.Document parsed=ProfileBackup.readDocument(KeyVault.bounded(in,ProfileBackup.MAX_BYTES));
                ui.post(() -> reviewImport(parsed));
            } catch (Exception e) {
                ui.post(() -> { if (!isDestroyed()) toast("Not a valid SSH Proxy profile backup. Nothing was imported."); });
            }
        },"ssh-profile-import").start();
    }
    private void reviewImport(ProfileBackup.Document parsed) {
        if (!mayImport()) return;
        if (parsed.version==1) {
            List<Profile> legacy=new ArrayList<>();
            for (ProfileBackup.Entry item:parsed.entries) legacy.add(item.profile);
            applyImport(legacy);
            return;
        }
        boolean hasRoute=false,hasPort=false;
        for (ProfileBackup.Entry item:parsed.entries) {
            hasRoute|=item.routing!=null;
            hasPort|=item.localPortIncluded || item.vpnLocalSocks!=null;
        }
        List<Integer> options=new ArrayList<>();
        if (hasRoute) options.add(0);
        if (parsed.direct!=null) options.add(1);
        if (hasPort) options.add(2);
        if (hasRoute || hasPort) options.add(3);
        backupOptions(false,parsed.entries.size()+" profile(s) in this file. Matching profiles stay unchanged unless you select "
            + "an option and allow updating them. Restoring Direct replaces your global Direct list and can bypass SSH. "
            +"Restored add-ons use a locally generated password when none exists. Import never connects.",options,
            flags -> applyDocumentImport(parsed,flags));
    }

    private static boolean sameConnection(Profile a,Profile b) {
        return a.name.equalsIgnoreCase(b.name) && a.command.equals(b.command);
    }
    private static String importedName(String original,Collection<Saved> used) {
        Set<String> names=new HashSet<>();
        for (Saved saved:used) names.add(saved.p.name.toLowerCase(Locale.ROOT));
        for (int copy=1;;copy++) {
            String name=original;
            if (copy>1) {
                String suffix=" ("+copy+")";
                int limit=Math.min(original.length(),80-suffix.length());
                if (limit>0 && Character.isHighSurrogate(original.charAt(limit-1))) limit--;
                name=original.substring(0,limit)+suffix;
            }
            if (!names.contains(name.toLowerCase(Locale.ROOT))) return name;
        }
    }

    private void applyDocumentImport(ProfileBackup.Document parsed,int flags) {
        if (!mayImport()) return;
        List<Saved> prior=new ArrayList<>(profiles), planned=new ArrayList<>(profiles);
        Set<String> selected=new HashSet<>(selectedProfiles), processed=new HashSet<>(), fresh=new HashSet<>();
        Map<String,Boolean> socks=new LinkedHashMap<>();
        SharedPreferences routePrefs=routes();
        SharedPreferences.Editor routeChange=routePrefs.edit();
        Set<String> changedRouteKeys=new HashSet<>();
        int updated=0;
        try {
            for (ProfileBackup.Entry item:parsed.entries) {
                Profile incoming=item.profile;
                int at=-1;
                for (int n=0;n<planned.size();n++) {
                    if (sameConnection(planned.get(n).p,incoming)) { at=n; break; }
                }
                boolean inferredCopy=false;
                if (at<0) for (int n=0;n<planned.size();n++) {
                    Saved candidate=planned.get(n);
                    if (candidate.p.command.equals(incoming.command)
                        && candidate.p.name.equalsIgnoreCase(importedName(incoming.name,planned.subList(0,n)))
                        && !candidate.p.name.equalsIgnoreCase(incoming.name)) { inferredCopy=true; break; }
                }
                if (inferredCopy) continue;
                boolean isNew=at<0;
                if (!isNew && (flags&BACKUP_MATCH)==0) continue;
                Saved old=isNew ? null : planned.get(at);
                if (old!=null && !processed.add(old.id)) continue;
                boolean useRoute=(flags&BACKUP_ROUTING)!=0 && item.routing!=null;
                boolean usePort=(flags&BACKUP_SOCKS)!=0 && item.localPortIncluded;
                boolean useSocks=(flags&BACKUP_SOCKS)!=0 && item.vpnLocalSocks!=null;
                if (!isNew && !useRoute && !usePort && !useSocks) continue;
                int port=usePort ? incoming.localPort : isNew ? ProfileBackup.DEFAULT_LOCAL_PORT : old.p.localPort;
                Profile result=Profile.parse(isNew ? importedName(incoming.name,planned) : old.p.name,incoming.command,Integer.toString(port));
                Saved target=isNew ? new Saved(result,"",false,"",false)
                    : new Saved(old.id,result,old.destKey,old.destPassphrase,old.jumpKey,old.jumpPassphrase);
                if (isNew) {
                    if (planned.size()>=ProfileBackup.MAX_PROFILES) throw new IllegalArgumentException("Import would exceed "+ProfileBackup.MAX_PROFILES+" profiles.");
                    planned.add(target); fresh.add(target.id); processed.add(target.id);
                } else {
                    planned.set(at,target); updated++;
                }
                if (useRoute) {
                    ProfileBackup.Routing r=item.routing;
                    String mode=RoutePreference.remembered(target.id);
                    String inc=RoutePreference.selected(target.id,RoutePreference.INCLUDE);
                    String exc=RoutePreference.selected(target.id,RoutePreference.EXCLUDE);
                    Collections.addAll(changedRouteKeys,mode,inc,exc,DASHBOARD_SELECTION);
                    routeChange.putInt(mode,r.mode).putStringSet(inc,new HashSet<>(r.included))
                        .putStringSet(exc,new HashSet<>(r.excluded));
                    if (r.selected) selected.add(target.id); else selected.remove(target.id);
                }
                if (useSocks) socks.put(target.id,item.vpnLocalSocks);
            }
            if (selected.size()>MultiVpnBridge.MAX_PROFILES)
                throw new IllegalArgumentException("Too many profiles would be checked. Uncheck some current profiles, or import without app routing.");
        } catch (IllegalArgumentException e) { toast(e.getMessage()); return; }
        if (changedRouteKeys.contains(DASHBOARD_SELECTION)) routeChange.putStringSet(DASHBOARD_SELECTION,selected);
        if ((flags&BACKUP_DIRECT)!=0 && parsed.direct!=null) {
            Collections.addAll(changedRouteKeys,DIRECT_ENABLED,DIRECT_APPS);
            routeChange.putBoolean(DIRECT_ENABLED,parsed.direct.enabled)
                .putStringSet(DIRECT_APPS,new HashSet<>(parsed.direct.packages));
        }
        if (fresh.isEmpty() && updated==0 && changedRouteKeys.isEmpty()) { toast("No new profiles to import."); return; }

        Map<String,Boolean> oldSocks=new LinkedHashMap<>();
        Map<String,?> oldRoutes=routePrefs.getAll();
        boolean profileAttempt=false,routeAttempt=false;
        try {
            for (Map.Entry<String,Boolean> option:socks.entrySet()) {
                oldSocks.put(option.getKey(),localSocks.enabled(option.getKey()));
                localSocks.setEnabled(option.getKey(),option.getValue());
            }
            if (!fresh.isEmpty() || updated>0) {
                profiles.clear(); profiles.addAll(planned);
                profileAttempt=true;
                if (!saveProfiles()) throw new IOException("Could not save profiles");
            }
            if (!changedRouteKeys.isEmpty()) {
                routeAttempt=true;
                if (!routeChange.commit()) throw new IOException("Could not save routing");
            }
        } catch (IOException | RuntimeException e) {
            boolean restored=true;
            if (routeAttempt) restored=restoreImportedRoutes(routePrefs,oldRoutes,changedRouteKeys);
            if (profileAttempt) {
                profiles.clear(); profiles.addAll(prior);
                restored=saveProfiles() && restored;
            }
            for (Map.Entry<String,Boolean> option:oldSocks.entrySet()) try {
                if (fresh.contains(option.getKey())) localSocks.forget(option.getKey());
                else localSocks.setEnabled(option.getKey(),option.getValue());
            } catch (LocalSocksSettings.CredentialError ignored) { restored=false; }
            toast(restored ? "Could not import settings. Your previous profiles and routing were kept."
                : "Could not finish import or restore all settings. Review routing and SOCKS5 before connecting.");
            return;
        }
        selectedProfiles.clear(); selectedProfiles.addAll(selected);
        redraw();
        toast("Imported "+fresh.size()+" new profile(s), updated "+updated+". No connection was started.");
    }

    @SuppressWarnings("unchecked")
    private boolean restoreImportedRoutes(SharedPreferences preferences,Map<String,?> previous,Set<String> keys) {
        SharedPreferences.Editor restore=preferences.edit();
        for (String key:keys) {
            Object value=previous.get(key);
            if (value instanceof Integer) restore.putInt(key,(Integer)value);
            else if (value instanceof Boolean) restore.putBoolean(key,(Boolean)value);
            else if (value instanceof Set) restore.putStringSet(key,new HashSet<>((Set<String>)value));
            else restore.remove(key);
        }
        return restore.commit();
    }

    private void applyImport(List<Profile> parsed) {
        if (!mayImport()) return;
        List<Profile> additions;
        try { additions=ProfileBackup.mergeNew(currentProfiles(),parsed); }
        catch (IllegalArgumentException e) { toast(e.getMessage()); return; }
        if (additions.isEmpty()) { toast("No new profiles to import."); return; }
        int before=profiles.size();
        for (Profile p:additions) profiles.add(new Saved(p,"",false,"",false));
        if (!saveProfiles()) { profiles.subList(before,profiles.size()).clear(); saveProfiles(); return; }
        redraw();
        toast("Imported "+additions.size()+" profile(s). Add credentials before connecting.");
    }

    private void edit(int index) {
        final Saved old = index < 0 ? null : profiles.get(index);
        LinearLayout form = column();
        ScrollView scroll = new ScrollView(this); scroll.addView(form);
        EditText name = field(form,"Profile name",old == null ? "" : old.p.name,TEXT);
        Button guided=button(form,"Build a connection");
        styleAction(guided,true);
        label(form,"Enter server details step by step, or edit the SSH command below.").setTextColor(TEXT_MUTED);
        EditText cmd = field(form,"SSH connection",old == null ? "" : old.p.command,TEXT);
        cmd.setHint("ssh -J user@jump user@server");
        label(form,"Advanced: user@server, -J for one jump host, -p for SSH port, -D for local SOCKS5. Desktop SSH aliases and -L/-R forwarding are not supported.").setTextColor(TEXT_MUTED);
        EditText port = field(form,"Local SOCKS port",old == null ? "1080" : String.valueOf(old.p.localPort),InputType.TYPE_CLASS_NUMBER);
        guided.setOnClickListener(v -> GuidedProfileEditor.show(this,cmd.getText().toString(),port.getText().toString(),
            (command,localPort) -> { cmd.setText(command); port.setText(localPort); }));
        Button checkServer=button(form,"Check server");
        styleAction(checkServer,false);
        checkServer.setOnClickListener(v -> {
            try { ConnectionDiagnostics.show(this,Profile.parse("Server check",cmd.getText().toString(),port.getText().toString())); }
            catch (IllegalArgumentException ex) { toast(ex.getMessage()); }
        });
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
                  forgetRoute(old); deleteIfUnused(old.destKey); deleteIfUnused(old.jumpKey); redraw();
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
                Saved s = new Saved(old==null ? RoutePreference.newId() : old.id,p,dest.uri,dest.encrypted.isChecked(),p.jump == null ? "" : jump.uri,jump.encrypted.isChecked());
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

    private void connectionMode(Saved saved,boolean connect) {
        boolean modern=Build.VERSION.SDK_INT>=29;
        List<String> options=new ArrayList<>(modern
            ? Arrays.asList("VPN: all apps", "VPN: only selected apps", "VPN: exclude selected apps", "Local SOCKS5 only")
            : Arrays.asList("VPN: all apps", "Local SOCKS5 only"));
        if (!connect) options.add("VPN add-on: authenticated local SOCKS5");
        AlertDialog chooser = new AlertDialog.Builder(this).setTitle(saved.p.name)
            .setItems(options.toArray(new String[0]),(dialog,position) -> {
            if (!connect && position==options.size()-1) { editLocalSocks(saved); return; }
            int index=(!modern && position==1) ? RoutePreference.SOCKS : position;
            if (index == RoutePreference.SOCKS) {
                rememberRoute(saved,null);
                if (connect) begin(saved,null);
            } else if (index == VpnBridge.ALL) applyRoute(saved,new VpnBridge.Scope(index,Collections.emptySet()),connect);
            else pickApps(saved,index,connect);
        }).setNegativeButton("Cancel",null).create();
        showConnectionDialog(chooser);
    }

    private boolean connectionInProgress() {
        return starting || TunnelService.busy || TunnelService.pending!=null || TunnelService.pendingMulti!=null;
    }

    private void editLocalSocks(Saved saved) {
        if (connectionInProgress()) { toast("Disconnect before changing local SOCKS5 settings."); return; }
        LinearLayout form=column();
        CheckBox enable=new CheckBox(this);
        enable.setText("Enable local SOCKS5 while connected in VPN mode");
        enable.setChecked(localSocks.enabled(saved.id));
        form.addView(enable);
        label(form,"Available only on this device at 127.0.0.1:" + saved.p.localPort + ". The app using it must support SOCKS5 credentials. Username: proxy.");
        label(form,"Use a different Local SOCKS port for each profile you run together. Change the port in Edit profile.");
        Button reveal=button(form,"Show local SOCKS5 password");
        reveal.setEnabled(localSocks.enabled(saved.id));
        reveal.setOnClickListener(v -> showLocalSocksPassword(saved));
        AlertDialog settings=new AlertDialog.Builder(this).setTitle("VPN local SOCKS5")
            .setView(form).setNegativeButton("Cancel",null).setPositiveButton("Save",null).create();
        settings.setOnShowListener(d -> settings.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
            if (connectionInProgress()) { toast("Disconnect before changing local SOCKS5 settings."); return; }
            try {
                localSocks.setEnabled(saved.id,enable.isChecked());
                settings.dismiss();
                redraw();
            } catch (LocalSocksSettings.CredentialError e) { toast("Could not save local SOCKS5 settings."); }
        }));
        showConnectionDialog(settings);
    }

    private void showLocalSocksPassword(Saved saved) {
        try {
            String password=localSocks.password(saved.id);
            if (password==null) { toast("Save the enabled setting first."); return; }
            LinearLayout form=column();
            label(form,"Endpoint: 127.0.0.1:" + saved.p.localPort + " · Username: proxy");
            TextView secret=label(form,password);
            secret.setSaveEnabled(false);
            secret.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
            if (Build.VERSION.SDK_INT>=29) secret.setImportantForContentCapture(View.IMPORTANT_FOR_CONTENT_CAPTURE_NO);
            secret.setTextClassifier(android.view.textclassifier.TextClassifier.NO_OP);
            secret.setTextIsSelectable(true);
            localSocksCredentials=new AlertDialog.Builder(this).setTitle("Local SOCKS5 password")
                .setView(form).setPositiveButton("Close",null).create();
            localSocksCredentials.setOnDismissListener(d -> { secret.setText(""); localSocksCredentials=null; });
            if (localSocksCredentials.getWindow()!=null)
                localSocksCredentials.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
            localSocksCredentials.show();
        } catch (LocalSocksSettings.CredentialError e) { toast("Could not access the local SOCKS5 password."); }
    }

    private void applyRoute(Saved saved,VpnBridge.Scope scope,boolean connect) {
        if (connect) consent(saved,scope); else rememberRoute(saved,scope);
    }

    private void pickApps(Saved saved,int mode,boolean connect) {
        pickAppList(mode==VpnBridge.INCLUDE ? "Apps to route through VPN" : "Apps to leave outside this profile",
            connect ? "Connect" : "Save",chosenApps(saved,mode),
            choices -> applyRoute(saved,new VpnBridge.Scope(mode,choices),connect));
    }

    private Set<String> directChoices() {
        return new HashSet<>(routes().getStringSet(DIRECT_APPS,Collections.emptySet()));
    }

    private Set<String> activeDirectApps() {
        return routes().getBoolean(DIRECT_ENABLED,false) ? directChoices() : Collections.emptySet();
    }

    private void pickAppList(String title,String positive,Set<String> selected,
                             java.util.function.Consumer<Set<String>> onSubmit) {
        Intent launcher = new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER);
        PackageManager pm = getPackageManager();
        Map<String,String> labels = new HashMap<>();
        for (ResolveInfo app : pm.queryIntentActivities(launcher,0)) {
            String name = app.activityInfo.packageName;
            if (!name.equals(getPackageName())) labels.put(name,app.loadLabel(pm).toString());
        }
        for (String pkg:selected) labels.putIfAbsent(pkg,"Unavailable app");
        List<String> packages = new ArrayList<>(labels.keySet());
        packages.sort((a,b) -> {
            int byName = labels.get(a).compareToIgnoreCase(labels.get(b));
            return byName != 0 ? byName : a.compareTo(b);
        });
        LinearLayout form=column();
        EditText search=field(form,"Find an app","",TEXT);
        search.setHint("App name or package");
        TextView count=label(form,"");
        count.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        ListView list=new ListView(this);
        list.setChoiceMode(ListView.CHOICE_MODE_MULTIPLE);
        form.addView(list,new LinearLayout.LayoutParams(-1,dp(232)));
        ArrayList<String> shown=new ArrayList<>();
        ArrayAdapter<String> rows=new ArrayAdapter<>(this,android.R.layout.simple_list_item_multiple_choice,new ArrayList<>());
        rows.setNotifyOnChange(false);
        list.setAdapter(rows);
        Runnable showCount=() -> count.setText(selected.size()+(selected.size()==1 ? " app selected" : " apps selected")
            + (shown.isEmpty() ? " · no matches" : ""));
        Runnable refresh=() -> {
            String query=search.getText().toString();
            shown.clear();
            rows.setNotifyOnChange(false);
            rows.clear();
            for (String pkg:RoutePreference.matchingApps(packages,labels,selected,query)) {
                shown.add(pkg);
                rows.add(labels.get(pkg) + "\n" + pkg);
            }
            list.clearChoices();
            rows.notifyDataSetChanged();
            for (int n=0;n<shown.size();n++) if (selected.contains(shown.get(n))) list.setItemChecked(n,true);
            showCount.run();
        };
        search.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s,int start,int count,int after) {}
            @Override public void onTextChanged(CharSequence s,int start,int before,int count) {
                refresh.run();
                if (!shown.isEmpty()) list.setSelection(0);
            }
            @Override public void afterTextChanged(Editable s) {}
        });
        list.setOnItemClickListener((parent,view,position,id) -> {
            if (position<0 || position>=shown.size()) return;
            int first=list.getFirstVisiblePosition();
            View top=list.getChildAt(0);
            int offset=top==null ? 0 : top.getTop();
            String pkg=shown.get(position);
            if (list.isItemChecked(position)) selected.add(pkg); else selected.remove(pkg);
            refresh.run();
            // Keep the viewport instead of jumping to the top when checking an
            // app further down a long list.
            if (first>0 && first<shown.size()) list.setSelectionFromTop(first,offset);
        });
        refresh.run();
        AlertDialog picker = new AlertDialog.Builder(this).setTitle(title)
            .setView(form).setNegativeButton("Cancel",null).setPositiveButton(positive,null).create();
        picker.setOnShowListener(d -> {
            if (picker.getWindow()!=null) picker.getWindow().setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_STATE_ALWAYS_HIDDEN
                | WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE);
            picker.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
                try {
                    onSubmit.accept(selected);
                    picker.dismiss();
                } catch (IllegalArgumentException e) { toast(e.getMessage()); }
            });
        });
        showConnectionDialog(picker);
    }

    private void consent(Saved saved, VpnBridge.Scope rawScope) {
        VpnBridge.Scope scope=new VpnBridge.Scope(rawScope.mode,rawScope.packages,activeDirectApps());
        Intent request = VpnService.prepare(this);
        if (request == null) { rememberRoute(saved,scope); begin(saved,scope); return; }
        consentProfile = saved; consentScope = scope;
        startActivityForResult(request,VPN_CONSENT);
    }

    @Override protected void onSaveInstanceState(Bundle out) {
        super.onSaveInstanceState(out);
        out.putInt("export-backup-flags",exportBackupFlags);
        if (pendingMultiConsent!=null) {
            out.putInt("multi-consent-count",pendingMultiConsent.profiles.length);
            out.putStringArrayList("multi-consent-direct",new ArrayList<>(pendingMultiConsent.apps[0].directPackages));
            for(int i=0;i<pendingMultiConsent.profiles.length;i++) {
                out.putInt("multi-consent-mode-"+i,pendingMultiConsent.apps[i].mode);
                out.putString("multi-consent-profile-"+i,pendingMultiConsent.profiles[i].id);
                out.putStringArrayList("multi-consent-apps-"+i,new ArrayList<>(pendingMultiConsent.apps[i].packages));
            }
        }
        if (consentProfile != null && consentScope != null) {
            out.putString("route-consent-profile",consentProfile.id);
            out.putInt("route-consent-mode",consentScope.mode);
            out.putStringArrayList("route-consent-apps",new ArrayList<>(consentScope.packages));
            out.putStringArrayList("route-consent-direct",new ArrayList<>(consentScope.directPackages));
        }
    }
    private void restoreConsent(Bundle in) {
        if (in == null) return;
        int size=in.getInt("multi-consent-count",0);
        if (size>=2 && size<=MultiVpnBridge.MAX_PROFILES) {
            List<String> direct=in.getStringArrayList("multi-consent-direct");
            Saved[] selected=new Saved[size];
            VpnBridge.Scope[] scopes=new VpnBridge.Scope[size];
            Set<String> seen=new HashSet<>();
            try {
                for (int i=0;i<size;i++) {
                    String id=in.getString("multi-consent-profile-"+i);
                    ArrayList<String> pkgs=in.getStringArrayList("multi-consent-apps-"+i);
                    if (id==null || pkgs==null || !seen.add(id)) throw new IllegalArgumentException();
                    for (Saved saved:profiles) if(id.equals(saved.id)) selected[i]=saved;
                    if (selected[i]==null) throw new IllegalArgumentException();
                    scopes[i]=new VpnBridge.Scope(in.getInt("multi-consent-mode-"+i,-1),pkgs,direct==null ? Collections.emptyList() : direct);
                }
                pendingMultiConsent=new MultiSelection(selected,scopes);
            } catch (IllegalArgumentException ignored) {}
        }
        String id = in.getString("route-consent-profile");
        ArrayList<String> apps=in.getStringArrayList("route-consent-apps");
        if (id==null || apps==null) return;
        for (Saved saved:profiles) if (id.equals(saved.id)) {
            try {
                List<String> direct=in.getStringArrayList("route-consent-direct");
                consentScope=new VpnBridge.Scope(in.getInt("route-consent-mode",-1),apps,direct==null ? Collections.emptyList() : direct);
                consentProfile=saved;
            } catch (IllegalArgumentException ignored) {}
            return;
        }
    }

    @Override protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request,result,data);
        if (request == MULTI_CONSENT) {
            MultiSelection selection=pendingMultiConsent;
            pendingMultiConsent=null;
            if (result==RESULT_OK && selection!=null) multiCredentials(selection);
            return;
        }
        if (request == VPN_CONSENT) {
            Saved profile = consentProfile; VpnBridge.Scope scope = consentScope;
            consentProfile = null; consentScope = null;
            if (result == RESULT_OK && profile != null && scope != null) { rememberRoute(profile,scope); begin(profile,scope); }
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

    private static final class MultiSelection {
        final Saved[] profiles;
        final VpnBridge.Scope[] apps;
        MultiSelection(Saved[] profiles,VpnBridge.Scope[] apps) { this.profiles=profiles; this.apps=apps; }
    }

    private void connectSelected() {
        if (Build.VERSION.SDK_INT<29 || TunnelService.busy || starting) return;
        List<Saved> ordered=new ArrayList<>();
        for (Saved saved:profiles) if (selectedProfiles.contains(saved.id)) ordered.add(saved);
        if (ordered.isEmpty() || ordered.size()>MultiVpnBridge.MAX_PROFILES) return;
        if (ordered.size()==1) { quickConnect(ordered.get(0)); return; }
        VpnBridge.Scope[] scopes=new VpnBridge.Scope[ordered.size()];
        Set<String> direct=activeDirectApps();
        Set<Integer> proxyPorts=new HashSet<>();
        for (int i=0;i<ordered.size();i++) {
            Saved saved=ordered.get(i);
            int mode=rememberedMode(saved);
            if (mode==RoutePreference.UNKNOWN || mode==RoutePreference.SOCKS) {
                toast("Set VPN routing for " + saved.p.name + " before starting together.");
                connectionMode(saved,false);
                return;
            }
            Set<String> selected=mode==VpnBridge.ALL ? Collections.emptySet() : chosenApps(saved,mode);
            if (mode==VpnBridge.INCLUDE && !hasInstalledChoice(selected)) {
                toast("Select installed apps for " + saved.p.name + ".");
                pickApps(saved,mode,false);
                return;
            }
            if (localSocks.enabled(saved.id) && !proxyPorts.add(saved.p.localPort)) {
                toast("Active VPN profiles with local SOCKS5 must use different ports. Change the Local SOCKS port in Edit profile.");
                return;
            }
            scopes[i]=new VpnBridge.Scope(mode,selected,direct);
        }
        MultiSelection selection=new MultiSelection(ordered.toArray(new Saved[0]),scopes);
        Intent request=VpnService.prepare(this);
        if (request==null) multiCredentials(selection);
        else { pendingMultiConsent=selection; startActivityForResult(request,MULTI_CONSENT); }
    }

    private void multiCredentials(MultiSelection selection) {
        LinearLayout form=column();
        int size=selection.profiles.length;
        EditText[][] fields=new EditText[size][2];
        for (int i=0;i<size;i++) {
            Saved s=selection.profiles[i];
            if (s.destKey.isEmpty() || s.destPassphrase)
                fields[i][0]=field(form,s.p.name + (s.destKey.isEmpty() ? " · SSH password" : " · key passphrase"),"",PASSWORD);
            if (s.p.jump!=null && (s.jumpKey.isEmpty() || s.jumpPassphrase))
                fields[i][1]=field(form,s.p.name + (s.jumpKey.isEmpty() ? " · jump password" : " · jump key passphrase"),"",PASSWORD);
        }
        if (form.getChildCount()==0) {
            String[][] passwords=new String[size][2];
            for (String[] row:passwords) Arrays.fill(row,"");
            launchMulti(selection,passwords);
            return;
        }
        ScrollView scroll=new ScrollView(this);
        scroll.addView(form);
        AlertDialog dialog=new AlertDialog.Builder(this).setTitle("Connect selected profiles").setView(scroll)
            .setNegativeButton("Cancel",null).setPositiveButton("Connect",null).create();
        dialog.setOnShowListener(d -> dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
            String[][] passwords=new String[size][2];
            for(int i=0;i<size;i++) for(int j=0;j<2;j++) {
                EditText f=fields[i][j]; passwords[i][j]=f==null ? "" : f.getText().toString();
                if (f!=null && passwords[i][j].isEmpty()) { toast("Enter the required credentials."); return; }
            }
            for (EditText[] row:fields) for (EditText field:row) if(field!=null) field.setText("");
            dialog.dismiss();
            launchMulti(selection,passwords);
        }));
        showConnectionDialog(dialog);
    }

    private void launchMulti(MultiSelection selection,String[][] passwords) {
        if (starting || TunnelService.busy || TunnelService.pending!=null || TunnelService.pendingMulti!=null) return;
        starting=true;
        TunnelService.trace.reset();
        render.run();
        new Thread(() -> {
            ArrayList<TunnelService.Config> configs=new ArrayList<>();
            try {
                for (int i=0;i<selection.profiles.length;i++) {
                    Saved s=selection.profiles[i]; byte[] dst=readKey(s.destKey), jump=null;
                    try {
                        jump=readKey(s.jumpKey);
                        configs.add(new TunnelService.Config(s.p,new Tunnel.Login(s.p.target,passwords[i][0],dst),
                            s.p.jump==null ? null : new Tunnel.Login(s.p.jump,passwords[i][1],jump),selection.apps[i],localSocks.password(s.id)));
                    } catch (IOException | RuntimeException e) {
                        if (dst!=null) Arrays.fill(dst,(byte)0);
                        if (jump!=null) Arrays.fill(jump,(byte)0);
                        throw e;
                    }
                }
                ui.post(() -> {
                    starting=false;
                    if (isDestroyed() || TunnelService.busy || TunnelService.pending!=null || TunnelService.pendingMulti!=null) {
                        for (TunnelService.Config cfg:configs) cfg.erase();
                        render.run(); return;
                    }
                    TunnelService.pendingMulti=configs;
                    try { startForegroundService(new Intent(this,TunnelService.class)); }
                    catch(RuntimeException e) {
                        TunnelService.pendingMulti=null;
                        for(TunnelService.Config cfg:configs) cfg.erase();
                        toast("Could not start the VPN."); render.run(); return;
                    }
                    render.run();
                });
            } catch(IOException | RuntimeException e) {
                for (TunnelService.Config cfg:configs) cfg.erase();
                String error=e instanceof LocalSocksSettings.CredentialError ? "Could not access a local SOCKS5 password."
                    : "Could not read one of the SSH key files.";
                ui.post(() -> { starting=false; if (!isDestroyed()) { toast(error); render.run(); } });
            } finally { for(String[] row:passwords) Arrays.fill(row,null); }
        },"ssh-multi-credentials").start();
    }

    private void begin(Saved s,VpnBridge.Scope scope) {
        if (TunnelService.busy || TunnelService.pending != null || TunnelService.pendingMulti != null || starting) return;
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
        showConnectionDialog(dialog);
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
                    s.p.jump == null ? null : new Tunnel.Login(s.p.jump,js,j),scope,scope==null ? null : localSocks.password(s.id));
                ui.post(() -> {
                    starting = false;
                    if (isDestroyed() || TunnelService.busy || TunnelService.pending != null || TunnelService.pendingMulti != null) { cfg.erase(); render.run(); return; }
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
                boolean proxy=e instanceof LocalSocksSettings.CredentialError;
                if (!proxy) TunnelService.trace.add(reading,"Android could not read the selected key file");
                String role = reading;
                ui.post(() -> {
                    starting = false;
                    if (!isDestroyed()) {
                        TunnelService.status = proxy ? "Could not access the local SOCKS5 password."
                            : role + " key file could not be read. Choose it again in Edit profile.";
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
        label(form,TunnelService.trace.hasEvents()
            ? "Review the most recent SSH connection stages. The log excludes credentials. Use Tools → Check server for a DNS and TCP reachability test."
            : "No connection events yet. Try Tools → Check server before connecting, or start a connection to collect its SSH log.").setTextColor(TEXT_MUTED);
        if (snapshot.contains("Host verification rejected or timed out"))
            label(form,"Host verification: compare the displayed fingerprint with your trusted server information. Do not approve a changed key without checking it.").setTextColor(ACCENT);
        if (snapshot.contains("Login was not accepted") || snapshot.contains("Private-key unlock failed"))
            label(form,"Authentication: check the SSH username, authentication method, and key or password for the failing hop. A reachable port does not mean login will succeed.").setTextColor(ACCENT);
        if (snapshot.contains("SSH connection did not complete") || snapshot.contains("negotiation failed"))
            label(form,"Connection: check the network, endpoint and SSH port. A jump profile also requires the destination to be reachable from the jump server.").setTextColor(ACCENT);
        if (snapshot.contains("Could not bind optional phone-local SOCKS5 port"))
            label(form,"Local SOCKS5: choose a different local port if another profile or process already uses it.").setTextColor(ACCENT);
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
    private void showConnectionDialog(AlertDialog dialog) {
        if (connectionDialog!=null) connectionDialog.dismiss();
        connectionDialog=dialog;
        dialog.setOnDismissListener(ignored -> {
            if (connectionDialog==dialog) connectionDialog=null;
        });
        dialog.show();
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
    @Override protected void onDestroy() { if (localSocksCredentials != null) localSocksCredentials.dismiss(); if (trustDialog != null) trustDialog.dismiss(); if (editorDialog != null) editorDialog.dismiss(); if (connectionDialog != null) connectionDialog.dismiss(); super.onDestroy(); }
}
