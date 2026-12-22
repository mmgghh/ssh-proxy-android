package ir.mmgghh.sshproxy.test;

import android.app.*;
import android.content.*;
import android.net.Uri;
import android.os.Bundle;
import android.os.SystemClock;
import android.view.accessibility.AccessibilityNodeInfo;
import java.io.*;
import java.lang.reflect.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.json.*;

/** Drives app dialogs; substitutes deterministic files for the system picker, not production serialization. */
public final class BackupDeviceSmoke extends Instrumentation {
    private static final String PKG="ir.mmgghh.sshproxy", RELAY="com.android.settings", MISSING="test.example.uninstalled";
    private static final String A="230002d1-1b9d-4c64-9999-000000000001",B="230002d1-1b9d-4c64-9999-000000000002",
        OLD_A="230002d1-1b9d-4c64-9999-000000000003",OLD_B="230002d1-1b9d-4c64-9999-000000000004";
    private Context app;
    private SharedPreferences routes, socks;
    private UiAutomation ui;
    private volatile File document;
    private volatile String expectedAction;
    private final AtomicInteger pickerHits=new AtomicInteger();
    private Object settings;
    @Override public void onCreate(Bundle args) { start(); }

    @Override public void onStart() {
        Bundle result=new Bundle();
        try {
            check(android.os.Build.HARDWARE.contains("ranchu") || android.os.Build.HARDWARE.contains("goldfish"),
                "backup tests must run only on a dedicated emulator");
            app=getTargetContext();
            routes=app.getSharedPreferences("vpn-scope",0);
            socks=app.getSharedPreferences("vpn-local-socks",0);
            ui=getUiAutomation();
            addMonitor(new ActivityMonitor() {
                @Override public ActivityResult onStartActivity(Intent request) {
                    if (!Intent.ACTION_CREATE_DOCUMENT.equals(request.getAction())
                        && !Intent.ACTION_OPEN_DOCUMENT.equals(request.getAction())) return null;
                    File chosen=document;
                    if (!request.getAction().equals(expectedAction) || chosen==null
                        || !request.hasCategory(Intent.CATEGORY_OPENABLE)) {
                        pickerHits.set(-1);
                        return new ActivityResult(Activity.RESULT_CANCELED,null);
                    }
                    pickerHits.incrementAndGet();
                    return new ActivityResult(Activity.RESULT_OK,new Intent().setData(Uri.fromFile(chosen)));
                }
            });
            exercise();
            result.putString("stream","\nPASS backup device: dialogs, v1/v2 choices, duplicate/rename, fail-closed routing and fresh SOCKS credentials\n");
            finish(Activity.RESULT_OK,result);
        } catch(Throwable t) {
            result.putString("stream","\nFAIL backup device: "+android.util.Log.getStackTraceString(t)+"\n");
            finish(Activity.RESULT_CANCELED,result);
        }
    }

    private void exercise() throws Exception {
        putProfiles(profile(A,"Office relay","demo@office.example",1085),profile(B,"Travel","demo@travel.example",1086));
        check(routes.edit().clear().putInt("route:"+A,1).putInt("route:"+B,2)
            .putStringSet("apps:"+A+":1",set(MISSING)).putStringSet("apps:"+A+":2",set(RELAY))
            .putStringSet("apps:"+B+":1",set(MISSING,RELAY)).putStringSet("apps:"+B+":2",set(MISSING,RELAY))
            .putStringSet("dashboard-selected-profiles",set(A)).putBoolean("direct-enabled",true)
            .putStringSet("direct-apps",set(RELAY)).commit(),"seed export choices");
        check(socks.edit().clear().commit(),"seed local SOCKS preferences");
        enableSocks(A);
        String originalCredential=password(A);
        String originalReference=socks.getString(A+":secret","");
        check(originalCredential!=null && originalCredential.length()>20 && !originalReference.isEmpty(),"fixture credential unavailable");
        File basic=new File(app.getCacheDir(),"backup-fixture-basic.json");
        File rich=new File(app.getCacheDir(),"backup-fixture-optional.json");
        File v1=new File(app.getCacheDir(),"backup-fixture-v1.json");
        Activity screen=launch();
        export(basic,false);
        export(rich,true);
        String encoded=read(rich);
        check(!encoded.contains(originalCredential) && !encoded.contains(originalReference),"local credential leaked to JSON");
        check(encoded.contains(MISSING) && encoded.contains(RELAY),"optional app selections were not exported");
        check(!read(basic).contains(MISSING) && !read(basic).contains(RELAY),"default export leaked optional app preferences");
        JSONObject basicJson=new JSONObject(read(basic)), richJson=new JSONObject(encoded);
        JSONObject basicFirst=basicJson.getJSONArray("profiles").getJSONObject(0);
        JSONObject richFirst=richJson.getJSONArray("profiles").getJSONObject(0);
        check(basicJson.getInt("version")==2 && !basicJson.has("direct"),"connection-only backup contained Direct");
        check(!basicFirst.has("localPort") && !basicFirst.has("vpnLocalSocks") && !basicFirst.has("routing"),
            "connection-only backup contained optional routing or SOCKS5 configuration");
        check(richFirst.getInt("localPort")==1085 && richFirst.getBoolean("vpnLocalSocks"),"optional local port/config was absent");

        // One different connection with the same name, one exact connection match.
        onMain(screen::finish);
        putProfiles(profile(OLD_A,"Office relay","demo@other.example",1090),profile(OLD_B,"Travel","demo@travel.example",1091));
        check(routes.edit().clear().putInt("route:"+OLD_B,3).commit(),"clear receiving device routing");
        check(socks.edit().clear().commit(),"clear receiving device local SOCKS");
        screen=launch();
        try (FileOutputStream stream=new FileOutputStream(v1)) {
            stream.write(("{\"format\":\"ssh-proxy-profiles\",\"version\":1,\"profiles\":["
                +"{\"name\":\"Legacy\",\"connection\":\"demo@legacy.example\",\"localPort\":1088}]}").getBytes(StandardCharsets.UTF_8));
        }
        beginImport(v1);
        eventually(() -> hasProfile("Legacy"),"legacy profile was not imported");
        check(routes.getInt("route:"+profileId("Legacy"),-1)==-1,"legacy import gained routing");

        beginImport(rich);
        awaitText("Restore app routing and profile selection",false);
        initiallyOff("Restore app routing and profile selection");
        initiallyOff("Restore Direct apps (bypass SSH)");
        initiallyOff("Restore local SOCKS5 ports and add-ons");
        initiallyOff("Update settings on matching profiles");
        click("Restore app routing and profile selection");
        click("Restore local SOCKS5 ports and add-ons");
        click("Import");
        eventually(() -> hasProfile("Office relay (2)") && routes.getStringSet("dashboard-selected-profiles",
            Collections.emptySet()).size()==1,"renamed profile and choices were not imported");
        String renamed=profileId("Office relay (2)");
        check(!renamed.equals(A) && !renamed.equals(OLD_A),"import did not allocate a new identity");
        check(routes.getInt("route:"+renamed,-1)==1,"missing-package include was widened or dropped");
        check(routes.getStringSet("apps:"+renamed+":1",Collections.emptySet()).equals(set(MISSING)),"include package set changed");
        check(routes.getStringSet("apps:"+renamed+":2",Collections.emptySet()).equals(set(RELAY)),"exclude package set changed");
        check(routes.getStringSet("dashboard-selected-profiles",Collections.emptySet()).equals(set(renamed)),"selected profile mapping changed");
        check(routes.getInt("route:"+OLD_B,-1)==3 && !routes.contains("apps:"+OLD_B+":2"),"matching profile overwritten without consent");
        check(profileCount()==4,"existing or duplicate profile count incorrect");
        check(!routes.getBoolean("direct-enabled",false) && !routes.contains("direct-apps"),"Direct restored without explicit consent");
        check(profileRow("Office relay (2)").getString("local").equals("1085"),"local SOCKS port not restored");
        check(profileRow("Travel").getString("local").equals("1091"),"matching profile port overwritten without consent");
        check(profileRow("Office relay (2)").optString("destKey").isEmpty() && profileRow("Office relay (2)").optString("jumpKey").isEmpty(),
            "private SSH key references were imported");
        check(socks.getBoolean(renamed+":enabled",false),"local SOCKS switch not restored");
        check(!socks.getString(renamed+":secret","").equals(originalReference) && password(renamed)!=null && !originalCredential.equals(password(renamed)),
            "imported profile reused old local SOCKS credentials");

        beginImport(rich);
        awaitText("Restore Direct apps (bypass SSH)",false);
        click("Restore app routing and profile selection");
        click("Restore Direct apps (bypass SSH)");
        click("Update settings on matching profiles");
        click("Import");
        eventually(() -> routes.getBoolean("direct-enabled",false)
            && routes.getStringSet("direct-apps",Collections.emptySet()).equals(set(RELAY))
            && routes.getInt("route:"+OLD_B,-1)==2, "explicit Direct and matching updates did not apply");
        check(routes.getStringSet("apps:"+OLD_B+":2",Collections.emptySet()).equals(set(MISSING,RELAY)),"matching profile exclude choices changed");
        check(profileCount()==4,"repeat version 2 import created duplicates");
        onMain(screen::finish);
    }

    private void export(File path,boolean extras) throws Exception {
        document=path; expectedAction=Intent.ACTION_CREATE_DOCUMENT;
        int previous=pickerHits.get();
        openMenu("Export profiles");
        initiallyOff("App routing and profile selection");
        initiallyOff("Direct apps (bypass SSH)");
        initiallyOff("Local SOCKS5 ports and add-ons");
        if (extras) {
            click("App routing and profile selection");
            click("Direct apps (bypass SSH)");
            click("Local SOCKS5 ports and add-ons");
        }
        click("Choose location");
        awaitText("Profiles exported",false);
        check(pickerHits.get()==previous+1 && path.isFile(),"export picker did not write the chosen document");
        click("Done");
    }
    private void beginImport(File path) throws Exception {
        document=path; expectedAction=Intent.ACTION_OPEN_DOCUMENT;
        int previous=pickerHits.get();
        openMenu("Import profiles");
        eventually(() -> pickerHits.get()==previous+1,"export/import did not use expected picker intent");
    }

    private void enableSocks(String id) throws Exception {
        ClassLoader loader=app.getClassLoader();
        Class<?> vaultType=loader.loadClass(PKG+".AndroidKeyVault");
        Constructor<?> vault=vaultType.getDeclaredConstructor(Context.class); vault.setAccessible(true);
        Class<?> settingType=loader.loadClass(PKG+".LocalSocksSettings");
        Constructor<?> construct=settingType.getDeclaredConstructor(Context.class,vaultType); construct.setAccessible(true);
        settings=construct.newInstance(app,vault.newInstance(app));
        Method method=settingType.getDeclaredMethod("setEnabled",String.class,boolean.class); method.setAccessible(true);
        method.invoke(settings,id,true);
    }
    private String password(String id) throws Exception {
        Method method=settings.getClass().getDeclaredMethod("password",String.class); method.setAccessible(true);
        return (String)method.invoke(settings,id);
    }

    private Activity launch() {
        Activity activity=startActivitySync(new Intent(Intent.ACTION_MAIN).setClassName(PKG,PKG+".MainActivity")
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        waitForIdleSync();
        return activity;
    }
    private void onMain(Runnable r) {
        AtomicReference<Throwable> fail=new AtomicReference<>();
        runOnMainSync(() -> { try { r.run(); } catch(Throwable t) { fail.set(t); } });
        if(fail.get()!=null)throw new AssertionError(fail.get());
        waitForIdleSync();
    }
    private static JSONObject profile(String id,String name,String command,int local) throws JSONException {
        return new JSONObject().put("id",id).put("name",name).put("command",command).put("local",String.valueOf(local));
    }
    private void putProfiles(JSONObject... rows) {
        JSONArray array=new JSONArray();
        for(JSONObject row:rows) array.put(row);
        check(app.getSharedPreferences("MainActivity",0).edit().putString("profiles",array.toString()).commit(),"could not seed profiles");
    }
    private JSONArray profiles() throws JSONException {
        return new JSONArray(app.getSharedPreferences("MainActivity",0).getString("profiles","[]"));
    }
    private int profileCount() throws JSONException { return profiles().length(); }
    private String profileId(String name) throws JSONException { return profileRow(name).getString("id"); }
    private boolean hasProfile(String name) throws JSONException { return findProfile(name)!=null; }
    private JSONObject profileRow(String name) throws JSONException {
        JSONObject row=findProfile(name);
        if(row==null)throw new AssertionError("Missing profile: "+name);
        return row;
    }
    private JSONObject findProfile(String name) throws JSONException {
        JSONArray rows=profiles();
        for(int i=0;i<rows.length();i++) {
            JSONObject profile=rows.getJSONObject(i);
            if(name.equals(profile.getString("name"))) return profile;
        }
        return null;
    }
    private void openMenu(String action) throws Exception { click("Tools"); click(action); }
    private void initiallyOff(String name) throws Exception {
        awaitText(name,false);
        AccessibilityNodeInfo node=node(name,false);
        check(node!=null && node.isCheckable() && !node.isChecked(),"not unchecked by default: "+name);
    }
    private void click(String name) throws Exception {
        awaitText(name,false);
        AccessibilityNodeInfo n=node(name,false);
        // PopupMenu exposes the title as a non-clickable child of its clickable row.
        for (AccessibilityNodeInfo candidate=n; candidate!=null; candidate=candidate.getParent()) {
            if (candidate.isEnabled() && candidate.isClickable()
                && candidate.performAction(AccessibilityNodeInfo.ACTION_CLICK)) return;
        }
        // Some framework popup rows do not expose ACTION_CLICK. Tap the actual
        // visible label bounds, exactly as a user would; subsequent assertions
        // still require the dialog and its settings to appear.
        if (n!=null && n.isVisibleToUser() && n.isEnabled()) {
            android.graphics.Rect rect=new android.graphics.Rect();
            n.getBoundsInScreen(rect);
            if (!rect.isEmpty()) {
                long now=SystemClock.uptimeMillis();
                android.view.MotionEvent down=android.view.MotionEvent.obtain(now,now,
                    android.view.MotionEvent.ACTION_DOWN,rect.centerX(),rect.centerY(),0);
                android.view.MotionEvent up=android.view.MotionEvent.obtain(now,now+1,
                    android.view.MotionEvent.ACTION_UP,rect.centerX(),rect.centerY(),0);
                down.setSource(android.view.InputDevice.SOURCE_TOUCHSCREEN);
                up.setSource(android.view.InputDevice.SOURCE_TOUCHSCREEN);
                try {
                    if (ui.injectInputEvent(down,true) && ui.injectInputEvent(up,true)) return;
                } finally { down.recycle(); up.recycle(); }
            }
        }
        throw new AssertionError("not clickable: "+name);
    }
    private void awaitText(String name,boolean desc) throws Exception {
        eventually(() -> node(name,desc)!=null,"not visible: "+name);
    }
    private AccessibilityNodeInfo node(String match,boolean desc) {
        return find(ui.getRootInActiveWindow(),match,desc);
    }
    private AccessibilityNodeInfo find(AccessibilityNodeInfo root,String match,boolean desc) {
        if(root==null)return null;
        if(match.equalsIgnoreCase(String.valueOf(desc ? root.getContentDescription() : root.getText())))return root;
        for(int i=0;i<root.getChildCount();i++) {
            AccessibilityNodeInfo hit=find(root.getChild(i),match,desc);
            if(hit!=null)return hit;
        }
        return null;
    }
    private interface Probe { boolean test() throws Exception; }
    private static void eventually(Probe probe,String message) throws Exception {
        long end=SystemClock.uptimeMillis()+12000;
        while(SystemClock.uptimeMillis()<end) { if(probe.test()) return; SystemClock.sleep(120); }
        throw new AssertionError(message);
    }
    private static Set<String> set(String... values) { return new HashSet<>(Arrays.asList(values)); }
    private static String read(File file) throws IOException {
        ByteArrayOutputStream data=new ByteArrayOutputStream();
        try (InputStream in=new FileInputStream(file)) {
            byte[] buf=new byte[4096];
            for(int count;(count=in.read(buf))!=-1;)data.write(buf,0,count);
        }
        return new String(data.toByteArray(),StandardCharsets.UTF_8);
    }
    private static void check(boolean ok,String message) { if(!ok)throw new AssertionError(message); }
}
