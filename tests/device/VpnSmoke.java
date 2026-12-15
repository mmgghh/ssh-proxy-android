package ir.mmgghh.sshproxy.test;

import android.app.*;
import android.content.*;
import android.net.*;
import android.os.Bundle;
import android.os.PowerManager;
import android.view.View;
import android.view.ViewGroup;
import android.widget.EditText;
import android.widget.ListView;
import android.widget.TextView;
import org.json.JSONArray;
import org.json.JSONObject;
import java.io.*;
import java.lang.reflect.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

public final class VpnSmoke extends Instrumentation {
    private static final String PKG="ir.mmgghh.sshproxy";
    private Bundle args;
    private Context app;
    private boolean direct;
    @Override public void onCreate(Bundle b) { args=b; start(); }
    @Override public void onStart() {
        Bundle result=new Bundle();
        try {
            app=getTargetContext();
            exercise();
            result.putString("stream",(direct ? "\nPASS" : "\nPARTIAL")+" Android VPN: all/include/exclude routing, IPv4/IPv6 TCP, DNS tunneled, UDP blocked, screen-off TCP, routes retained during SSH retry, traffic restored after reconnect. Direct baseline: " + direct + ".\n");
            finish(Activity.RESULT_OK,result);
        } catch(Throwable t) {
            String cause=t.toString();
            try { cause += " status="+field(type("TunnelService"),"status").get(null); } catch(Exception ignored) {}
            result.putString("stream","\nFAIL "+cause+"\n"+android.util.Log.getStackTraceString(t));
            finish(Activity.RESULT_CANCELED,result);
        }
    }
    private void state(String value) { Bundle b=new Bundle();b.putString("stream","\n"+value+"\n");sendStatus(1,b); }
    private Class<?> type(String suffix) throws Exception { return Class.forName(PKG+"."+suffix,true,app.getClassLoader()); }
    private Field field(Class<?> c,String n) throws Exception { Field f=c.getDeclaredField(n);f.setAccessible(true);return f; }
    private Object make(Class<?> c,Class<?>[] sig,Object... a) throws Exception {
        Constructor<?> m=c.getDeclaredConstructor(sig);m.setAccessible(true);return m.newInstance(a);
    }
    private int port(String key){return Integer.parseInt(args.getString(key));}
    private String http(String address,int millis) throws IOException {
        try(Socket s=new Socket()) {
            s.connect(new InetSocketAddress(InetAddress.getByName(address),port("web")),millis);
            s.setSoTimeout(millis);
            s.getOutputStream().write("GET / HTTP/1.1\r\nHost: fixture\r\nConnection: close\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
            ByteArrayOutputStream body=new ByteArrayOutputStream();
            byte[] buf=new byte[4096];
            for(int n;(n=s.getInputStream().read(buf))!=-1;) body.write(buf,0,n);
            return body.toString("UTF-8");
        }
    }
    private void control(boolean enable) throws IOException {
        try(Socket s=new Socket("127.0.0.1",port("cut"))) {
            s.setSoTimeout(5000);s.getOutputStream().write(enable?'+':'-');
            if(s.getInputStream().read()!='o') throw new IOException("Fixture control failed");
        }
    }
    private void dns() throws Exception {
        byte[] q={0x12,0x34,1,0,0,1,0,0,0,0,0,0,3,'v','p','n',4,'t','e','s','t',0,0,1,0,1};
        try(DatagramSocket s=new DatagramSocket()){
            s.setSoTimeout(12000);
            s.send(new DatagramPacket(q,q.length,InetAddress.getByName("1.1.1.1"),53));
            byte[] answer=new byte[1024];DatagramPacket packet=new DatagramPacket(answer,answer.length);
            s.receive(packet);
            if(packet.getLength()<30 || answer[0]!=0x12 || answer[1]!=0x34 || answer[7]!=1
                || !packet.getAddress().getHostAddress().equals("1.1.1.1")) throw new AssertionError("Invalid VPN DNS result");
        }
    }
    private boolean udp(int millis) throws Exception {
        try(DatagramSocket socket=new DatagramSocket()) {
            socket.setSoTimeout(millis);
            byte[] b={42}; socket.send(new DatagramPacket(b,b.length,InetAddress.getByName("10.0.2.2"),port("udp")));
            socket.receive(new DatagramPacket(new byte[8],8)); return true;
        } catch(SocketTimeoutException|PortUnreachableException e) {return false;}
    }
    private Intent intent() { return new Intent().setClassName(app,PKG+".TunnelService"); }
    private String status() throws Exception { return (String)field(type("TunnelService"),"status").get(null); }
    private boolean activeVpn() {
        ConnectivityManager cm=app.getSystemService(ConnectivityManager.class);
        NetworkCapabilities cap=cm.getNetworkCapabilities(cm.getActiveNetwork());
        return cap!=null && cap.hasTransport(NetworkCapabilities.TRANSPORT_VPN);
    }
    private void statusHas(String want) throws Exception {
        long end=System.currentTimeMillis()+25000;
        while(System.currentTimeMillis()<end) { if(status().contains(want))return; Thread.sleep(150); }
        throw new AssertionError("Expected "+want+", saw "+status());
    }
    private void launch(int mode, Collection<String> apps) throws Exception {
        Class<?> profile=type("Profile"), login=type("Tunnel$Login"), endpoint=type("Endpoint"), scope=type("VpnBridge$Scope");
        Method parse=profile.getDeclaredMethod("parse",String.class,String.class,String.class);parse.setAccessible(true);
        Object p=parse.invoke(null,"VPN test","ssh -J test@127.0.0.1:"+port("jump")+" test@dest.invalid:"+port("dest"),"1080");
        Object d=field(profile,"target").get(p), j=field(profile,"jump").get(p);
        Method key=endpoint.getDeclaredMethod("key");key.setAccessible(true);
        if(!app.getSharedPreferences("verified-hosts",0).edit().putString((String)key.invoke(d),args.getString("destPin"))
            .putString((String)key.invoke(j),args.getString("jumpPin")).commit())throw new AssertionError("pin write");
        Class<?>[] l={endpoint,String.class,byte[].class};
        Object cfg=make(type("TunnelService$Config"),new Class<?>[]{profile,login,login,scope},p,
            make(login,l,d,"loopback-only-test",null), make(login,l,j,"loopback-only-test",null),
            make(scope,new Class<?>[]{int.class,Collection.class},mode,apps));
        field(type("TunnelService"),"pending").set(null,cfg);
        app.startForegroundService(intent());
        statusHas("TCP VPN connected");
    }
    private void stopVpn() throws Exception {
        app.startService(intent().setAction(PKG + ".STOP"));
        long end=System.currentTimeMillis()+15000;
        Field bridge=field(type("TunnelService"),"busy");
        while(System.currentTimeMillis()<end) {
            if(!bridge.getBoolean(null) && !activeVpn()) { Thread.sleep(800);return; }
            Thread.sleep(100);
        }
        throw new AssertionError("VPN did not disconnect");
    }
    private String shell(String command) throws Exception {
        try (android.os.ParcelFileDescriptor fd=getUiAutomation().executeShellCommand(command);
             InputStream in=new FileInputStream(fd.getFileDescriptor())) {
            ByteArrayOutputStream text=new ByteArrayOutputStream();
            byte[] buf=new byte[2048];
            for(int n;(n=in.read(buf))!=-1;)text.write(buf,0,n);
            return text.toString("UTF-8");
        }
    }
    private boolean prepareNetwork() throws Exception {
        shell("settings put global captive_portal_mode 0");
        shell("svc wifi enable");
        state(shell("cmd wifi connect-network AndroidWifi open").trim());
        IOException last=null;
        for(int i=0;i<44;i++) {
            try { if(http("10.0.2.2",2500).endsWith("DIRECT") && udp(2500)) return true; }
            catch(IOException e) {last=e;}
            Thread.sleep(1500);
        }
        state(shell("cmd wifi status").trim());
        state(shell("ip -br addr").trim());
        state("No direct baseline available; continuing with VPN-only assertions: " + last);
        return false;
    }
    private View findByDescription(View root, String description) {
        if (description.contentEquals(root.getContentDescription()==null ? "" : root.getContentDescription()))
            return root;
        if (root instanceof ViewGroup) {
            ViewGroup group=(ViewGroup)root;
            for (int n=0;n<group.getChildCount();n++) {
                View found=findByDescription(group.getChildAt(n),description);
                if (found!=null) return found;
            }
        }
        return null;
    }
    private void clickProfile(Activity activity,String name) {
        boolean[] clicked={false};
        runOnMainSync(() -> {
            View node=findByDescription(activity.getWindow().getDecorView(),"Connect "+name);
            if (node!=null) clicked[0]=node.performClick();
        });
        if (!clicked[0]) throw new AssertionError("Profile action missing: "+name);
    }
    private AlertDialog dialog(Activity activity) throws Exception {
        AlertDialog[] shown={null};
        Field modal=field(activity.getClass(),"connectionDialog");
        runOnMainSync(() -> {
            try { shown[0]=(AlertDialog)modal.get(activity); }
            catch(IllegalAccessException e) { throw new IllegalStateException(e); }
        });
        if(shown[0]==null)throw new AssertionError("Expected a connection dialog");
        return shown[0];
    }
    private <T extends View> T findView(View root,Class<T> cls,String text) {
        if(cls.isInstance(root)) {
            if (text==null || root instanceof TextView && text.contentEquals(((TextView)root).getText())) return cls.cast(root);
        }
        if(root instanceof ViewGroup) {
            ViewGroup group=(ViewGroup)root;
            for(int n=0;n<group.getChildCount();n++) {
                T found=findView(group.getChildAt(n),cls,text);
                if(found!=null)return found;
            }
        }
        return null;
    }
    private <T extends View> T dialogView(AlertDialog modal, Class<T> cls, String text) {
        java.util.concurrent.atomic.AtomicReference<T> view=new java.util.concurrent.atomic.AtomicReference<>();
        runOnMainSync(() -> view.set(findView(modal.getWindow().getDecorView(),cls,text)));
        if(view.get()==null)throw new AssertionError("Expected dialog content: "+(text==null ? cls.getSimpleName() : text));
        return view.get();
    }
    private void searchApps(AlertDialog modal,String query) {
        EditText search=dialogView(modal,EditText.class,null);
        runOnMainSync(() -> search.setText(query));
    }
    private void selectAppRow(AlertDialog modal,String label) {
        ListView list=dialogView(modal,ListView.class,null);
        boolean[] selected={false};
        runOnMainSync(() -> {
            for(int n=0;n<list.getAdapter().getCount();n++) {
                if(!label.equals(list.getAdapter().getItem(n)))continue;
                selected[0]=list.performItemClick(null,n,list.getAdapter().getItemId(n));
                return;
            }
        });
        if(!selected[0])throw new AssertionError("App selection row was not clickable: "+label);
    }
    private void cancelDialog(AlertDialog modal) {
        runOnMainSync(() -> modal.getButton(AlertDialog.BUTTON_NEGATIVE).performClick());
        waitForIdleSync();
    }
    private Activity openDashboard() {
        Intent launch=new Intent(Intent.ACTION_MAIN).setClassName(app,PKG+".MainActivity")
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK|Intent.FLAG_ACTIVITY_CLEAR_TASK);
        Activity activity=startActivitySync(launch);
        waitForIdleSync();
        return activity;
    }
    private void verifyProfileUi() throws Exception {
        android.content.SharedPreferences profiles=app.getSharedPreferences("MainActivity",0);
        android.content.SharedPreferences routes=app.getSharedPreferences("vpn-scope",0);
        String old=profiles.getString("profiles",null), id=null;
        String oldName="Legacy routing fixture", newName="Renamed routing fixture";
        routes.edit().putStringSet("1:"+oldName,Collections.singleton(PKG)).commit();
        JSONObject first=new JSONObject().put("name",oldName).put("command","test@route-fixture.invalid:22").put("local","1080");
        try {
            profiles.edit().putString("profiles",new JSONArray().put(first).toString()).commit();
            Activity activity=openDashboard();
            JSONObject migrated=new JSONArray(profiles.getString("profiles","[]")).getJSONObject(0);
            id=migrated.getString("id");
            if (!routes.getStringSet("apps:"+id+":1",Collections.emptySet()).contains(PKG)
                || routes.contains("route:"+id)) throw new AssertionError("Legacy choices not migrated safely");
            clickProfile(activity,oldName);
            AlertDialog chooser=dialog(activity);
            String[] firstOption={null};
            runOnMainSync(() -> firstOption[0]=String.valueOf(chooser.getListView().getAdapter().getItem(0)));
            if (!"VPN: all apps".equals(firstOption[0])) throw new AssertionError("First connection skipped the routing chooser");
            cancelDialog(chooser);
            if (routes.contains("route:"+id)) throw new AssertionError("First-use cancellation changed routing");

            routes.edit().putInt("route:"+id,1).commit();
            migrated.put("name",newName);
            profiles.edit().putString("profiles",new JSONArray().put(migrated).toString()).commit();
            activity=openDashboard();
            Activity renamed=activity;
            boolean[] routeDisplayed={false};
            runOnMainSync(() -> routeDisplayed[0]=findView(renamed.getWindow().getDecorView(),TextView.class,"TCP VPN · 1 included app")!=null);
            if(!routeDisplayed[0])throw new AssertionError("Remembered mode is not visible on the renamed profile");
            clickProfile(activity,newName);
            AlertDialog credentials=dialog(activity);
            dialogView(credentials,TextView.class,"Destination SSH password");
            cancelDialog(credentials);

            routes.edit().putStringSet("apps:"+id+":1",Collections.singleton("invalid.sshproxy.missing.fixture")).commit();
            clickProfile(activity,newName);
            AlertDialog picker=dialog(activity);
            dialogView(picker,TextView.class,"Find an app");
            searchApps(picker,PKG);
            selectAppRow(picker,"SSH Proxy\n"+PKG);
            dialogView(picker,TextView.class,"1 app selected");
            searchApps(picker,"explicit-no-such-fixture-package");
            dialogView(picker,TextView.class,"1 app selected · no matches");
            searchApps(picker,PKG);
            dialogView(picker,TextView.class,"1 app selected");
            cancelDialog(picker);
            if (routes.getInt("route:"+id,-1)!=1) throw new AssertionError("Stale include mode silently widened");
            state("Profile UI: first-use route choice, remembered include through rename, search preserves selection, and missing apps never become VPN-all.");
        } finally {
            android.content.SharedPreferences.Editor restore=profiles.edit();
            if(old==null) restore.remove("profiles"); else restore.putString("profiles",old);
            restore.commit();
            android.content.SharedPreferences.Editor cleanup=routes.edit().remove("1:"+oldName);
            if(id!=null) cleanup.remove("route:"+id).remove("apps:"+id+":1");
            cleanup.commit();
        }
    }

    private void screenOffProbe() throws Exception {
        PowerManager power = app.getSystemService(PowerManager.class);
        shell("input keyevent KEYCODE_HOME");
        shell("input keyevent KEYCODE_SLEEP");
        try {
            long until = System.currentTimeMillis() + 10000;
            while (power.isInteractive() && System.currentTimeMillis() < until) Thread.sleep(100);
            if (power.isInteractive()) throw new AssertionError("Emulator screen did not go to sleep");
            if (!activeVpn() || !http("10.0.2.2",9000).endsWith("ROUTED")) {
                throw new AssertionError("TCP VPN stopped with the app backgrounded and screen off");
            }
            state("VPN traffic still routed with the app backgrounded and emulator screen off.");
        } finally {
            shell("input keyevent KEYCODE_WAKEUP");
            shell("wm dismiss-keyguard");
            shell("am start -W -n " + PKG + "/.MainActivity");
        }
    }
    private void exercise() throws Exception {
        if(VpnService.prepare(app)!=null) throw new AssertionError("Test VPN permission not set");
        verifyProfileUi();
        direct = prepareNetwork();
        try {
            launch(0,Collections.emptyList());state("All apps: checking traffic and resolver through both SSH hops.");
            if(!activeVpn() || !http("10.0.2.2",9000).endsWith("ROUTED")) throw new AssertionError("IPv4 not routed");

            if(!http("fd00::2",9000).endsWith("ROUTED")) throw new AssertionError("IPv6 not routed");
            dns();
            screenOffProbe();
            if(udp(2000))throw new AssertionError("Non-DNS UDP escaped");
            control(false);
            statusHas("Retrying");
            if(!activeVpn()) throw new AssertionError("VPN removed during retry");
            try { String data=http("10.0.2.2",2000); if(!data.isEmpty())throw new AssertionError("Traffic reached a server during retry: "+data); }
            catch(IOException expected) {}
            if(udp(1500)) throw new AssertionError("UDP fell back during retry");
            state("Real SSH drop: VPN stayed up and the probe could not reach the direct server.");
            control(true);
            statusHas("TCP VPN connected");
            if(!http("10.0.2.2",9000).endsWith("ROUTED"))throw new AssertionError("Proxy did not recover");
            stopVpn();
            state("Reconnect succeeded; testing Disconnect and app selections.");
            launch(1,Collections.singleton(PKG));
            if(!http("10.0.2.2",9000).endsWith("ROUTED"))throw new AssertionError("Included app not routed");
            stopVpn();
            launch(2,Collections.singleton(PKG));
            if(activeVpn())throw new AssertionError("Excluded app still has VPN as default");
            if(direct && (!http("10.0.2.2",9000).endsWith("DIRECT") || !udp(4000)))throw new AssertionError("Excluded app not direct");
        } catch (Exception | AssertionError failure) {
            try { control(true); stopVpn(); }
            catch (Exception | AssertionError cleanup) { failure.addSuppressed(cleanup); }
            throw failure;
        }
        control(true);
        stopVpn();
    }
}
