package ir.mmgghh.sshproxy.test;

import android.app.*;
import android.content.*;
import android.net.VpnService;
import android.os.*;
import android.view.View;
import android.view.ViewGroup;
import android.view.accessibility.AccessibilityNodeInfo;
import android.widget.Button;
import java.lang.reflect.*;
import java.util.*;
import java.util.concurrent.*;

/** Disposable-emulator service driver; a separate instrumentation UID runs the SOCKS probes. */
public final class LocalProxyServiceSmoke extends Instrumentation {
    private static final String PKG="ir.mmgghh.sshproxy";
    private static final String PROBE=PKG+".proxyprobe";
    private static final String DONE=PKG+".test.PREFERENCES_PROXY_DONE";
    private Bundle args;
    @Override public void onCreate(Bundle b) { args=b; start(); }
    @Override public void onStart() {
        Bundle result=new Bundle();
        try { exercise(); result.putString("stream","\nPASS optional SOCKS Android service and Disconnect\n"); finish(Activity.RESULT_OK,result); }
        catch(Throwable e) { result.putString("stream","\nFAIL optional SOCKS Android service: "+e+"\n"); finish(Activity.RESULT_CANCELED,result); }
    }
    private void exercise() throws Exception {
        Context app=getTargetContext();
        Activity activity=startActivitySync(new Intent(Intent.ACTION_MAIN).setClassName(PKG,PKG+".MainActivity")
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        Intent consent=VpnService.prepare(activity);
        if (consent!=null) {
            runOnMainSync(() -> activity.startActivity(consent));
            android.accessibilityservice.AccessibilityServiceInfo info=getUiAutomation().getServiceInfo();
            info.flags|=android.accessibilityservice.AccessibilityServiceInfo.FLAG_REPORT_VIEW_IDS;
            getUiAutomation().setServiceInfo(info);
            long end=SystemClock.elapsedRealtime()+45000;
            while(VpnService.prepare(activity)!=null && SystemClock.elapsedRealtime()<end) {
                try {
                    AccessibilityNodeInfo root=getUiAutomation().getRootInActiveWindow();
                    if (root!=null && "com.android.vpndialogs".contentEquals(String.valueOf(root.getPackageName()))) {
                        List<AccessibilityNodeInfo> buttons=root.findAccessibilityNodeInfosByViewId("android:id/button1");
                        if(buttons.isEmpty()) buttons=root.findAccessibilityNodeInfosByText("OK");
                        for(AccessibilityNodeInfo button:buttons)
                            if (button.isClickable()) button.performAction(AccessibilityNodeInfo.ACTION_CLICK);
                    }
                } catch(RuntimeException ignored) {}
                SystemClock.sleep(300);
            }
            if (VpnService.prepare(activity)!=null) throw new AssertionError("Android VPN consent was not granted");
        }
        ClassLoader loader=app.getClassLoader();
        Class<?> profile=loader.loadClass(PKG+".Profile"), endpoint=loader.loadClass(PKG+".Endpoint"),
            login=loader.loadClass(PKG+".Tunnel$Login"), scope=loader.loadClass(PKG+".VpnBridge$Scope"),
            config=loader.loadClass(PKG+".TunnelService$Config"), service=loader.loadClass(PKG+".TunnelService");
        Method parse=profile.getDeclaredMethod("parse",String.class,String.class,String.class); parse.setAccessible(true);
        Field target=profile.getDeclaredField("target"); target.setAccessible(true);
        Constructor<?> loginCtor=login.getDeclaredConstructor(endpoint,String.class,byte[].class); loginCtor.setAccessible(true);
        Constructor<?> scopeCtor=scope.getDeclaredConstructor(int.class,Collection.class); scopeCtor.setAccessible(true);
        Constructor<?> configCtor=config.getDeclaredConstructor(profile,login,login,scope,String.class); configCtor.setAccessible(true);
        List<Object> profiles=new ArrayList<>();
        for(int n=0;n<2;n++) {
            String ssh=args.getString("ssh"+n), port=args.getString("port"+n);
            Object p=parse.invoke(null,"VPN fixture "+n,"test@127.0.0.1:"+ssh,port);
            Object sshLogin=loginCtor.newInstance(target.get(p),"loopback-only-test",null);
            Object excluded=scopeCtor.newInstance(2,Collections.singleton(PROBE));
            check(app.getSharedPreferences("verified-hosts",0).edit().putString("[127.0.0.1]:"+ssh,args.getString("pin")).commit(),
                "Could not seed the disposable fixture host key");
            profiles.add(configCtor.newInstance(p,sshLogin,null,excluded,args.getString("password"+n)));
        }
        CountDownLatch probesDone=new CountDownLatch(1);
        BroadcastReceiver notice=new BroadcastReceiver() {
            @Override public void onReceive(Context c,Intent i) { probesDone.countDown(); }
        };
        app.registerReceiver(notice,new IntentFilter(DONE),Context.RECEIVER_EXPORTED);
        try {
            Field pending=service.getDeclaredField("pendingMulti"); pending.setAccessible(true); pending.set(null,profiles);
            runOnMainSync(() -> activity.startForegroundService(new Intent(activity,service)));
            Field status=service.getDeclaredField("status"); status.setAccessible(true);
            await(status,"SOCKS5 127.0.0.1:"+args.getString("port0"),"SOCKS5 127.0.0.1:"+args.getString("port1"));
            Bundle ready=new Bundle(); ready.putString("stream","\nREADY excluded-app SOCKS probes\n"); sendStatus(1,ready);
            check(probesDone.await(60,TimeUnit.SECONDS),"No distinct-UID probe completion");
            runOnMainSync(() -> {
                Button stop=findButton(activity.getWindow().getDecorView(),"Disconnect");
                check(stop!=null && stop.isEnabled(),"Disconnect was not available"); stop.performClick();
            });
            await(status,"Disconnected","Disconnected");
        } finally { app.unregisterReceiver(notice); }
    }
    private static void await(Field f,String a,String b) throws Exception {
        long end=SystemClock.elapsedRealtime()+38000;
        while(SystemClock.elapsedRealtime()<end) {
            String s=(String) f.get(null);
            if(s.contains(a) && s.contains(b)) return;
            SystemClock.sleep(300);
        }
        throw new AssertionError("Expected fixture status, got "+f.get(null));
    }
    private static Button findButton(View v,String label) {
        if(v instanceof Button && label.contentEquals(((Button)v).getText())) return (Button)v;
        if(v instanceof ViewGroup) {
            ViewGroup group=(ViewGroup)v;
            for(int i=0;i<group.getChildCount();i++) {
                Button found=findButton(group.getChildAt(i),label);
                if(found!=null) return found;
            }
        }
        return null;
    }
    private static void check(boolean ok,String msg) { if(!ok) throw new AssertionError(msg); }
}
