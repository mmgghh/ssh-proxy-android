package ir.mmgghh.sshproxy.test;

import android.app.*;
import android.content.*;
import android.graphics.Bitmap;
import android.os.Bundle;
import android.view.View;
import android.view.ViewGroup;
import android.view.accessibility.AccessibilityNodeInfo;
import android.widget.*;
import java.io.*;
import java.net.*;
import org.json.*;

/** Test user-visible entry points on a disposable emulator with fictional profiles only. */
public final class RedesignSmoke extends Instrumentation {
    private static final String PKG="ir.mmgghh.sshproxy";
    private UiAutomation automation;
    @Override public void onCreate(Bundle args) { start(); }
    @Override public void onStart() {
        Bundle result=new Bundle();
        try (ServerSocket listener=new ServerSocket(0,4,InetAddress.getByName("127.0.0.1"))) {
            check(android.os.Build.HARDWARE.contains("ranchu") || android.os.Build.HARDWARE.contains("goldfish"),
                "run only on a disposable Android emulator");
            Context app=getTargetContext();
            JSONArray profiles=new JSONArray();
            profiles.put(new JSONObject().put("name","Demo workspace").put("command",
                "ssh -J demo@jump.example.com:2222 demo@server.example.com:22").put("local","1080"));
            profiles.put(new JSONObject().put("name","Local test").put("command",
                "test@127.0.0.1:"+listener.getLocalPort()).put("local","1081"));
            check(app.getSharedPreferences("MainActivity",0).edit().putString("profiles",profiles.toString()).commit(),"could not seed test settings");
            app.getSharedPreferences("vpn-scope",0).edit().clear().putBoolean("direct-enabled",true)
                .putStringSet("direct-apps",java.util.Collections.singleton("com.android.settings")).commit();
            automation=getUiAutomation();
            Activity screen=startActivitySync(new Intent(Intent.ACTION_MAIN).setClassName(PKG,PKG+".MainActivity").addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
            idle();
            runOnMainSync(() -> {
                View root=screen.getWindow().getDecorView();
                find(root,CheckBox.class,"Select Demo workspace",false).performClick();
                find(root,CheckBox.class,"Select Local test",false).performClick();
            });
            idle();
            capture(app,"help_dashboard");
            runOnMainSync(() -> find(screen.getWindow().getDecorView(),Button.class,"Edit Demo workspace",true).performClick());
            idle();
            AlertDialog editor=editor(screen);
            runOnMainSync(() -> find(editor.getWindow().getDecorView(),Button.class,"Build a connection",false).performClick());
            idle();
            check(visible("Build a connection"),"guided editor did not open");
            check(visible("demo"),"guided editor did not restore existing username");
            capture(app,"help_profile");
            click("Use connection");
            idle();
            check(editor.isShowing(),"guided apply closed the profile editor");
            runOnMainSync(() -> {
                View root=editor.getWindow().getDecorView();
                check(find(root,EditText.class,"ssh -J demo@jump.example.com:2222 demo@server.example.com",false)!=null,"raw command was not preserved");
                editor.getButton(AlertDialog.BUTTON_NEGATIVE).performClick();
            });
            idle();
            runOnMainSync(() -> find(screen.getWindow().getDecorView(),Button.class,"Edit Local test",true).performClick());
            idle();
            AlertDialog local=editor(screen);
            runOnMainSync(() -> find(local.getWindow().getDecorView(),Button.class,"Check server",false).performClick());
            idle();
            check(visible("Check connection"),"server check not visible");
            click("Run checks");
            for(int i=0;i<30 && !visible("TCP: port is reachable.");i++) Thread.sleep(500);
            check(visible("TCP: port is reachable."),"local TCP reachability not reported");
            idle();
            capture(app,"help_diagnostics");
            click("Close");
            idle();
            runOnMainSync(() -> local.getButton(AlertDialog.BUTTON_NEGATIVE).performClick());
            idle();
            runOnMainSync(() -> find(screen.getWindow().getDecorView(),Button.class,"Help",false).performClick());
            idle();
            check(visible("Help"),"help screen not visible");
            check(visible("Set up a profile"),"help content not visible");
            click("Close");
            idle();
            runOnMainSync(screen::finish);
            result.putString("stream","\nPASS redesign dashboard, structured profile roundtrip, local TCP diagnostics, help\n");
            finish(Activity.RESULT_OK,result);
        } catch(Throwable ex) {
            result.putString("stream","\nFAIL redesign: "+ex+"\n");
            finish(Activity.RESULT_CANCELED,result);
        }
    }
    private AlertDialog editor(Activity a) {
        try {
            java.lang.reflect.Field field=a.getClass().getDeclaredField("editorDialog");
            field.setAccessible(true);
            return (AlertDialog)field.get(a);
        }catch(Exception e){throw new AssertionError(e);}
    }
    private void idle() throws Exception { waitForIdleSync(); Thread.sleep(450); }
    private boolean visible(String value) {
        AccessibilityNodeInfo root=automation.getRootInActiveWindow();
        return root!=null && !root.findAccessibilityNodeInfosByText(value).isEmpty();
    }
    private void click(String value) {
        AccessibilityNodeInfo root=automation.getRootInActiveWindow();
        if(root!=null) for(AccessibilityNodeInfo node:root.findAccessibilityNodeInfosByText(value))
            if(value.equalsIgnoreCase(String.valueOf(node.getText())) && node.performAction(AccessibilityNodeInfo.ACTION_CLICK))return;
        throw new AssertionError("not clickable: "+value);
    }
    private void capture(Context app,String name) throws Exception {
        File dir=app.getExternalFilesDir(null); check(dir!=null,"missing screenshot directory");
        Bitmap bitmap=automation.takeScreenshot(); check(bitmap!=null,"screenshot failed");
        try(FileOutputStream file=new FileOutputStream(new File(dir,name+".png"))){
            check(bitmap.compress(Bitmap.CompressFormat.PNG,100,file),"could not encode screenshot");
        } finally { bitmap.recycle(); }
    }
    private static <T extends View> T find(View node,Class<T> cls,String text,boolean desc) {
        if(cls.isInstance(node) && (text==null || text.contentEquals(desc ? String.valueOf(node.getContentDescription())
            : node instanceof TextView ? ((TextView)node).getText() : "")))return cls.cast(node);
        if(node instanceof ViewGroup){
            ViewGroup group=(ViewGroup)node;
            for(int i=0;i<group.getChildCount();i++){
                T match=find(group.getChildAt(i),cls,text,desc);
                if(match!=null)return match;
            }
        }
        return null;
    }
    private static void check(boolean ok,String message){if(!ok)throw new AssertionError(message);}
}
