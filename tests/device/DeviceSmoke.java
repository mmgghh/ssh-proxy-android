package ir.mmgghh.sshproxy.test;
import android.app.*;
import android.content.*;
import android.os.*;
import android.view.accessibility.AccessibilityNodeInfo;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;

public final class DeviceSmoke extends Instrumentation {
    private Bundle args;
    @Override public void onCreate(Bundle b) { args=b; start(); }
    @Override public void onStart() {
        Bundle result=new Bundle();
        try {
            go();
            result.putString("stream","\nPASS Android profile creation, ProxyJump login and approvals, SOCKS5 traffic, recovery, disconnect, saved profile reload.\n");
            finish(Activity.RESULT_OK,result);
        } catch(Throwable t) {
            result.putString("stream","\nFAIL " + android.util.Log.getStackTraceString(t));
            finish(Activity.RESULT_CANCELED,result);
        }
    }
    private AccessibilityNodeInfo find(AccessibilityNodeInfo root,String value,boolean description,boolean partial) {
        if(root==null) return null;
        CharSequence actual=description ? root.getContentDescription() : root.getText();
        if(actual!=null && (partial ? actual.toString().contains(value) : actual.toString().equalsIgnoreCase(value))) return root;
        for(int i=0;i<root.getChildCount();i++){
            AccessibilityNodeInfo r=find(root.getChild(i),value,description,partial);
            if(r!=null) return r;
        }
        return null;
    }
    private AccessibilityNodeInfo waitNode(String s,boolean desc,boolean partial,int timeout) {
        long end=SystemClock.elapsedRealtime()+timeout;
        do {
            AccessibilityNodeInfo r=find(getUiAutomation().getRootInActiveWindow(),s,desc,partial);
            if(r!=null) return r;
            SystemClock.sleep(150);
        } while(SystemClock.elapsedRealtime()<end);
        AccessibilityNodeInfo root=getUiAutomation().getRootInActiveWindow();
        StringBuilder visible=new StringBuilder(); inspect(root,visible,0);
        throw new AssertionError("Android control not found: "+s+" | window: "+visible);
    }
    private void inspect(AccessibilityNodeInfo root,StringBuilder b,int level){
        if(root==null || level>8 || b.length()>2000) return;
        b.append(root.getPackageName()).append(':').append(root.getClassName()).append(' ');
        if(!root.isPassword()) b.append(root.getText()).append(' ').append(root.getContentDescription()).append("; ");
        for(int i=0;i<root.getChildCount();i++) inspect(root.getChild(i),b,level+1);
    }
    private void click(String s) {
        AccessibilityNodeInfo node=waitNode(s,false,false,20000);
        for(AccessibilityNodeInfo n=node;n!=null;n=n.getParent()){
            if(n.performAction(AccessibilityNodeInfo.ACTION_CLICK)) return;
        }
        throw new AssertionError("Cannot click "+s);
    }
    private void set(String s,String value) {
        AccessibilityNodeInfo node=waitNode(s,true,false,15000);
        Bundle val=new Bundle(); val.putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE,value);
        if(!node.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT,val)) throw new AssertionError("Cannot enter "+s);
    }
    private void create(String name,String cmd) {
        click("Add profile"); set("Profile name",name); set("SSH connection",cmd); click("Save");
    }
    private Activity launch() {
        Intent i=new Intent(Intent.ACTION_MAIN).setClassName("ir.mmgghh.sshproxy","ir.mmgghh.sshproxy.MainActivity")
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        return startActivitySync(i);
    }
    private void go() throws Exception {
        Activity a=launch();
        final boolean[] loaded={false};
        runOnMainSync(() -> loaded[0]=containsText(a.getWindow().getDecorView(),"Add profile"));
        if(!loaded[0]) throw new AssertionError("Main activity did not display Add profile");
        Bundle progress=new Bundle(); progress.putString("stream","\nAndroid main activity rendered Add profile\n"); sendStatus(1,progress);
        String dest=args.getString("dest"), jump=args.getString("jump");
        create("Jump Test","ssh -J test@127.0.0.1:"+jump+" -D 1080 test@destination.invalid:"+dest);
        create("Another profile","test@another.invalid");
        click("Jump Test");
        set("Destination SSH password","loopback-only-test"); set("Jump host SSH password","loopback-only-test");
        click("Connect");
        waitNode(args.getString("jumpPin"),false,false,25000); click("Trust and connect");
        waitNode(args.getString("destPin"),false,false,25000); click("Trust and connect");
        waitNode("SOCKS5 active",false,true,25000);
        payload();
        try(Socket s=new Socket("127.0.0.1",Integer.parseInt(args.getString("cut")))){
            s.getOutputStream().write(1); s.getOutputStream().flush();
        }
        waitNode("Retrying Jump Test",false,true,35000);
        waitNode("SOCKS5 active",false,true,35000);
        payload();
        click("Disconnect");
        waitNode("Disconnected",false,false,15000);
        runOnMainSync(a::finish);
        launch();
        waitNode("Jump Test",false,false,15000);
        waitNode("Another profile",false,false,15000);
    }
    private boolean containsText(android.view.View v,String text) {
        if(v instanceof android.widget.TextView && ((android.widget.TextView)v).getText().toString().equalsIgnoreCase(text)) return true;
        if(v instanceof android.view.ViewGroup) {
            android.view.ViewGroup g=(android.view.ViewGroup)v;
            for(int i=0;i<g.getChildCount();i++) if(containsText(g.getChildAt(i),text)) return true;
        }
        return false;
    }
    private void payload() throws Exception {
        try(Socket s=new Socket("127.0.0.1",1080)) {
            s.setSoTimeout(10000);
            DataInputStream in=new DataInputStream(s.getInputStream());
            OutputStream out=s.getOutputStream();
            out.write(new byte[]{5,1,0}); out.flush();
            if(in.readUnsignedShort()!=0x0500) throw new AssertionError("SOCKS greeting");
            byte[] domain="localhost".getBytes(StandardCharsets.US_ASCII);
            int port=Integer.parseInt(args.getString("web"));
            out.write(new byte[]{5,1,0,3,(byte)domain.length}); out.write(domain);
            out.write(port >> 8); out.write(port & 255); out.flush();
            byte[] reply=new byte[10]; in.readFully(reply);
            if(reply[1]!=0) throw new AssertionError("SOCKS CONNECT status: "+reply[1]);
            out.write("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".getBytes(StandardCharsets.US_ASCII)); out.flush();
            ByteArrayOutputStream body=new ByteArrayOutputStream();
            int b;
            while((b=in.read())!=-1) body.write(b);
            if(!body.toString("UTF-8").endsWith("TUNNELS")) throw new AssertionError("SOCKS payload: "+body.toString("UTF-8"));
        }
    }
}
