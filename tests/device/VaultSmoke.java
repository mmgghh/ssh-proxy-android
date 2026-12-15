package ir.mmgghh.sshproxy.test;

import android.app.*;
import android.content.*;
import android.net.Uri;
import android.os.Bundle;
import android.provider.MediaStore;
import android.util.Base64;
import java.io.*;
import java.lang.reflect.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;
import java.util.function.Consumer;

/** Uses the actual Android content resolver, AndroidKeyStore, and installed SSH engine. */
public final class VaultSmoke extends Instrumentation {
    private Bundle args;
    private static final String P = "ir.mmgghh.sshproxy.";
    @Override public void onCreate(Bundle b) { args=b; start(); }
    @Override public void onStart() {
        Bundle result=new Bundle();
        try {
            exercise();
            result.putString("stream","\nPASS Android: copied from Downloads, deleted original, reopened encrypted copy, authenticated through both SSH hops, fetched SOCKS payload, round-tripped secret-free profiles.\n");
            finish(Activity.RESULT_OK,result);
        } catch(Throwable t) {
            result.putString("stream","\nFAIL " + android.util.Log.getStackTraceString(t));
            finish(Activity.RESULT_CANCELED,result);
        }
    }
    private Class<?> type(String name) throws Exception { return Class.forName(P+name,true,getTargetContext().getClassLoader()); }
    private Object make(Class<?> c,Class<?>[] sig,Object... args) throws Exception {
        Constructor<?> m=c.getDeclaredConstructor(sig); m.setAccessible(true); return m.newInstance(args);
    }
    private Object call(Class<?> c,Object receiver,String name,Class<?>[] sig,Object... args) throws Exception {
        Method m=c.getDeclaredMethod(name,sig); m.setAccessible(true); return m.invoke(receiver,args);
    }
    private void state(String value) {
        Bundle data=new Bundle(); data.putString("stream","\n"+value+"\n"); sendStatus(1,data);
    }
    private void exercise() throws Exception {
        Context context=getTargetContext();
        ContentResolver resolver=context.getContentResolver();
        byte[] source=Base64.decode(args.getString("key"),Base64.DEFAULT);
        Class<?> storeClass=type("AndroidKeyVault");
        Object initial=make(storeClass,new Class<?>[]{Context.class},context);
        ContentValues info=new ContentValues();
        info.put(MediaStore.Downloads.DISPLAY_NAME,"ssh-proxy-fixture-"+UUID.randomUUID()+".key");
        info.put(MediaStore.Downloads.MIME_TYPE,"application/octet-stream");
        info.put(MediaStore.Downloads.RELATIVE_PATH,"Download/");
        Uri doc=resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI,info);
        if(doc==null) throw new IOException("Cannot create disposable Downloads document");
        String ref;
        try {
            try(OutputStream out=resolver.openOutputStream(doc,"w")) { out.write(source); }
            Object copied=call(storeClass,initial,"importKey",new Class<?>[]{Uri.class},doc);
            Field reference=copied.getClass().getDeclaredField("reference"); reference.setAccessible(true);
            Field encrypted=copied.getClass().getDeclaredField("requiresPassphrase"); encrypted.setAccessible(true);
            if(!encrypted.getBoolean(copied)) throw new AssertionError("Encrypted OpenSSH key was not identified");
            ref=(String)reference.get(copied);
            state("Android copied the disposable key from Downloads.");
        } finally {
            if(resolver.delete(doc,null,null)!=1) throw new IOException("Original was not deleted from Downloads");
        }
        try(InputStream ignored=resolver.openInputStream(doc)) { if(ignored!=null) throw new AssertionError("Original still opens"); }
        catch(FileNotFoundException expected) {}
        Object reopened=make(storeClass,new Class<?>[]{Context.class},context);
        byte[] saved=(byte[])call(storeClass,reopened,"read",new Class<?>[]{String.class},ref);
        try {
            if(!Arrays.equals(source,saved)) throw new AssertionError("Key bytes changed after deleting the original");
            state("AndroidKeyStore decrypted the private copy after deletion.");
            connect(saved);
            backup(ref);
        } finally {
            Arrays.fill(source,(byte)0); Arrays.fill(saved,(byte)0);
            call(storeClass,reopened,"delete",new Class<?>[]{String.class},ref);
        }
    }
    private void connect(byte[] key) throws Exception {
        Class<?> endpoint=type("Endpoint"), login=type("Tunnel$Login"), tunnel=type("Tunnel"), trust=type("Tunnel$Trust");
        Object j=make(endpoint,new Class<?>[]{String.class,String.class,int.class},"test","127.0.0.1",Integer.parseInt(args.getString("jump")));
        Object d=make(endpoint,new Class<?>[]{String.class,String.class,int.class},"test","destination.invalid",Integer.parseInt(args.getString("dest")));
        byte[] dk=key.clone(), jk=key.clone();
        Object jump=make(login,new Class<?>[]{endpoint,String.class,byte[].class},j,args.getString("keyPass"),jk);
        Object dest=make(login,new Class<?>[]{endpoint,String.class,byte[].class},d,args.getString("keyPass"),dk);
        Object handle=make(tunnel,new Class<?>[0]);
        Object approval=java.lang.reflect.Proxy.newProxyInstance(trust.getClassLoader(),new Class<?>[]{trust},(proxy,method,argv) ->
            argv[2].equals("Jump host".equals(argv[1]) ? args.getString("jumpPin") : args.getString("destPin")));
        BlockingQueue<Object> result=new ArrayBlockingQueue<>(1);
        Consumer<String> ready=msg -> result.offer(msg);
        Thread worker=new Thread(() -> {
            try { call(tunnel,handle,"run",new Class<?>[]{login,login,int.class,trust,Consumer.class},dest,jump,0,approval,ready); }
            catch(Throwable error) { result.offer(error); }
        });
        worker.setDaemon(true); worker.start();
        try {
            Object line=result.poll(90,TimeUnit.SECONDS);
            if(line instanceof Throwable) throw new IOException("SSH failed using copied Android key",(Throwable)line);
            if(!(line instanceof String)) throw new IOException("Timed out connecting with copied Android key");
            String status=(String)line;
            int local=Integer.parseInt(status.substring(status.lastIndexOf(':')+1));
            try(Socket client=new Socket("127.0.0.1",local)) {
                client.setSoTimeout(20000);
                DataInputStream in=new DataInputStream(client.getInputStream());
                OutputStream out=client.getOutputStream();
                out.write(new byte[]{5,1,0}); out.flush();
                if(in.readUnsignedShort()!=0x0500) throw new AssertionError("SOCKS greeting");
                byte[] host="localhost".getBytes(StandardCharsets.US_ASCII);
                int port=Integer.parseInt(args.getString("web"));
                out.write(new byte[]{5,1,0,3,(byte)host.length}); out.write(host);
                out.write(port >> 8); out.write(port & 255); out.flush();
                byte[] reply=new byte[10]; in.readFully(reply);
                if(reply[1]!=0) throw new AssertionError("SOCKS request failed");
                out.write("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".getBytes(StandardCharsets.US_ASCII)); out.flush();
                ByteArrayOutputStream body=new ByteArrayOutputStream();
                for(int b;(b=in.read())!=-1;) body.write(b);
                if(!body.toString("UTF-8").endsWith("TUNNELS")) throw new AssertionError("Unexpected response through SSH");
            }
        } finally {
            call(tunnel,handle,"close",new Class<?>[0]);
            worker.join(6000);
            Arrays.fill(jk,(byte)0); Arrays.fill(dk,(byte)0);
        }
    }
    private void backup(String vaultRef) throws Exception {
        Class<?> profile=type("Profile"), backup=type("ProfileBackup");
        Object p=call(profile,null,"parse",new Class<?>[]{String.class,String.class,String.class},
            "fixture","ssh -J test@gateway.example:20022 test@destination.example:50500","1081");
        byte[] json=(byte[])call(backup,null,"write",new Class<?>[]{List.class},Collections.singletonList(p));
        String text=new String(json,StandardCharsets.UTF_8);
        if(!text.contains("gateway.example") || !text.contains("1081") || text.contains(vaultRef) || text.contains(args.getString("keyPass")))
            throw new AssertionError("Unexpected export content");
        List<?> restored=(List<?>)call(backup,null,"read",new Class<?>[]{byte[].class},json);
        byte[] re=(byte[])call(backup,null,"write",new Class<?>[]{List.class},restored);
        if(!Arrays.equals(json,re)) throw new AssertionError("Export/import did not round-trip");
        List<?> merged=(List<?>)call(backup,null,"mergeNew",new Class<?>[]{List.class,List.class},Collections.singletonList(p),restored);
        if(!merged.isEmpty()) throw new AssertionError("Duplicate import unexpectedly inserted");
    }
}
