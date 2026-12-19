package ir.mmgghh.sshproxy;

import android.app.Service;
import android.content.Intent;
import android.os.*;
import hev.htproxy.TProxyService;
import java.io.IOException;

/** HEV has process-wide native state, so each worker has its own process. */
public class BridgeWorker extends Service {
    private ParcelFileDescriptor fd;
    private final Messenger inbound=new Messenger(new Handler(Looper.getMainLooper(),this::receive));
    public static final class Second extends BridgeWorker {}
    public static final class Third extends BridgeWorker {}
    public static final class Fourth extends BridgeWorker {}

    @Override public IBinder onBind(Intent intent) { return inbound.getBinder(); }
    private boolean receive(Message msg) {
        if (msg.what!=1 || msg.replyTo==null || msg.sendingUid!=android.os.Process.myUid()) return false;
        int result=0;
        try {
            Bundle data=msg.getData();
            data.setClassLoader(ParcelFileDescriptor.class.getClassLoader());
            ParcelFileDescriptor incoming=data.getParcelable("fd");
            if (incoming!=null) {
                if (fd==null) {
                    fd=incoming;
                    if (TProxyService.TProxyStartService(data.getString("config"),fd.getFd())) result=1;
                    else closeBridge();
                } else incoming.close();
            }
        } catch (IOException | RuntimeException | LinkageError e) { closeBridge(); }
        try { msg.replyTo.send(Message.obtain(null,result)); }
        catch (RemoteException e) { closeBridge(); }
        return true;
    }
    private void closeBridge() {
        if (fd==null) return;
        try { TProxyService.TProxyStopService(); }
        catch (RuntimeException | LinkageError ignored) {}
        finally { try { fd.close(); } catch(IOException ignored) {} fd=null; }
    }
    @Override public boolean onUnbind(Intent intent) { closeBridge(); return false; }
    @Override public void onDestroy() { closeBridge(); super.onDestroy(); }
}
