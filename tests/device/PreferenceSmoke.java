package ir.mmgghh.sshproxy.test;

import android.app.*;
import android.content.*;
import android.content.pm.*;
import android.os.Bundle;
import android.view.View;
import android.view.ViewGroup;
import android.widget.*;
import java.util.*;
import java.util.concurrent.atomic.AtomicReference;
import org.json.*;

public final class PreferenceSmoke extends Instrumentation {
    private static final String PKG="ir.mmgghh.sshproxy";
    private static final String[] IDS={
        "61559ea2-5550-4bfc-a0be-16cbf8889991",
        "61559ea2-5550-4bfc-a0be-16cbf8889992",
        "61559ea2-5550-4bfc-a0be-16cbf8889993",
        "61559ea2-5550-4bfc-a0be-16cbf8889994"};
    private String phase;
    @Override public void onCreate(Bundle args) { phase=args.getString("phase","select"); start(); }
    @Override public void onStart() {
        Bundle result=new Bundle();
        try {
            Context app=getTargetContext();
            Set<String> expected=new TreeSet<>(Arrays.asList(IDS).subList(0,3));
            if ("select".equals(phase)) seed(app);
            else if ("restore".equals(phase)) {
                Set<String> actual=readSelection(app);
                check(expected.equals(actual),"Stored IDs after restart: expected "+expected+"; got "+actual);
            } else throw new AssertionError("Unexpected preference test phase "+phase);
            Activity screen=startActivitySync(new Intent(Intent.ACTION_MAIN)
                .setClassName(PKG,PKG+".MainActivity").addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
            waitForIdleSync();
            onMainChecked(() -> {
                View root=screen.getWindow().getDecorView();
                for(int n=0;n<IDS.length;n++) {
                    CheckBox box=find(root,CheckBox.class,"Select Preference profile "+(n+1),false);
                    check(box!=null,"missing profile "+n);
                    if ("select".equals(phase) && n<3) box.performClick();
                    boolean expectedChecked=n<3;
                    boolean actualChecked=box.isChecked();
                    check(actualChecked==expectedChecked,"Profile "+(n+1)+" ("+IDS[n]+") checkbox: expected "
                        +expectedChecked+"; got "+actualChecked);
                }
                check(find(root,Button.class,"Start selected profiles",false).isEnabled(),"manual Start disabled");
                check(!find(root,Button.class,"Disconnect",false).isEnabled(),"VPN started without user action");
            });
            Set<String> actual=readSelection(app);
            check(expected.equals(actual),"Stored IDs after "+phase+" UI: expected "+expected+"; got "+actual);
            if ("restore".equals(phase)) checkPickers(app,screen);
            onMainChecked(screen::finish);
            waitForIdleSync();
            result.putString("stream","\nPASS preferences "+phase+"\n");
            finish(Activity.RESULT_OK,result);
        } catch(Throwable e) {
            result.putString("stream","\nFAIL preferences "+phase+": "+e+"\n"+android.util.Log.getStackTraceString(e));
            finish(Activity.RESULT_CANCELED,result);
        }
    }

    private static Set<String> readSelection(Context app) {
        return new TreeSet<>(app.getSharedPreferences("vpn-scope",0)
            .getStringSet("dashboard-selected-profiles",Collections.emptySet()));
    }

    private void onMainChecked(Runnable action) throws Throwable {
        // Android otherwise lets a UI-thread assertion kill the application
        // before onStart has a chance to report which expectation failed.
        AtomicReference<Throwable> failure=new AtomicReference<>();
        runOnMainSync(() -> {
            try { action.run(); }
            catch (Throwable t) { failure.set(t); }
        });
        if (failure.get()!=null) throw failure.get();
    }

    private void seed(Context app) throws JSONException {
        JSONArray profiles=new JSONArray();
        for(int n=0;n<IDS.length;n++) profiles.put(new JSONObject().put("id",IDS[n])
            .put("name","Preference profile "+(n+1)).put("command","test@fixture.invalid:22").put("local","1080"));
        check(app.getSharedPreferences("MainActivity",0).edit().putString("profiles",profiles.toString()).commit(),"could not seed profiles");
        check(app.getSharedPreferences("vpn-scope",0).edit().remove("dashboard-selected-profiles").commit(),"could not clear selection");
    }

    private void checkPickers(Context app,Activity a) throws Throwable {
        Intent launcher=new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER);
        TreeMap<String,String> labels=new TreeMap<>();
        PackageManager pm=app.getPackageManager();
        for(ResolveInfo ri:pm.queryIntentActivities(launcher,0)) {
            String pkg=ri.activityInfo.packageName;
            if(!PKG.equals(pkg)) labels.put(pkg,ri.loadLabel(pm).toString());
        }
        List<String> sorted=new ArrayList<>(labels.keySet());
        sorted.sort((x,y) -> { int c=labels.get(x).compareToIgnoreCase(labels.get(y)); return c!=0 ? c : x.compareTo(y); });
        check(sorted.size()>1,"need two launchable apps");
        String first=sorted.get(0), checked=sorted.get(sorted.size()-1);
        SharedPreferences routes=app.getSharedPreferences("vpn-scope",0);
        Set<String> only=Collections.singleton(checked);
        check(routes.edit().putStringSet("apps:"+IDS[0]+":1",only).putStringSet("apps:"+IDS[0]+":2",only)
            .putStringSet("direct-apps",only).commit(),"could not seed app rules");
        for (int mode:new int[]{1,2,3}) {
            onMainChecked(() -> {
                View root=a.getWindow().getDecorView();
                if (mode==3) find(root,Button.class,"Choose Direct apps",false).performClick();
                else {
                    find(root,Button.class,"Configure routing for Preference profile 1",true).performClick();
                    ListView options=dialog(a).getListView();
                    options.performItemClick(null,mode,options.getAdapter().getItemId(mode));
                }
                AlertDialog picker=dialog(a);
                View decor=picker.getWindow().getDecorView();
                ListView rows=find(decor,ListView.class,null,false);
                EditText search=find(decor,EditText.class,null,false);
                check(rows!=null && search!=null,"picker missing controls");
                String firstRow=labels.get(first)+"\n"+first, checkedRow=labels.get(checked)+"\n"+checked;
                check(checkedRow.equals(rows.getAdapter().getItem(0)) && rows.isItemChecked(0),"saved app not pinned");
                search.setText(first);
                int pos=row(rows,firstRow);
                check(pos>=0 && !rows.isItemChecked(pos),"search changed selection");
                search.setText("");
                check(checkedRow.equals(rows.getAdapter().getItem(0)) && rows.isItemChecked(0),"clearing search lost selection");
                pos=row(rows,firstRow);
                rows.performItemClick(null,pos,rows.getAdapter().getItemId(pos));
                check(firstRow.equals(rows.getAdapter().getItem(0)) && rows.isItemChecked(0),"checking row did not move it to the top");
                rows.performItemClick(null,0,rows.getAdapter().getItemId(0));
                check(checkedRow.equals(rows.getAdapter().getItem(0)) && rows.isItemChecked(0),"unchecking row did not restore order");
                picker.dismiss();
            });
            waitForIdleSync();
        }
    }
    private static AlertDialog dialog(Activity a) {
        try {
            java.lang.reflect.Field field=a.getClass().getDeclaredField("connectionDialog");
            field.setAccessible(true);
            return (AlertDialog) field.get(a);
        } catch(ReflectiveOperationException e) { throw new AssertionError(e); }
    }
    private static int row(ListView list,String text) {
        for(int i=0;i<list.getAdapter().getCount();i++) if(text.equals(list.getAdapter().getItem(i))) return i;
        return -1;
    }
    private static <T extends View> T find(View node,Class<T> cls,String text,boolean desc) {
        if(cls.isInstance(node) && (text==null || text.contentEquals(desc ? String.valueOf(node.getContentDescription())
            : node instanceof TextView ? ((TextView)node).getText() : ""))) return cls.cast(node);
        if(node instanceof ViewGroup) {
            ViewGroup group=(ViewGroup)node;
            for(int i=0;i<group.getChildCount();i++) {
                T match=find(group.getChildAt(i),cls,text,desc);
                if(match!=null) return match;
            }
        }
        return null;
    }
    private static void check(boolean ok,String message) { if(!ok) throw new AssertionError(message); }
}
