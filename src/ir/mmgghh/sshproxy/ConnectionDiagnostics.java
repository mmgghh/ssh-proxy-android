package ir.mmgghh.sshproxy;

import android.app.Activity;
import android.app.AlertDialog;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

/** On-demand, local-only connection preflight. Does not read profile secrets or alter the VPN. */
final class ConnectionDiagnostics {
    private static final int INK=0xff20322f, MUTED=0xff4b615c, TEAL=0xff105c50;
    private static final int CANVAS=0xfff8f6ef, CARD=0xfff0f3ed, BORDER=0xffcbd9d0;

    static void show(Activity activity,Profile profile) {
        new ConnectionDiagnostics(activity,profile).show();
    }

    private final Activity activity;
    private final Profile profile;
    private final Reachability.Cancellation cancel=new Reachability.Cancellation();
    private AlertDialog dialog;
    private TextView jumpStatus, targetStatus, runStatus;
    private boolean running;

    private ConnectionDiagnostics(Activity activity,Profile profile) {
        this.activity=activity;
        this.profile=profile;
    }

    private void show() {
        LinearLayout body=new LinearLayout(activity);
        body.setOrientation(LinearLayout.VERTICAL);
        body.setPadding(dp(20),dp(10),dp(20),dp(12));
        body.setBackgroundColor(CANVAS);
        TextView help=text("Check DNS and the TCP port from this device. These checks do not log in, send SSH data or change the VPN.",14,MUTED);
        body.addView(help);
        if(profile.jump!=null) {
            jumpStatus=endpoint(body,"Jump host",profile.jump);
            targetStatus=endpoint(body,"Destination · direct check",profile.target);
            body.addView(text("Both endpoints are checked directly from this device. The destination check does not use the jump host, so the destination may still be reachable through it even if this check fails.",14,MUTED));
        } else {
            targetStatus=endpoint(body,"Destination",profile.target);
        }
        body.addView(text("Checks use the system network route available to SSH Proxy. Android may route another app differently.",14,MUTED));
        runStatus=text("",14,TEAL);
        runStatus.setPadding(0,dp(9),0,0);
        runStatus.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        body.addView(runStatus);
        ScrollView scroll=new ScrollView(activity);
        scroll.setFillViewport(false);
        scroll.addView(body);
        scroll.addOnAttachStateChangeListener(new View.OnAttachStateChangeListener() {
            @Override public void onViewAttachedToWindow(View view) { }
            @Override public void onViewDetachedFromWindow(View view) { cancel.cancel(); }
        });

        dialog=new AlertDialog.Builder(activity,android.R.style.Theme_Material_Light_Dialog_Alert)
            .setTitle("Check connection")
            .setView(scroll)
            .setNegativeButton("Close",(d,w) -> cancel.cancel())
            .setPositiveButton("Run checks",null)
            .create();
        dialog.setOnDismissListener(d -> cancel.cancel());
        dialog.setOnShowListener(d -> {
            Button run=dialog.getButton(AlertDialog.BUTTON_POSITIVE);
            Button close=dialog.getButton(AlertDialog.BUTTON_NEGATIVE);
            run.setTextColor(TEAL);
            run.setMinHeight(dp(48));
            close.setTextColor(TEAL);
            close.setMinHeight(dp(48));
            run.setOnClickListener(v -> start());
        });
        dialog.show();
    }

    private TextView endpoint(LinearLayout body,String role,Endpoint endpoint) {
        LinearLayout card=new LinearLayout(activity);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(12),dp(11),dp(12),dp(11));
        GradientDrawable shape=new GradientDrawable();
        shape.setColor(CARD);
        shape.setCornerRadius(dp(12));
        shape.setStroke(dp(1),BORDER);
        card.setBackground(shape);
        LinearLayout.LayoutParams params=new LinearLayout.LayoutParams(-1,-2);
        params.topMargin=dp(12);
        params.bottomMargin=dp(9);
        body.addView(card,params);

        TextView title=text(role,15,INK);
        title.setTypeface(Typeface.DEFAULT,Typeface.BOLD);
        title.setAccessibilityHeading(true);
        card.addView(title);
        // Deliberately omit the SSH username, complete command and credential fields.
        String host=endpoint.host.contains(":") ? "["+endpoint.host+"]" : endpoint.host;
        TextView address=text(host+":"+endpoint.port,14,MUTED);
        address.setTextDirection(View.TEXT_DIRECTION_LTR);
        card.addView(address);
        TextView status=text("Not checked",14,INK);
        status.setPadding(0,dp(6),0,0);
        status.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        card.addView(status);
        return status;
    }

    private void start() {
        if(running) return;
        running=true;
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setVisibility(View.GONE);
        dialog.getButton(AlertDialog.BUTTON_NEGATIVE).setText("Cancel");
        runStatus.setText("Checking selected endpoints…");
        if(jumpStatus!=null) jumpStatus.setText("Checking DNS and TCP…");
        else targetStatus.setText("Checking DNS and TCP…");

        Thread worker=new Thread(() -> {
            if(profile.jump!=null) {
                Reachability.Result jump=Reachability.probe(profile.jump,cancel);
                onUi(() -> {
                    jumpStatus.setText(summary(jump));
                    targetStatus.setText("Checking DNS and TCP…");
                });
            }
            if(cancel.cancelled()) return;
            Reachability.Result target=Reachability.probe(profile.target,cancel);
            onUi(() -> {
                targetStatus.setText(summary(target));
                runStatus.setText("Checks complete. An open port does not verify SSH login or the host key.");
                dialog.getButton(AlertDialog.BUTTON_NEGATIVE).setText("Close");
                running=false;
                Button run=dialog.getButton(AlertDialog.BUTTON_POSITIVE);
                run.setText("Run again");
                run.setVisibility(View.VISIBLE);
            });
        },"ssh-connection-diagnostic");
        worker.setDaemon(true);
        worker.start();
    }

    private void onUi(Runnable update) {
        activity.runOnUiThread(() -> {
            if(!cancel.cancelled() && dialog.isShowing() && !activity.isFinishing() && !activity.isDestroyed())
                update.run();
        });
    }

    private static String summary(Reachability.Result result) {
        switch(result.dns) {
            case NOT_FOUND: return "DNS: address not found.\nTCP: not checked.";
            case TIMED_OUT: return "DNS: lookup timed out.\nTCP: not checked.";
            case BUSY: return "DNS: another lookup is still running. Close and try again.\nTCP: not checked.";
            case ERROR: return "DNS: lookup failed on the current system route.\nTCP: not checked.";
            case CANCELLED: return "Check cancelled.";
            default: break;
        }
        switch(result.tcp) {
            case OPEN: return "DNS: address ready.\nTCP: port is reachable.";
            case REFUSED: return "DNS: address ready.\nTCP: connection refused or unreachable.";
            case TIMED_OUT: return "DNS: address ready.\nTCP: connection timed out.";
            case NO_ROUTE: return "DNS: address ready.\nTCP: no network route to this endpoint.";
            case CANCELLED: return "Check cancelled.";
            default: return "DNS: address ready.\nTCP: could not connect using the current system route.";
        }
    }

    private TextView text(String value,int sp,int color) {
        TextView view=new TextView(activity);
        view.setText(value);
        view.setTextSize(sp);
        view.setTextColor(color);
        view.setLineSpacing(dp(2),1f);
        return view;
    }
    private int dp(int value) { return Math.round(value*activity.getResources().getDisplayMetrics().density); }
}
