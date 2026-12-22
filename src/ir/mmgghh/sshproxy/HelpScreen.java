package ir.mmgghh.sshproxy;

import android.app.Activity;
import android.app.Dialog;
import android.content.res.Configuration;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.view.Gravity;
import android.view.View;
import android.view.Window;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

/** Local, offline guide. It does not read or display the user's profile data. */
final class HelpScreen {
    private final Activity host;
    private final int canvas, surface, ink, muted, accent;

    private HelpScreen(Activity host) {
        this.host = host;
        boolean night = (host.getResources().getConfiguration().uiMode & Configuration.UI_MODE_NIGHT_MASK)
                == Configuration.UI_MODE_NIGHT_YES;
        canvas = night ? 0xff142421 : 0xfff8f6ef;
        surface = night ? 0xff213630 : 0xffffffff;
        ink = night ? 0xffecf4ed : 0xff182f2a;
        muted = night ? 0xffc7d7cc : 0xff4b625b;
        accent = night ? 0xffa6e2d0 : 0xff176253;
    }

    static void show(Activity host) {
        if (!host.isFinishing() && !host.isDestroyed()) new HelpScreen(host).open();
    }

    private void open() {
        Dialog dialog = new Dialog(host);
        dialog.requestWindowFeature(Window.FEATURE_NO_TITLE);
        LinearLayout shell = column();
        shell.setBackgroundColor(canvas);
        LinearLayout toolbar = column();
        toolbar.setPadding(dp(20),dp(10),dp(20),dp(8));
        toolbar.setBackgroundColor(surface);
        LinearLayout row = new LinearLayout(host);
        row.setGravity(Gravity.CENTER_VERTICAL);
        TextView title = text("Help",24,ink);
        title.setTypeface(Typeface.DEFAULT,Typeface.BOLD);
        title.setAccessibilityHeading(true);
        row.addView(title,new LinearLayout.LayoutParams(0,-2,1));
        Button close = new Button(host);
        close.setText("Close");
        close.setMinHeight(dp(48));
        close.setMinWidth(dp(64));
        close.setTextColor(accent);
        close.setOnClickListener(v -> dialog.dismiss());
        row.addView(close,new LinearLayout.LayoutParams(-2,-2));
        toolbar.addView(row,new LinearLayout.LayoutParams(-1,-2));
        shell.addView(toolbar,new LinearLayout.LayoutParams(-1,-2));

        ScrollView scroll = new ScrollView(host);
        scroll.setFillViewport(true);
        LinearLayout body = column();
        body.setPadding(dp(20),dp(16),dp(20),dp(24));
        scroll.addView(body,new ScrollView.LayoutParams(-1,-2));
        shell.addView(scroll,new LinearLayout.LayoutParams(-1,0,1));

        paragraph(body,"Set up a profile, choose which apps use SSH, and find out why a connection stopped.",17,muted);
        LinearLayout setup = section(body,"1. Set up a profile");
        paragraph(setup,"Choose Add profile, name it, then tap Build a connection to enter the server details; the SSH command is also editable. Use actual hostnames or IP addresses, not aliases from a desktop SSH config.",16,ink);
        code(setup,"user@server.example.com");
        paragraph(setup,"If the destination is reached through a jump server, sign in to each hop with its own password or private key.",16,ink);
        code(setup,"ssh -J user@jump.example.com:2222 -p 50500 user@server.example.com");
        paragraph(setup,"The SSH port defaults to 22. Specify the destination port with -p or :port. -D sets the local SOCKS listener port, not the SSH port. One jump host is supported; remote commands, ProxyCommand and arbitrary SSH options are not.",16,ink);
        figure(setup,"help_profile","Example profile with a destination and one SSH jump server.");

        LinearLayout routing = section(body,"2. Decide which apps use SSH");
        paragraph(routing,"In VPN mode, Direct apps use the normal connection, even if they match a profile. For other apps, the first active profile that matches in the displayed order wins. If no profile matches, the app’s traffic is blocked while this VPN is running.",16,ink);
        paragraph(routing,"All apps matches everything not set to Direct. Only selected apps matches your Include list. Exclude selected apps skips those apps for that profile only; a later profile can still match them. Check the profiles you want and start them together on Android 10 or later.",16,ink);
        paragraph(routing,"During an SSH retry, apps assigned to that profile do not switch to another profile or the normal connection. This is not Android Always-on lockdown. Disconnecting, stopping the app, or losing VPN permission may restore normal routing.",16,ink);
        figure(routing,"help_dashboard","Example dashboard with Direct first and the first SSH profile marked Priority 1 of 2.");

        LinearLayout trust = section(body,"3. Verify both SSH hosts");
        paragraph(trust,"Compare each new SHA256 fingerprint in the app with a trusted source, such as the server console or your administrator. The jump and destination are checked separately. Do not approve a changed fingerprint until you have verified the rotation. Forget the saved host keys only after that check.",16,ink);

        LinearLayout diagnosis = section(body,"4. Diagnose a connection");
        paragraph(diagnosis,"Before connecting, use Check server to test DNS and TCP reachability to the configured endpoint(s) directly. With a jump host, both addresses are tested directly from this device. A failing destination check can still work through the jump host. A successful check does not verify the host key, log in, or test forwarding.",16,ink);
        paragraph(diagnosis,"Open Tools → Diagnostics after attempting a connection. See whether the jump or destination failed and whether the app reached host verification or login. If SSH connects but VPN browsing fails, check whether the SSH destination allows TCP forwarding and can reach the network and DNS resolvers you need.",16,ink);
        paragraph(diagnosis,"Diagnostic logs describe this client’s stages; they do not prove why the server rejected login or whether a particular app’s UDP traffic could work. Review the log before sharing it. Never send private keys, passwords, or passphrases.",16,ink);
        figure(diagnosis,"help_diagnostics","Example server check in progress. DNS and TCP checks do not sign in to the server.");

        LinearLayout socks = section(body,"SOCKS5 and DNS");
        paragraph(socks,"VPN carries TCP and ordinary DNS, not general UDP. Local SOCKS5 only does not change Android routes. The optional VPN SOCKS5 listener binds to 127.0.0.1 and requires the profile’s generated login. It needs a unique local port per simultaneously active profile and is not exposed on the LAN.",16,ink);

        LinearLayout backup = section(body,"Profiles, backups, and private keys");
        paragraph(backup,"Tools → Export profiles saves profile names and SSH connections. You can also include app routing and checked profiles, Direct apps, or local SOCKS5 ports and add-on settings. Keep the file private: it can contain server names, usernames, and app package names.",16,ink);
        paragraph(backup,"Disconnect before importing. Restoring each optional category, including Direct apps that bypass SSH, requires a separate choice. Existing profiles with the same name and SSH connection are updated only if you opt in. Import never starts a connection.",16,ink);
        paragraph(backup,"Backups do not contain keys, key references, passwords, passphrases, host approvals, or SOCKS5 credentials. Keep a separate encrypted key backup before uninstalling or clearing app data.",16,ink);

        dialog.setContentView(shell);
        dialog.show();
        Window window = dialog.getWindow();
        if (window != null) {
            window.setBackgroundDrawableResource(android.R.color.transparent);
            window.setLayout(WindowManager.LayoutParams.MATCH_PARENT,WindowManager.LayoutParams.MATCH_PARENT);
        }
    }

    private LinearLayout section(LinearLayout body,String heading) {
        LinearLayout card = column();
        card.setBackground(rounded(surface));
        card.setPadding(dp(16),dp(12),dp(16),dp(14));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1,-2);
        lp.topMargin = dp(14);
        body.addView(card,lp);
        TextView header = text(heading,20,accent);
        header.setTypeface(Typeface.DEFAULT,Typeface.BOLD);
        header.setAccessibilityHeading(true);
        card.addView(header,new LinearLayout.LayoutParams(-1,-2));
        return card;
    }

    private void code(LinearLayout card,String command) {
        TextView snippet = paragraph(card,command,15,ink);
        snippet.setTypeface(Typeface.MONOSPACE);
        snippet.setTextIsSelectable(true);
        snippet.setBackground(rounded(canvas));
        snippet.setPadding(dp(9),dp(8),dp(9),dp(8));
    }

    private void figure(LinearLayout card,String name,String caption) {
        int resource = host.getResources().getIdentifier(name,"drawable",host.getPackageName());
        if (resource == 0) return; // the steps above stand alone on builds without images
        ImageView image = new ImageView(host);
        image.setImageResource(resource);
        image.setAdjustViewBounds(true);
        image.setMaxHeight(dp(620));
        image.setScaleType(ImageView.ScaleType.FIT_CENTER);
        image.setContentDescription(caption+" Tap to enlarge.");
        image.setFocusable(true);
        image.setOnClickListener(v -> {
            Dialog enlarged=new Dialog(host);
            enlarged.requestWindowFeature(Window.FEATURE_NO_TITLE);
            LinearLayout frame=column();
            frame.setBackgroundColor(canvas);
            Button done=new Button(host);
            done.setText("Close screenshot");
            done.setMinHeight(dp(48));
            done.setOnClickListener(close -> enlarged.dismiss());
            frame.addView(done,new LinearLayout.LayoutParams(-1,-2));
            ImageView full=new ImageView(host);
            full.setImageResource(resource);
            full.setContentDescription(caption);
            full.setScaleType(ImageView.ScaleType.FIT_CENTER);
            frame.addView(full,new LinearLayout.LayoutParams(-1,0,1));
            enlarged.setContentView(frame);
            enlarged.show();
            if(enlarged.getWindow()!=null) enlarged.getWindow().setLayout(-1,-1);
        });
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(-1,-2);
        p.topMargin = dp(12);
        card.addView(image,p);
        TextView note = paragraph(card,caption,14,muted);
        note.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
    }

    private TextView paragraph(LinearLayout parent,String value,int size,int color) {
        TextView view = text(value,size,color);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1,-2);
        lp.topMargin = dp(8);
        parent.addView(view,lp);
        return view;
    }

    private TextView text(String value,int sp,int color) {
        TextView view = new TextView(host);
        view.setText(value);
        view.setTextSize(sp);
        view.setTextColor(color);
        view.setLineSpacing(dp(2),1);
        return view;
    }

    private LinearLayout column() {
        LinearLayout layout = new LinearLayout(host);
        layout.setOrientation(LinearLayout.VERTICAL);
        return layout;
    }

    private GradientDrawable rounded(int fill) {
        GradientDrawable shape = new GradientDrawable();
        shape.setColor(fill);
        shape.setCornerRadius(dp(16));
        return shape;
    }

    private int dp(int value) {
        return Math.round(value * host.getResources().getDisplayMetrics().density);
    }
}
