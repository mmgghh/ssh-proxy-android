package ir.mmgghh.sshproxy;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.res.ColorStateList;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.InsetDrawable;
import android.text.InputType;
import android.view.View;
import android.view.WindowManager;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

/** Optional guided sheet; the parent editor owns the profile name, authentication, and save. */
final class GuidedProfileEditor {
    private static final int PAPER=0xfffaf7ef, INK=0xff182925, SUBTLE=0xff4a615b, TEAL=0xff00695e, ERROR=0xff9a3029;
    interface Callback { void apply(String canonicalCommand,String localPort); }
    private GuidedProfileEditor() {}

    static void show(Activity activity,String command,String localPort,Callback callback) {
        Profile parsed=null;
        if (!command.trim().isEmpty()) {
            try { parsed=GuidedProfileValues.read(command,localPort); }
            catch (IllegalArgumentException ignored) { /* Keep raw input untouched until explicit Apply. */ }
        }
        final Profile initial=parsed;
        final Endpoint target=initial==null ? null : initial.target;
        final Endpoint gateway=initial==null ? null : initial.jump;
        LinearLayout form=new LinearLayout(activity);
        form.setOrientation(LinearLayout.VERTICAL);
        form.setPadding(dp(activity,20),dp(activity,16),dp(activity,20),dp(activity,8));
        form.setBackgroundColor(PAPER);
        ScrollView scroll=new ScrollView(activity);
        scroll.addView(form);
        text(form,"Build a connection",23,INK,true);
        text(form,"Enter the server details. You can still edit the SSH command on the previous screen.",15,SUBTLE,false);
        if (initial==null && !command.trim().isEmpty()) {
            text(form,"The current command could not be read. Cancel to keep it, or enter valid details here to replace it.",14,ERROR,false);
        }

        section(form,"Destination server");
        EditText user=field(form,"SSH username",target==null ? "" : target.user,"e.g. admin",false);
        EditText host=field(form,"Hostname or IP address",target==null ? "" : target.host,"e.g. server.example or 2001:db8::1",false);
        EditText port=field(form,"Destination SSH port",target==null ? "22" : String.valueOf(target.port),"22",true);

        section(form,"Jump host");
        CheckBox useJump=new CheckBox(activity);
        useJump.setText("Connect through a jump host");
        useJump.setTextColor(INK);
        useJump.setButtonTintList(ColorStateList.valueOf(TEAL));
        useJump.setMinHeight(dp(activity,48));
        useJump.setChecked(gateway!=null);
        form.addView(useJump);
        LinearLayout jumpFields=new LinearLayout(activity);
        jumpFields.setOrientation(LinearLayout.VERTICAL);
        form.addView(jumpFields);
        jumpFields.setVisibility(useJump.isChecked() ? View.VISIBLE : View.GONE);
        useJump.setOnCheckedChangeListener((view,checked) -> jumpFields.setVisibility(checked ? View.VISIBLE : View.GONE));
        EditText jumpUser=field(jumpFields,"Jump host username",gateway==null ? "" : gateway.user,"e.g. admin",false);
        EditText jumpHost=field(jumpFields,"Jump hostname or IP address",gateway==null ? "" : gateway.host,"e.g. bastion.example",false);
        EditText jumpPort=field(jumpFields,"Jump host SSH port",gateway==null ? "22" : String.valueOf(gateway.port),"22",true);

        section(form,"Local SOCKS5");
        EditText local=field(form,"Local SOCKS5 port",initial==null ? localPort : String.valueOf(initial.localPort),"1080",true);
        text(form,"This is the dynamic SOCKS port on 127.0.0.1. VPN routing and optional authenticated SOCKS5 are set separately.",14,SUBTLE,false);
        TextView error=text(form,"",14,ERROR,false);
        error.setVisibility(View.GONE);
        error.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);

        AlertDialog dialog=new AlertDialog.Builder(activity,AlertDialog.THEME_DEVICE_DEFAULT_LIGHT)
            .setView(scroll).setNegativeButton("Cancel",null).setPositiveButton("Use connection",null).create();
        dialog.setOnShowListener(ignored -> {
            if (dialog.getWindow()!=null) {
                GradientDrawable background=new GradientDrawable();
                background.setColor(PAPER);
                background.setCornerRadius(dp(activity,18));
                dialog.getWindow().setBackgroundDrawable(new InsetDrawable(background,dp(activity,12)));
                dialog.getWindow().setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_STATE_ALWAYS_HIDDEN
                    | WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE);
            }
            dialog.getButton(AlertDialog.BUTTON_NEGATIVE).setTextColor(TEAL);
            dialog.getButton(AlertDialog.BUTTON_NEGATIVE).setMinHeight(dp(activity,48));
            dialog.getButton(AlertDialog.BUTTON_POSITIVE).setTextColor(TEAL);
            dialog.getButton(AlertDialog.BUTTON_POSITIVE).setMinHeight(dp(activity,48));
            dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
                try {
                    Profile profile=GuidedProfileValues.build(value(user),value(host),value(port),useJump.isChecked(),
                        value(jumpUser),value(jumpHost),value(jumpPort),value(local));
                    callback.apply(profile.command,String.valueOf(profile.localPort));
                    dialog.dismiss();
                } catch (IllegalArgumentException invalid) {
                    error.setText(invalid.getMessage());
                    error.setVisibility(View.VISIBLE);
                    scroll.post(() -> scroll.fullScroll(View.FOCUS_DOWN));
                }
            });
        });
        dialog.show();
    }

    private static String value(EditText input) { return input.getText().toString(); }

    private static void section(LinearLayout form,String title) {
        TextView heading=text(form,title,17,TEAL,true);
        heading.setPadding(0,dp((Activity)form.getContext(),17),0,dp((Activity)form.getContext(),6));
        heading.setAccessibilityHeading(true);
    }

    private static EditText field(LinearLayout form,String label,String initial,String hint,boolean numeric) {
        TextView title=text(form,label,14,INK,true);
        EditText input=new EditText(form.getContext());
        input.setId(View.generateViewId());
        title.setLabelFor(input.getId());
        input.setSingleLine(true);
        input.setInputType(numeric ? InputType.TYPE_CLASS_NUMBER :
            InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        input.setSaveEnabled(false);
        input.setMinHeight(dp((Activity)form.getContext(),48));
        input.setTextColor(INK);
        input.setHintTextColor(SUBTLE);
        input.setBackgroundTintList(ColorStateList.valueOf(TEAL));
        input.setHint(hint);
        input.setText(initial);
        form.addView(input,new LinearLayout.LayoutParams(-1,-2));
        return input;
    }

    private static TextView text(LinearLayout form,String value,int size,int color,boolean bold) {
        TextView text=new TextView(form.getContext());
        text.setText(value);
        text.setTextSize(size);
        text.setTextColor(color);
        if (bold) text.setTypeface(Typeface.DEFAULT,Typeface.BOLD);
        text.setPadding(0,0,0,dp((Activity)form.getContext(),4));
        form.addView(text,new LinearLayout.LayoutParams(-1,-2));
        return text;
    }

    private static int dp(Activity activity,int value) {
        return Math.round(value*activity.getResources().getDisplayMetrics().density);
    }
}
