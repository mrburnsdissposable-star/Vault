package com.homevault.app;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.service.autofill.FillResponse;
import android.text.InputType;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.WindowManager;
import android.view.autofill.AutofillId;
import android.view.autofill.AutofillManager;
import android.view.inputmethod.EditorInfo;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;

import java.util.Arrays;
import java.util.List;

/** Asks for the master password, decrypts the vault and hands the matching logins back to Android autofill. */
public class AutofillAuthActivity extends Activity {
    private EditText input;
    private Button unlock;
    private TextView error;
    private final Handler main = new Handler(Looper.getMainLooper());

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);

        int pad = dp(24);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(pad, pad, pad, dp(16));
        root.setMinimumWidth(dp(300));

        TextView title = new TextView(this);
        title.setText(R.string.unlock_title);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 20);
        title.setTypeface(title.getTypeface(), android.graphics.Typeface.BOLD);
        root.addView(title);

        String domain = getIntent().getStringExtra(VaultAutofillService.EXTRA_DOMAIN);
        String pkg = getIntent().getStringExtra(VaultAutofillService.EXTRA_PACKAGE);
        String target = domain != null && !domain.isEmpty() ? domain : appLabel(pkg);
        if (target != null && !target.isEmpty()) {
            TextView sub = new TextView(this);
            sub.setText(getString(R.string.filling_for, target));
            sub.setPadding(0, dp(4), 0, 0);
            root.addView(sub);
        }

        input = new EditText(this);
        input.setHint(R.string.master_password);
        input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        input.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS);
        input.setSingleLine(true);
        input.setImeOptions(EditorInfo.IME_ACTION_DONE);
        input.setOnEditorActionListener((v, actionId, event) -> { tryUnlock(); return true; });
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(16);
        root.addView(input, lp);

        error = new TextView(this);
        error.setTextColor(0xFFDC2626);
        error.setPadding(0, dp(4), 0, 0);
        root.addView(error);

        LinearLayout buttons = new LinearLayout(this);
        buttons.setGravity(Gravity.END);
        Button cancel = new Button(this, null, android.R.attr.borderlessButtonStyle);
        cancel.setText(R.string.cancel);
        cancel.setOnClickListener(v -> { setResult(RESULT_CANCELED); finish(); });
        unlock = new Button(this, null, android.R.attr.borderlessButtonStyle);
        unlock.setText(R.string.unlock);
        unlock.setOnClickListener(v -> tryUnlock());
        buttons.addView(cancel);
        buttons.addView(unlock);
        LinearLayout.LayoutParams blp = new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        blp.topMargin = dp(8);
        root.addView(buttons, blp);

        if (BioHelper.enabled(this)) {
            Button bio = new Button(this, null, android.R.attr.borderlessButtonStyle);
            bio.setText(R.string.bio_button);
            bio.setOnClickListener(v -> unlockWithBiometric());
            buttons.addView(bio, 0);
        }

        setContentView(root);
        setFinishOnTouchOutside(false);

        if (VaultStore.blob(this) == null) {
            error.setText(R.string.no_vault);
            input.setEnabled(false);
            unlock.setEnabled(false);
        } else if (BioHelper.enabled(this)) {
            unlockWithBiometric();
        } else {
            input.requestFocus();
        }
    }

    private void unlockWithBiometric() {
        BioHelper.unlock(this, getString(R.string.unlock_title), getString(R.string.cancel), (secret) -> {
            if (secret == null) { input.requestFocus(); return; }
            input.setText(secret);
            tryUnlock();
        });
    }

    private void tryUnlock() {
        final String blob = VaultStore.blob(this);
        if (blob == null || !unlock.isEnabled()) return;
        final char[] pw = new char[input.length()];
        input.getText().getChars(0, input.length(), pw, 0);
        unlock.setEnabled(false);
        input.setEnabled(false);
        error.setText(R.string.unlocking);
        new Thread(() -> {
            List<VaultCrypto.Login> logins = null;
            boolean wrong = false;
            try {
                logins = VaultCrypto.decryptLogins(blob, pw);
            } catch (VaultCrypto.WrongPasswordException e) {
                wrong = true;
            } catch (Exception e) {
                wrong = true;
            } finally {
                Arrays.fill(pw, '\0');
            }
            final List<VaultCrypto.Login> result = logins;
            final boolean failed = wrong;
            main.post(() -> {
                if (failed || result == null) {
                    error.setText(R.string.wrong_password);
                    unlock.setEnabled(true);
                    input.setEnabled(true);
                    input.selectAll();
                    input.requestFocus();
                    return;
                }
                VaultStore.cache(blob, result);
                Intent i = getIntent();
                List<AutofillId> userIds = VaultAutofillService.ids(i, VaultAutofillService.EXTRA_USER_IDS);
                List<AutofillId> passIds = VaultAutofillService.ids(i, VaultAutofillService.EXTRA_PASS_IDS);
                FillResponse response = VaultAutofillService.buildResponse(this, userIds, passIds, result,
                        i.getStringExtra(VaultAutofillService.EXTRA_DOMAIN), i.getStringExtra(VaultAutofillService.EXTRA_PACKAGE));
                Intent reply = new Intent();
                reply.putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, response);
                setResult(RESULT_OK, reply);
                finish();
            });
        }).start();
    }

    private String appLabel(String pkg) {
        if (pkg == null) return null;
        try {
            return getPackageManager().getApplicationLabel(getPackageManager().getApplicationInfo(pkg, 0)).toString();
        } catch (Exception e) {
            return pkg;
        }
    }

    private int dp(int v) {
        return Math.round(TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v, getResources().getDisplayMetrics()));
    }
}
