package com.homevault.app;

import android.app.PendingIntent;
import android.app.assist.AssistStructure;
import android.content.Context;
import android.content.Intent;
import android.content.IntentSender;
import android.os.CancellationSignal;
import android.service.autofill.AutofillService;
import android.service.autofill.Dataset;
import android.service.autofill.FillCallback;
import android.service.autofill.FillContext;
import android.service.autofill.FillRequest;
import android.service.autofill.FillResponse;
import android.service.autofill.SaveCallback;
import android.service.autofill.SaveRequest;
import android.view.autofill.AutofillId;
import android.view.autofill.AutofillValue;
import android.widget.RemoteViews;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Android autofill: offers the user's logins in other apps and in browsers that support
 * third-party autofill. The vault stays encrypted until the user unlocks it with the master password.
 */
public class VaultAutofillService extends AutofillService {
    static final String EXTRA_USER_IDS = "user_ids";
    static final String EXTRA_PASS_IDS = "pass_ids";
    static final String EXTRA_DOMAIN = "domain";
    static final String EXTRA_PACKAGE = "package";
    private static final int MAX_DATASETS = 25;
    private static final AtomicInteger REQUEST_CODES = new AtomicInteger(1);

    @Override
    public void onFillRequest(FillRequest request, CancellationSignal cancellationSignal, FillCallback callback) {
        try {
            List<FillContext> contexts = request.getFillContexts();
            AssistStructure structure = contexts.get(contexts.size() - 1).getStructure();
            FieldParser fields = FieldParser.parse(structure);
            if (fields.isEmpty() || getPackageName().equals(fields.packageName)) { callback.onSuccess(null); return; }

            String blob = VaultStore.blob(this);
            if (blob == null) { callback.onSuccess(null); return; }

            List<VaultCrypto.Login> cached = VaultStore.cachedLogins(blob);
            if (cached != null) {
                callback.onSuccess(buildResponse(this, fields.usernameIds, fields.passwordIds, cached, fields.webDomain, fields.packageName));
                return;
            }

            Intent auth = new Intent(this, AutofillAuthActivity.class);
            auth.putParcelableArrayListExtra(EXTRA_USER_IDS, new ArrayList<>(fields.usernameIds));
            auth.putParcelableArrayListExtra(EXTRA_PASS_IDS, new ArrayList<>(fields.passwordIds));
            auth.putExtra(EXTRA_DOMAIN, fields.webDomain);
            auth.putExtra(EXTRA_PACKAGE, fields.packageName);
            IntentSender sender = PendingIntent.getActivity(this, REQUEST_CODES.getAndIncrement(), auth,
                    PendingIntent.FLAG_CANCEL_CURRENT | PendingIntent.FLAG_MUTABLE).getIntentSender();

            RemoteViews pres = presentation(this, getString(R.string.unlock_to_fill), getString(R.string.tap_to_unlock));
            FillResponse response = new FillResponse.Builder()
                    .setAuthentication(fields.allIds(), sender, pres)
                    .build();
            callback.onSuccess(response);
        } catch (Exception e) {
            callback.onSuccess(null);
        }
    }

    @Override
    public void onSaveRequest(SaveRequest request, SaveCallback callback) {
        // Saving new logins is done in the Vault app itself.
        callback.onSuccess();
    }

    static RemoteViews presentation(Context ctx, String title, String subtitle) {
        RemoteViews v = new RemoteViews(ctx.getPackageName(), R.layout.autofill_item);
        v.setTextViewText(R.id.title, title);
        v.setTextViewText(R.id.subtitle, subtitle == null ? "" : subtitle);
        return v;
    }

    /** Builds one dataset per login; matching logins first, or all logins if none match. */
    @SuppressWarnings("deprecation")
    static FillResponse buildResponse(Context ctx, List<AutofillId> userIds, List<AutofillId> passIds,
                                      List<VaultCrypto.Login> logins, String domain, String pkg) {
        List<VaultCrypto.Login> list = VaultCrypto.match(logins, domain, pkg);
        if (list.isEmpty()) list = logins;
        FillResponse.Builder rb = new FillResponse.Builder();
        int n = 0;
        for (VaultCrypto.Login l : list) {
            if (n >= MAX_DATASETS) break;
            boolean any = false;
            Dataset.Builder db = new Dataset.Builder(presentation(ctx, l.title.isEmpty() ? VaultCrypto.hostOf(l.url) : l.title, l.username));
            if (!l.username.isEmpty()) for (AutofillId id : userIds) { db.setValue(id, AutofillValue.forText(l.username)); any = true; }
            if (!l.password.isEmpty()) for (AutofillId id : passIds) { db.setValue(id, AutofillValue.forText(l.password)); any = true; }
            if (any) { rb.addDataset(db.build()); n++; }
        }
        if (n == 0) return null;
        return rb.build();
    }

    static List<AutofillId> ids(Intent i, String key) {
        ArrayList<AutofillId> l = i.getParcelableArrayListExtra(key);
        return l == null ? new ArrayList<>() : l;
    }
}
