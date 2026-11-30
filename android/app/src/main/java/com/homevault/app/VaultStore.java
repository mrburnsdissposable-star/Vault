package com.homevault.app;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.SystemClock;

import java.util.List;

/**
 * Holds the encrypted vault blob (mirrored from the web app) for the autofill service,
 * plus a short-lived in-memory cache of decrypted logins so the user is not asked for
 * the master password on every single field.
 */
final class VaultStore {
    private VaultStore() {}

    private static final String PREFS = "vault";
    private static final String KEY_BLOB = "blob";
    static final long UNLOCK_TTL_MS = 5 * 60 * 1000L;

    private static List<VaultCrypto.Login> cached;
    private static String cachedFor;
    private static long cachedUntil;

    static String blob(Context ctx) {
        return ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(KEY_BLOB, null);
    }

    static void setBlob(Context ctx, String blob) {
        SharedPreferences.Editor e = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit();
        if (blob == null || blob.isEmpty()) e.remove(KEY_BLOB); else e.putString(KEY_BLOB, blob);
        e.apply();
        clearCache();
    }

    static synchronized void cache(String blob, List<VaultCrypto.Login> logins) {
        cached = logins;
        cachedFor = blob;
        cachedUntil = SystemClock.elapsedRealtime() + UNLOCK_TTL_MS;
    }

    static synchronized List<VaultCrypto.Login> cachedLogins(String blob) {
        if (cached == null || blob == null || !blob.equals(cachedFor) || SystemClock.elapsedRealtime() > cachedUntil) {
            cached = null;
            cachedFor = null;
            return null;
        }
        return cached;
    }

    static synchronized void clearCache() {
        cached = null;
        cachedFor = null;
        cachedUntil = 0;
    }
}
