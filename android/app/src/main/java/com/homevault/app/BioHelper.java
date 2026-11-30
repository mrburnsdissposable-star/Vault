package com.homevault.app;

import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;
import android.os.Build;
import android.os.CancellationSignal;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyPermanentlyInvalidatedException;
import android.security.keystore.KeyProperties;

import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.util.Base64;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Fingerprint / face unlock. The master password is encrypted with an AES key that lives in the
 * Android Keystore (hardware-backed where available) and can only be used right after a successful
 * biometric check. Enrolling a new fingerprint invalidates the key.
 */
final class BioHelper {
    private BioHelper() {}

    interface Result { void done(String secretOrNull); }

    private static final String KEY_ALIAS = "vault_biometric";
    private static final String PREFS = "vault";
    private static final String P_CT = "bio_ct";
    private static final String P_IV = "bio_iv";

    static boolean available(Context ctx) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) return false;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            BiometricManager bm = ctx.getSystemService(BiometricManager.class);
            return bm != null && bm.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) == BiometricManager.BIOMETRIC_SUCCESS;
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            BiometricManager bm = ctx.getSystemService(BiometricManager.class);
            return bm != null && bm.canAuthenticate() == BiometricManager.BIOMETRIC_SUCCESS;
        }
        return ctx.getPackageManager().hasSystemFeature(PackageManager.FEATURE_FINGERPRINT);
    }

    static boolean enabled(Context ctx) {
        return available(ctx) && prefs(ctx).contains(P_CT);
    }

    static void disable(Context ctx) {
        prefs(ctx).edit().remove(P_CT).remove(P_IV).apply();
        try {
            KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
            ks.load(null);
            ks.deleteEntry(KEY_ALIAS);
        } catch (Exception ignored) {}
    }

    /** Asks for a fingerprint, then stores the encrypted secret. Calls back with the secret on success, null otherwise. */
    static void enroll(Context ctx, String secret, String title, String cancel, Result result) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) { result.done(null); return; }
        try {
            disable(ctx);
            KeyGenerator kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
            KeyGenParameterSpec.Builder spec = new KeyGenParameterSpec.Builder(KEY_ALIAS, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256)
                    .setUserAuthenticationRequired(true)
                    .setInvalidatedByBiometricEnrollment(true);
            kg.init(spec.build());
            SecretKey key = kg.generateKey();
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, key);
            prompt(ctx, c, title, cancel, (cipher) -> {
                try {
                    byte[] ct = cipher.doFinal(secret.getBytes(StandardCharsets.UTF_8));
                    prefs(ctx).edit()
                            .putString(P_CT, Base64.getEncoder().encodeToString(ct))
                            .putString(P_IV, Base64.getEncoder().encodeToString(cipher.getIV()))
                            .apply();
                    result.done(secret);
                } catch (Exception e) {
                    result.done(null);
                }
            }, () -> result.done(null));
        } catch (Exception e) {
            result.done(null);
        }
    }

    /** Asks for a fingerprint and returns the stored secret, or null if cancelled or no longer valid. */
    static void unlock(Context ctx, String title, String cancel, Result result) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P || !prefs(ctx).contains(P_CT)) { result.done(null); return; }
        try {
            KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
            ks.load(null);
            SecretKey key = (SecretKey) ks.getKey(KEY_ALIAS, null);
            if (key == null) { disable(ctx); result.done(null); return; }
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, Base64.getDecoder().decode(prefs(ctx).getString(P_IV, ""))));
            final byte[] ct = Base64.getDecoder().decode(prefs(ctx).getString(P_CT, ""));
            prompt(ctx, c, title, cancel, (cipher) -> {
                try { result.done(new String(cipher.doFinal(ct), StandardCharsets.UTF_8)); }
                catch (Exception e) { result.done(null); }
            }, () -> result.done(null));
        } catch (KeyPermanentlyInvalidatedException e) {
            // A new fingerprint was added: the user has to turn it on again with the master password.
            disable(ctx);
            result.done(null);
        } catch (Exception e) {
            result.done(null);
        }
    }

    private interface CipherReady { void run(Cipher c); }

    private static void prompt(Context ctx, Cipher cipher, String title, String cancel, CipherReady ok, Runnable fail) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) { fail.run(); return; }
        java.util.concurrent.atomic.AtomicBoolean once = new java.util.concurrent.atomic.AtomicBoolean(false);
        Runnable failOnce = () -> { if (once.compareAndSet(false, true)) fail.run(); };
        BiometricPrompt.Builder b = new BiometricPrompt.Builder(ctx)
                .setTitle(title)
                .setNegativeButton(cancel, ctx.getMainExecutor(), (d, w) -> failOnce.run());
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) b.setConfirmationRequired(false);
        b.build().authenticate(new BiometricPrompt.CryptoObject(cipher), new CancellationSignal(), ctx.getMainExecutor(),
                new BiometricPrompt.AuthenticationCallback() {
                    @Override public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult r) { if (once.compareAndSet(false, true)) ok.run(r.getCryptoObject().getCipher()); }
                    @Override public void onAuthenticationError(int code, CharSequence msg) { failOnce.run(); }
                });
    }

    private static SharedPreferences prefs(Context ctx) {
        return ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }
}
