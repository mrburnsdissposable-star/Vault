package com.homevault.app;

import android.annotation.SuppressLint;
import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.PersistableBundle;
import android.provider.Settings;
import android.view.WindowManager;
import android.view.autofill.AutofillManager;
import android.webkit.JavascriptInterface;
import android.webkit.MimeTypeMap;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.database.Cursor;
import android.print.PrintManager;
import android.provider.OpenableColumns;
import org.json.JSONObject;
import android.widget.Toast;

import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;

/** Hosts the Vault web app (bundled in assets/www) in a WebView, fully offline. */
public class MainActivity extends Activity {
    private static final String HOST = "appassets.androidplatform.net";
    private static final String START_URL = "https://" + HOST + "/index.html";
    private static final int REQ_OPEN_FILE = 1;
    private static final int REQ_SAVE_FILE = 2;
    private static final int REQ_SYNC_FILE = 3;
    static final String EXTRA_SAVE_USER = "save_username";
    static final String EXTRA_SAVE_PASS = "save_password";
    static final String EXTRA_SAVE_URL = "save_url";
    static final String EXTRA_SAVE_TITLE = "save_title";
    private static final String PREF_SYNC_URI = "sync_uri";
    private static final long CLIPBOARD_CLEAR_MS = 30_000;

    private WebView web;
    private ValueCallback<Uri[]> fileCallback;
    private String pendingSave;
    private byte[] pendingSaveBytes;
    private String pendingLoginJson;
    private boolean pageLoaded;
    private final Handler main = new Handler(Looper.getMainLooper());
    private Runnable clearClipboard;

    @SuppressLint({"SetJavaScriptEnabled", "AddJavascriptInterface"})
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        // Keep passwords out of screenshots, screen recordings and the recent-apps preview.
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);

        web = new WebView(this);
        WebSettings s = web.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        s.setAllowFileAccess(false);
        s.setAllowContentAccess(false);
        s.setGeolocationEnabled(false);
        s.setSupportMultipleWindows(false);
        s.setMediaPlaybackRequiresUserGesture(true);
        s.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        web.setImportantForAutofill(android.view.View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS);

        web.setWebViewClient(new WebViewClient() {
            @Override
            public WebResourceResponse shouldInterceptRequest(WebView view, WebResourceRequest request) {
                Uri u = request.getUrl();
                if (!HOST.equals(u.getHost())) return null;
                return serveAsset(u.getPath());
            }

            @Override
            public void onPageFinished(WebView view, String url) {
                pageLoaded = true;
                deliverPendingLogin();
            }

            @Override
            public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                Uri u = request.getUrl();
                if (HOST.equals(u.getHost())) return false;
                // Links to websites open in the normal browser, never inside the vault.
                if ("https".equals(u.getScheme()) || "http".equals(u.getScheme())) {
                    try { startActivity(new Intent(Intent.ACTION_VIEW, u)); } catch (ActivityNotFoundException ignored) {}
                }
                return true;
            }
        });

        web.setWebChromeClient(new WebChromeClient() {
            @Override
            public boolean onShowFileChooser(WebView view, ValueCallback<Uri[]> callback, FileChooserParams params) {
                if (fileCallback != null) fileCallback.onReceiveValue(null);
                fileCallback = callback;
                Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
                i.addCategory(Intent.CATEGORY_OPENABLE);
                i.setType("*/*");
                try {
                    startActivityForResult(i, REQ_OPEN_FILE);
                } catch (ActivityNotFoundException e) {
                    fileCallback = null;
                    return false;
                }
                return true;
            }
        });

        web.addJavascriptInterface(new Bridge(), "AndroidBridge");
        setContentView(web);
        if (savedInstanceState != null) web.restoreState(savedInstanceState);
        else web.loadUrl(START_URL);
        takeSaveRequest(getIntent());
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        takeSaveRequest(intent);
    }

    /** A login that Android autofill offered to save (see VaultAutofillService.onSaveRequest). Kept only in memory. */
    private void takeSaveRequest(Intent intent) {
        if (intent == null || !intent.hasExtra(EXTRA_SAVE_PASS)) return;
        try {
            JSONObject o = new JSONObject();
            o.put("username", intent.getStringExtra(EXTRA_SAVE_USER));
            o.put("password", intent.getStringExtra(EXTRA_SAVE_PASS));
            o.put("url", intent.getStringExtra(EXTRA_SAVE_URL));
            o.put("title", intent.getStringExtra(EXTRA_SAVE_TITLE));
            pendingLoginJson = o.toString();
        } catch (Exception ignored) {}
        intent.removeExtra(EXTRA_SAVE_PASS);
        intent.removeExtra(EXTRA_SAVE_USER);
        deliverPendingLogin();
    }

    private void deliverPendingLogin() {
        if (!pageLoaded || pendingLoginJson == null) return;
        String json = pendingLoginJson;
        pendingLoginJson = null;
        web.evaluateJavascript("window.__pendingSave && window.__pendingSave(" + JSONObject.quote(json) + ")", null);
    }

    private void js(String code) {
        main.post(() -> web.evaluateJavascript(code, null));
    }

    private android.content.SharedPreferences prefs() {
        return getSharedPreferences("vault", MODE_PRIVATE);
    }

    private Uri syncUri() {
        String u = prefs().getString(PREF_SYNC_URI, null);
        return u == null ? null : Uri.parse(u);
    }

    private WebResourceResponse serveAsset(String path) {
        if (path == null || path.equals("/") || path.isEmpty()) path = "/index.html";
        if (path.contains("..")) return notFound();
        try {
            InputStream in = getAssets().open("www" + path);
            String ext = MimeTypeMap.getFileExtensionFromUrl(path);
            String mime = MimeTypeMap.getSingleton().getMimeTypeFromExtension(ext);
            if (path.endsWith(".js")) mime = "text/javascript";
            else if (path.endsWith(".css")) mime = "text/css";
            else if (path.endsWith(".webmanifest")) mime = "application/manifest+json";
            else if (path.endsWith(".svg")) mime = "image/svg+xml";
            if (mime == null) mime = "application/octet-stream";
            Map<String, String> headers = new HashMap<>();
            headers.put("Cache-Control", "no-cache");
            headers.put("X-Content-Type-Options", "nosniff");
            String enc = mime.startsWith("text/") || mime.contains("json") || mime.contains("xml") ? "utf-8" : null;
            return new WebResourceResponse(mime, enc, 200, "OK", headers, in);
        } catch (Exception e) {
            return notFound();
        }
    }

    private static WebResourceResponse notFound() {
        return new WebResourceResponse("text/plain", "utf-8", 404, "Not Found", new HashMap<>(), new java.io.ByteArrayInputStream(new byte[0]));
    }

    @Override
    protected void onSaveInstanceState(Bundle outState) {
        super.onSaveInstanceState(outState);
        web.saveState(outState);
    }

    @SuppressWarnings("deprecation")
    @Override
    public void onBackPressed() {
        web.evaluateJavascript("window.__androidBack ? window.__androidBack() : false", value -> {
            if (!"true".equals(value)) moveTaskToBack(true);
        });
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_OPEN_FILE) {
            if (fileCallback != null) {
                Uri u = resultCode == RESULT_OK && data != null ? data.getData() : null;
                fileCallback.onReceiveValue(u == null ? null : new Uri[] { u });
                fileCallback = null;
            }
        } else if (requestCode == REQ_SYNC_FILE) {
            boolean ok = false;
            if (resultCode == RESULT_OK && data != null && data.getData() != null) {
                try {
                    getContentResolver().takePersistableUriPermission(data.getData(),
                            Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_GRANT_WRITE_URI_PERMISSION);
                    prefs().edit().putString(PREF_SYNC_URI, data.getData().toString()).apply();
                    ok = true;
                } catch (Exception ignored) {}
            }
            js("window.__syncPicked && window.__syncPicked(" + ok + ")");
        } else if (requestCode == REQ_SAVE_FILE) {
            String content = pendingSave;
            byte[] bytes = pendingSaveBytes;
            pendingSave = null;
            pendingSaveBytes = null;
            if (resultCode != RESULT_OK || data == null || data.getData() == null || (content == null && bytes == null)) return;
            try (OutputStream out = getContentResolver().openOutputStream(data.getData(), "wt")) {
                out.write(bytes != null ? bytes : content.getBytes(StandardCharsets.UTF_8));
                Toast.makeText(this, R.string.saved_file, Toast.LENGTH_SHORT).show();
            } catch (Exception e) {
                Toast.makeText(this, R.string.save_failed, Toast.LENGTH_LONG).show();
            }
        }
    }

    /** Small, fixed API the web app uses when it runs inside the Android app. */
    private final class Bridge {
        @JavascriptInterface
        public void saveFile(String name, String content) {
            main.post(() -> {
                pendingSave = content;
                Intent i = new Intent(Intent.ACTION_CREATE_DOCUMENT);
                i.addCategory(Intent.CATEGORY_OPENABLE);
                i.setType("application/json");
                i.putExtra(Intent.EXTRA_TITLE, name);
                try { startActivityForResult(i, REQ_SAVE_FILE); }
                catch (ActivityNotFoundException e) { pendingSave = null; Toast.makeText(MainActivity.this, R.string.save_failed, Toast.LENGTH_LONG).show(); }
            });
        }

        @JavascriptInterface
        public void saveFileBase64(String name, String mime, String b64) {
            main.post(() -> {
                try { pendingSaveBytes = java.util.Base64.getDecoder().decode(b64); } catch (Exception e) { return; }
                pendingSave = null;
                Intent i = new Intent(Intent.ACTION_CREATE_DOCUMENT);
                i.addCategory(Intent.CATEGORY_OPENABLE);
                i.setType(mime == null || mime.isEmpty() ? "application/octet-stream" : mime);
                i.putExtra(Intent.EXTRA_TITLE, name);
                try { startActivityForResult(i, REQ_SAVE_FILE); }
                catch (ActivityNotFoundException e) { pendingSaveBytes = null; }
            });
        }

        @JavascriptInterface
        public void print() {
            main.post(() -> {
                PrintManager pm = (PrintManager) getSystemService(Context.PRINT_SERVICE);
                if (pm != null) pm.print("Vault", web.createPrintDocumentAdapter("Vault"), null);
            });
        }

        // ----- sync file (picked once with Android's file picker, e.g. in Google Drive) -----

        @JavascriptInterface
        public void syncPick(boolean create) {
            main.post(() -> {
                Intent i = new Intent(create ? Intent.ACTION_CREATE_DOCUMENT : Intent.ACTION_OPEN_DOCUMENT);
                i.addCategory(Intent.CATEGORY_OPENABLE);
                i.setType(create ? "application/json" : "*/*");
                if (create) i.putExtra(Intent.EXTRA_TITLE, "vault-sync.json");
                i.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_GRANT_WRITE_URI_PERMISSION | Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION);
                try { startActivityForResult(i, REQ_SYNC_FILE); }
                catch (ActivityNotFoundException e) { js("window.__syncPicked && window.__syncPicked(false)"); }
            });
        }

        @JavascriptInterface
        public boolean syncConnected() { return syncUri() != null; }

        /** Returns the file's text, or "\u0000ERR" if it could not be read (so the web app never overwrites it by mistake). */
        @JavascriptInterface
        public String syncRead() {
            Uri u = syncUri();
            if (u == null) return "\u0000ERR";
            try (InputStream in = getContentResolver().openInputStream(u)) {
                if (in == null) return "\u0000ERR";
                java.io.ByteArrayOutputStream buf = new java.io.ByteArrayOutputStream();
                byte[] b = new byte[16384];
                int n;
                while ((n = in.read(b)) > 0) buf.write(b, 0, n);
                return new String(buf.toByteArray(), StandardCharsets.UTF_8);
            } catch (Exception e) {
                return "\u0000ERR";
            }
        }

        @JavascriptInterface
        public boolean syncWrite(String text) {
            Uri u = syncUri();
            if (u == null) return false;
            try (OutputStream out = getContentResolver().openOutputStream(u, "wt")) {
                if (out == null) return false;
                out.write(text.getBytes(StandardCharsets.UTF_8));
                return true;
            } catch (Exception e) {
                return false;
            }
        }

        @JavascriptInterface
        public String syncFileName() {
            Uri u = syncUri();
            if (u == null) return "";
            try (Cursor c = getContentResolver().query(u, new String[] { OpenableColumns.DISPLAY_NAME }, null, null, null)) {
                if (c != null && c.moveToFirst()) return c.getString(0);
            } catch (Exception ignored) {}
            return "";
        }

        @JavascriptInterface
        public void syncDisconnect() {
            Uri u = syncUri();
            if (u != null) {
                try { getContentResolver().releasePersistableUriPermission(u, Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_GRANT_WRITE_URI_PERMISSION); }
                catch (Exception ignored) {}
            }
            prefs().edit().remove(PREF_SYNC_URI).apply();
        }

        // ----- fingerprint / face unlock -----

        @JavascriptInterface
        public boolean biometricAvailable() { return BioHelper.available(MainActivity.this); }

        @JavascriptInterface
        public boolean biometricEnabled() { return BioHelper.enabled(MainActivity.this); }

        @JavascriptInterface
        public void biometricEnroll(String secret) {
            main.post(() -> BioHelper.enroll(MainActivity.this, secret, getString(R.string.bio_enroll_title), getString(R.string.cancel),
                    (r) -> js("window.__bioEnrolled && window.__bioEnrolled(" + (r != null) + ")")));
        }

        @JavascriptInterface
        public void biometricUnlock() {
            main.post(() -> BioHelper.unlock(MainActivity.this, getString(R.string.unlock_title), getString(R.string.cancel),
                    (r) -> js("window.__bioResult && window.__bioResult(" + (r == null ? "null" : JSONObject.quote(r)) + ")")));
        }

        @JavascriptInterface
        public void biometricDisable() { BioHelper.disable(MainActivity.this); }

        @JavascriptInterface
        public void copy(String text) {
            main.post(() -> {
                ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
                if (cm == null) return;
                ClipData clip = ClipData.newPlainText("Vault", text);
                // Hide the copied value from the clipboard preview on Android 13+.
                PersistableBundle extras = new PersistableBundle();
                extras.putBoolean("android.content.extra.IS_SENSITIVE", true);
                clip.getDescription().setExtras(extras);
                cm.setPrimaryClip(clip);
                if (clearClipboard != null) main.removeCallbacks(clearClipboard);
                clearClipboard = () -> {
                    if (Build.VERSION.SDK_INT >= 28) cm.clearPrimaryClip();
                    else cm.setPrimaryClip(ClipData.newPlainText("", ""));
                };
                main.postDelayed(clearClipboard, CLIPBOARD_CLEAR_MS);
            });
        }

        /** Mirrors the encrypted vault so the autofill service can use it. The blob is never decrypted here. */
        @JavascriptInterface
        public void vaultUpdated(String blob) {
            VaultStore.setBlob(MainActivity.this, blob);
        }

        @JavascriptInterface
        public boolean isAutofillEnabled() {
            AutofillManager am = getSystemService(AutofillManager.class);
            return am != null && am.hasEnabledAutofillServices();
        }

        @JavascriptInterface
        public void openAutofillSettings() {
            main.post(() -> {
                Intent i = new Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE);
                i.setData(Uri.parse("package:" + getPackageName()));
                try { startActivity(i); }
                catch (ActivityNotFoundException e) {
                    try { startActivity(new Intent(Settings.ACTION_SETTINGS)); } catch (ActivityNotFoundException ignored) {}
                }
            });
        }
    }
}
