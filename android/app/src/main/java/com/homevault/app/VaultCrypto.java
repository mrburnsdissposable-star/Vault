package com.homevault.app;

import org.json.JSONArray;
import org.json.JSONObject;

import java.nio.charset.StandardCharsets;
import java.text.Normalizer;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Locale;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Decrypts the vault blob written by the web app (app.js).
 * Format: PBKDF2-SHA256 (iterations from header) -> AES-256-GCM, header JSON bound as AAD.
 * Must stay byte-for-byte compatible with sealWith()/openWith() in app.js.
 */
final class VaultCrypto {
    private VaultCrypto() {}

    static final class WrongPasswordException extends Exception {}

    /** A login that can be filled in. */
    static final class Login {
        final String title, username, password, url;
        Login(String title, String username, String password, String url) {
            this.title = title; this.username = username; this.password = password; this.url = url;
        }
    }

    static List<Login> decryptLogins(String blobJson, char[] password) throws Exception {
        JSONObject b = new JSONObject(blobJson);
        if (!"homevault".equals(b.optString("format")) || b.optInt("v") != 1 || !"PBKDF2-SHA256".equals(b.optString("kdf"))) {
            throw new IllegalArgumentException("Unknown vault format");
        }
        int iterations = b.getInt("iterations");
        if (iterations < 100000 || iterations > 10000000) throw new IllegalArgumentException("Bad iterations");
        String salt = b.getString("salt");
        String iv = b.getString("iv");
        // Same key order and formatting as JSON.stringify(header) in app.js. Base64 strings never need escaping.
        String aad = "{\"format\":\"homevault\",\"v\":1,\"kdf\":\"PBKDF2-SHA256\",\"iterations\":" + iterations
                + ",\"salt\":\"" + salt + "\",\"iv\":\"" + iv + "\"}";

        String pw = Normalizer.normalize(new String(password), Normalizer.Form.NFC);
        byte[] pwBytes = pw.getBytes(StandardCharsets.UTF_8);
        byte[] key = pbkdf2Sha256(pwBytes, Base64.getDecoder().decode(salt), iterations, 32);
        java.util.Arrays.fill(pwBytes, (byte) 0);

        byte[] plain;
        try {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, Base64.getDecoder().decode(iv)));
            c.updateAAD(aad.getBytes(StandardCharsets.UTF_8));
            plain = c.doFinal(Base64.getDecoder().decode(b.getString("data")));
        } catch (javax.crypto.AEADBadTagException e) {
            throw new WrongPasswordException();
        } finally {
            java.util.Arrays.fill(key, (byte) 0);
        }

        JSONObject data = new JSONObject(new String(plain, StandardCharsets.UTF_8));
        java.util.Arrays.fill(plain, (byte) 0);
        JSONArray items = data.optJSONArray("items");
        List<Login> out = new ArrayList<>();
        if (items == null) return out;
        for (int i = 0; i < items.length(); i++) {
            JSONObject it = items.optJSONObject(i);
            if (it == null || !"login".equals(it.optString("type", "login"))) continue;
            String user = it.optString("username", ""), pass = it.optString("password", "");
            if (user.isEmpty() && pass.isEmpty()) continue;
            out.add(new Login(it.optString("title", ""), user, pass, it.optString("url", "")));
        }
        out.sort((x, y) -> x.title.compareToIgnoreCase(y.title));
        return out;
    }

    /** PBKDF2-HMAC-SHA256 (RFC 8018), implemented directly so the password encoding is exactly UTF-8 like WebCrypto. */
    static byte[] pbkdf2Sha256(byte[] password, byte[] salt, int iterations, int length) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        // HMAC needs a non-empty key spec; an empty password is rejected earlier by the app (min 10 chars).
        mac.init(new SecretKeySpec(password.length == 0 ? new byte[1] : password, "HmacSHA256"));
        int hLen = mac.getMacLength();
        int blocks = (length + hLen - 1) / hLen;
        byte[] out = new byte[length];
        byte[] u = new byte[hLen];
        byte[] t = new byte[hLen];
        for (int block = 1; block <= blocks; block++) {
            mac.update(salt);
            mac.update(new byte[] { (byte) (block >>> 24), (byte) (block >>> 16), (byte) (block >>> 8), (byte) block });
            mac.doFinal(u, 0);
            System.arraycopy(u, 0, t, 0, hLen);
            for (int i = 1; i < iterations; i++) {
                mac.update(u);
                mac.doFinal(u, 0);
                for (int j = 0; j < hLen; j++) t[j] ^= u[j];
            }
            int off = (block - 1) * hLen;
            System.arraycopy(t, 0, out, off, Math.min(hLen, length - off));
        }
        return out;
    }

    // ---------- matching logins to the app or website being filled ----------

    private static final java.util.Set<String> IGNORED_TOKENS = new java.util.HashSet<>(java.util.Arrays.asList(
            "com", "org", "net", "www", "app", "apps", "android", "mobile", "client", "dk", "co", "uk", "io",
            "main", "prod", "release", "google", "gms", "ui", "the", "login", "auth", "mediaclient"));

    static String hostOf(String url) {
        if (url == null || url.isEmpty()) return "";
        String u = url.trim().toLowerCase(Locale.ROOT);
        int s = u.indexOf("://");
        if (s >= 0) u = u.substring(s + 3);
        int end = u.length();
        for (char ch : new char[] { '/', '?', '#', ':' }) { int i = u.indexOf(ch); if (i >= 0 && i < end) end = i; }
        u = u.substring(0, end);
        if (u.startsWith("www.")) u = u.substring(4);
        return u;
    }

    /** Registrable-ish part of a host: "accounts.google.com" -> "google". */
    static String coreName(String host) {
        String[] parts = host.split("\\.");
        if (parts.length >= 2) {
            String sld = parts[parts.length - 2];
            if (parts.length >= 3 && (sld.equals("co") || sld.equals("com") || sld.equals("org"))) return parts[parts.length - 3];
            return sld;
        }
        return host;
    }

    /** Returns logins that match the web domain or app package, best first. Empty if nothing matches. */
    static List<Login> match(List<Login> logins, String webDomain, String packageName) {
        List<Login> strong = new ArrayList<>(), weak = new ArrayList<>();
        String domain = hostOf(webDomain);
        String domainCore = domain.isEmpty() ? "" : coreName(domain);
        List<String> pkgTokens = new ArrayList<>();
        if (domain.isEmpty() && packageName != null) {
            for (String tok : packageName.toLowerCase(Locale.ROOT).split("[._]")) {
                if (tok.length() >= 3 && !IGNORED_TOKENS.contains(tok)) pkgTokens.add(tok);
            }
        }
        for (Login l : logins) {
            String host = hostOf(l.url);
            String title = l.title.toLowerCase(Locale.ROOT).replace(" ", "");
            if (!domain.isEmpty()) {
                if (!host.isEmpty() && (domain.equals(host) || domain.endsWith("." + host) || host.endsWith("." + domain))) strong.add(l);
                else if ((!host.isEmpty() && coreName(host).equals(domainCore)) || (domainCore.length() >= 3 && title.contains(domainCore))) weak.add(l);
            } else {
                String hostCore = host.isEmpty() ? "" : coreName(host);
                for (String tok : pkgTokens) {
                    if (tok.equals(hostCore) || (hostCore.length() >= 3 && tok.contains(hostCore))) { strong.add(l); break; }
                    if (title.contains(tok) || (title.length() >= 3 && tok.contains(title))) { weak.add(l); break; }
                }
            }
        }
        strong.addAll(weak);
        return strong;
    }
}
