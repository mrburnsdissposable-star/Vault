package com.homevault.app;

import android.app.assist.AssistStructure;
import android.text.InputType;
import android.util.Pair;
import android.view.View;
import android.view.ViewStructure;
import android.view.autofill.AutofillId;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/** Finds username and password fields in the screen the user wants to fill. */
final class FieldParser {
    final List<AutofillId> usernameIds = new ArrayList<>();
    final List<AutofillId> passwordIds = new ArrayList<>();
    String webDomain = "";
    String packageName = "";
    /** Values typed by the user (only filled when parsing a save request). */
    String usernameValue = "";
    String passwordValue = "";

    private final List<AutofillId> textIdsInOrder = new ArrayList<>();
    private final List<String> textValuesInOrder = new ArrayList<>();
    private AutofillId firstPasswordPredecessor;
    private String firstPasswordPredecessorValue = "";

    static FieldParser parse(AssistStructure structure) {
        FieldParser p = new FieldParser();
        if (structure.getActivityComponent() != null) p.packageName = structure.getActivityComponent().getPackageName();
        for (int i = 0; i < structure.getWindowNodeCount(); i++) {
            p.walk(structure.getWindowNodeAt(i).getRootViewNode());
        }
        // A password field with no recognised username field: use the text field right before it.
        if (!p.passwordIds.isEmpty() && p.usernameIds.isEmpty() && p.firstPasswordPredecessor != null) {
            p.usernameIds.add(p.firstPasswordPredecessor);
            if (p.usernameValue.isEmpty()) p.usernameValue = p.firstPasswordPredecessorValue;
        }
        return p;
    }

    boolean isEmpty() { return usernameIds.isEmpty() && passwordIds.isEmpty(); }

    AutofillId[] allIds() {
        List<AutofillId> all = new ArrayList<>(usernameIds);
        all.addAll(passwordIds);
        return all.toArray(new AutofillId[0]);
    }

    private void walk(AssistStructure.ViewNode node) {
        if (node == null) return;
        String domain = node.getWebDomain();
        if (domain != null && !domain.isEmpty()) webDomain = domain;

        AutofillId id = node.getAutofillId();
        if (id != null && node.getAutofillType() == View.AUTOFILL_TYPE_TEXT && node.getVisibility() == View.VISIBLE) {
            int kind = classify(node);
            String value = node.getAutofillValue() != null && node.getAutofillValue().isText()
                    ? node.getAutofillValue().getTextValue().toString() : "";
            if (kind == 2) {
                if (passwordIds.isEmpty() && !textIdsInOrder.isEmpty()) {
                    firstPasswordPredecessor = textIdsInOrder.get(textIdsInOrder.size() - 1);
                    firstPasswordPredecessorValue = textValuesInOrder.get(textValuesInOrder.size() - 1);
                }
                passwordIds.add(id);
                if (passwordValue.isEmpty()) passwordValue = value;
            } else if (kind == 1) {
                usernameIds.add(id);
                if (usernameValue.isEmpty()) usernameValue = value;
            } else if (kind == 0) {
                textIdsInOrder.add(id);
                textValuesInOrder.add(value);
            }
        }
        for (int i = 0; i < node.getChildCount(); i++) walk(node.getChildAt(i));
    }

    /** 2 = password, 1 = username/email, 0 = other text field, -1 = ignore. */
    private static int classify(AssistStructure.ViewNode node) {
        String[] hints = node.getAutofillHints();
        if (hints != null) {
            for (String h : hints) {
                String l = h.toLowerCase(Locale.ROOT);
                if (l.contains("password") && !l.contains("new")) return 2;
                if (l.contains("username") || l.contains("email") || l.equals("phone")) return 1;
                if (l.contains("creditcard") || l.contains("postal") || l.contains("otp") || l.contains("sms")) return -1;
            }
        }
        ViewStructure.HtmlInfo html = node.getHtmlInfo();
        if (html != null) {
            if (!"input".equalsIgnoreCase(html.getTag())) return -1;
            String type = "", name = "";
            if (html.getAttributes() != null) {
                for (Pair<String, String> a : html.getAttributes()) {
                    if (a.first == null || a.second == null) continue;
                    String k = a.first.toLowerCase(Locale.ROOT), v = a.second.toLowerCase(Locale.ROOT);
                    if (k.equals("type")) type = v;
                    else if (k.equals("name") || k.equals("id") || k.equals("autocomplete")) name += " " + v;
                }
            }
            if (type.equals("password")) return 2;
            if (type.equals("email") || looksLikeUser(name)) return 1;
            if (type.equals("text") || type.isEmpty() || type.equals("tel")) return 0;
            return -1;
        }
        int it = node.getInputType();
        int cls = it & InputType.TYPE_MASK_CLASS, var = it & InputType.TYPE_MASK_VARIATION;
        if (cls == InputType.TYPE_CLASS_TEXT) {
            if (var == InputType.TYPE_TEXT_VARIATION_PASSWORD || var == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD
                    || var == InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD) return 2;
            if (var == InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS || var == InputType.TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS) return 1;
        }
        if (cls == InputType.TYPE_CLASS_NUMBER && (var == InputType.TYPE_NUMBER_VARIATION_PASSWORD)) return 2;
        String text = ((node.getIdEntry() == null ? "" : node.getIdEntry()) + " " + (node.getHint() == null ? "" : node.getHint())).toLowerCase(Locale.ROOT);
        if (text.contains("pass") || text.contains("adgangskode") || text.contains("kodeord")) return 2;
        if (looksLikeUser(text)) return 1;
        return (cls == InputType.TYPE_CLASS_TEXT || cls == InputType.TYPE_CLASS_PHONE) ? 0 : -1;
    }

    private static boolean looksLikeUser(String s) {
        return s.contains("user") || s.contains("email") || s.contains("e-mail") || s.contains("login")
                || s.contains("account") || s.contains("brugernavn") || s.contains("mail");
    }
}
