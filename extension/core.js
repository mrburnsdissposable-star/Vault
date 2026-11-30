/* Shared by the popup and the background worker: vault decryption and login matching.
 * Must stay compatible with sealWith()/openWith() in ../app.js. */
'use strict';

const VaultCore = (() => {
  const enc = new TextEncoder();
  const dec = new TextDecoder();
  const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

  function validBlob(b) {
    return b && b.format === 'homevault' && b.v === 1 && b.kdf === 'PBKDF2-SHA256' &&
      Number.isInteger(b.iterations) && b.iterations >= 100000 && b.iterations <= 10000000 &&
      typeof b.salt === 'string' && typeof b.iv === 'string' && typeof b.data === 'string';
  }

  async function decrypt(blob, password) {
    if (!validBlob(blob)) throw new Error('format');
    const base = await crypto.subtle.importKey('raw', enc.encode(password.normalize('NFC')), 'PBKDF2', false, ['deriveKey']);
    const key = await crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt: unb64(blob.salt), iterations: blob.iterations },
      base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
    const aad = enc.encode(JSON.stringify({ format: blob.format, v: blob.v, kdf: blob.kdf, iterations: blob.iterations, salt: blob.salt, iv: blob.iv }));
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(blob.iv), additionalData: aad }, key, unb64(blob.data));
    return JSON.parse(dec.decode(pt));
  }

  /** Only what filling needs: logins with a username or password. */
  function loginsOf(data) {
    return (data.items || [])
      .filter((i) => (i.type || 'login') === 'login' && (i.username || i.password))
      .map((i) => ({ id: i.id, title: i.title || '', username: i.username || '', password: i.password || '', url: i.url || '' }))
      .sort((a, b) => a.title.localeCompare(b.title, undefined, { sensitivity: 'base' }));
  }

  function hostOf(url) {
    if (!url) return '';
    try { return new URL(/^[a-z]+:\/\//i.test(url) ? url : `https://${url}`).hostname.toLowerCase().replace(/^www\./, ''); }
    catch (_) { return ''; }
  }
  function coreName(host) {
    const p = host.split('.');
    if (p.length >= 3 && ['co', 'com', 'org'].includes(p[p.length - 2])) return p[p.length - 3];
    return p.length >= 2 ? p[p.length - 2] : host;
  }
  /** Logins for this page: exact/sub-domain matches first, then same site name. */
  function match(logins, pageUrl) {
    const domain = hostOf(pageUrl);
    if (!domain) return [];
    const core = coreName(domain);
    const strong = [], weak = [];
    for (const l of logins) {
      const h = hostOf(l.url);
      const title = l.title.toLowerCase().replace(/\s/g, '');
      if (h && (h === domain || domain.endsWith(`.${h}`) || h.endsWith(`.${domain}`))) strong.push(l);
      else if ((h && coreName(h) === core) || (core.length >= 3 && title.includes(core))) weak.push(l);
    }
    return strong.concat(weak);
  }

  /** Runs inside the web page (via chrome.scripting) to fill a login form. */
  function fillInPage(username, password) {
    const visible = (el) => { const r = el.getBoundingClientRect(); const s = getComputedStyle(el); return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none' && !el.disabled && !el.readOnly; };
    const setValue = (el, value) => {
      const proto = Object.getPrototypeOf(el);
      const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set || Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
      el.focus();
      setter.call(el, value);
      el.dispatchEvent(new Event('input', { bubbles: true }));
      el.dispatchEvent(new Event('change', { bubbles: true }));
    };
    const inputs = Array.from(document.querySelectorAll('input')).filter(visible);
    const pw = inputs.find((i) => i.type === 'password');
    let user = null;
    const isUserish = (i) => ['text', 'email', 'tel', ''].includes(i.type) &&
      /user|email|mail|login|account|brugernavn|identifier|name/i.test(`${i.name} ${i.id} ${i.autocomplete} ${i.placeholder} ${i.getAttribute('aria-label') || ''}`);
    if (pw) {
      const before = inputs.slice(0, inputs.indexOf(pw)).filter((i) => ['text', 'email', 'tel', ''].includes(i.type));
      user = before.reverse().find(isUserish) || before[0] || null;
    } else {
      // Two-step logins (e.g. Google): first page only asks for the username.
      user = inputs.find((i) => i.autocomplete === 'username' || i.type === 'email') || inputs.find(isUserish) || null;
    }
    let filled = 0;
    if (user && username) { setValue(user, username); filled++; }
    if (pw && password) { setValue(pw, password); filled++; }
    if (pw && password) pw.focus();
    return filled;
  }

  return { decrypt, loginsOf, match, hostOf, fillInPage, validBlob };
})();

if (typeof self !== 'undefined') self.VaultCore = VaultCore;
