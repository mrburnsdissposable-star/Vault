/* Background worker: auto-lock and the Ctrl+Shift+L fill shortcut.
 * Unlocked logins live only in chrome.storage.session (memory, never written to disk). */
'use strict';
importScripts('core.js');

// Content scripts must never read the unlocked logins.
chrome.storage.session.setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' }).catch(() => {});

async function getUnlocked() {
  const { unlocked } = await chrome.storage.session.get('unlocked');
  if (!unlocked) return null;
  if (Date.now() > unlocked.until) { await chrome.storage.session.remove('unlocked'); return null; }
  return unlocked;
}

chrome.alarms.create('autolock', { periodInMinutes: 1 });
chrome.alarms.onAlarm.addListener(async (a) => { if (a.name === 'autolock') await getUnlocked(); });

// Lock when the vault changes (edited in the full app, restored, or deleted).
chrome.storage.onChanged.addListener((changes, area) => {
  if (area === 'local' && changes.vault) chrome.storage.session.remove('unlocked');
});

chrome.commands.onCommand.addListener(async (command, tab) => {
  if (command !== 'fill-login' || !tab || !tab.id) return;
  const unlocked = await getUnlocked();
  const matches = unlocked ? VaultCore.match(unlocked.logins, tab.url) : [];
  if (matches.length === 1) {
    await chrome.scripting.executeScript({ target: { tabId: tab.id }, func: VaultCore.fillInPage, args: [matches[0].username, matches[0].password] });
    return;
  }
  // Locked, several matches or none: let the user choose in the popup.
  try { await chrome.action.openPopup(); } catch (_) {}
});

// Clear the clipboard 30 seconds after a copy, even though the popup has closed by then.
chrome.runtime.onMessage.addListener((msg, sender) => {
  if (sender.id !== chrome.runtime.id || !msg || msg.type !== 'clear-clipboard-later') return;
  chrome.alarms.create('clipclear', { when: Date.now() + 30000 });
});
chrome.alarms.onAlarm.addListener(async (a) => {
  if (a.name !== 'clipclear') return;
  try {
    if (!(await chrome.offscreen.hasDocument())) {
      await chrome.offscreen.createDocument({ url: 'offscreen.html', reasons: ['CLIPBOARD'], justification: 'Clear a copied password from the clipboard' });
    }
    await chrome.runtime.sendMessage({ type: 'clear-clipboard' });
  } catch (_) {}
  setTimeout(() => chrome.offscreen.closeDocument().catch(() => {}), 1000);
});
