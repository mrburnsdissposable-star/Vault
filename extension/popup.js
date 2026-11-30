'use strict';

const DA = (navigator.language || '').toLowerCase().startsWith('da');
const T = DA ? {
  unlock: 'Lås op', master: 'Hovedadgangskode', wrong: 'Forkert hovedadgangskode. Prøv igen.', working: 'Låser op…',
  noVault: 'Der er ingen boks endnu. Åbn hele Vault, og opret eller gendan din boks.', open: 'Åbn hele Vault',
  forSite: 'Til denne side', all: 'Alle logins', search: 'Søg', fill: 'Udfyld', none: 'Ingen logins til denne side.',
  copied: 'Kopieret. Udklipsholderen bliver tømt om 30 sekunder.', filled: 'Udfyldt', nofields: 'Der blev ikke fundet nogen loginfelter på siden.',
  cantFill: 'Vault kan ikke udfylde på denne side.', copyUser: 'Kopiér brugernavn', copyPw: 'Kopiér adgangskode', lock: 'Lås',
  shortcut: 'Tip: Tryk Ctrl+Shift+L på en loginside for at udfylde med det samme.',
} : {
  unlock: 'Unlock', master: 'Master password', wrong: 'Wrong master password. Try again.', working: 'Unlocking…',
  noVault: 'No vault yet. Open the full Vault to create or restore your vault.', open: 'Open full Vault',
  forSite: 'For this site', all: 'All logins', search: 'Search', fill: 'Fill', none: 'No logins for this site.',
  copied: 'Copied. Clipboard clears in 30 seconds.', filled: 'Filled in', nofields: 'No login fields found on this page.',
  cantFill: 'Vault can\'t fill in on this page.', copyUser: 'Copy username', copyPw: 'Copy password', lock: 'Lock',
  shortcut: 'Tip: press Ctrl+Shift+L on a login page to fill in right away.',
};

const $ = (s) => document.querySelector(s);
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const main = $('#main');
const PALETTE = ['#0f766e', '#2563eb', '#7c3aed', '#db2777', '#ea580c', '#16a34a', '#0891b2', '#4f46e5', '#b45309', '#be123c'];
const ICON_USER = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="8" r="4"/><path d="M4 21a8 8 0 0 1 16 0"/></svg>';
const ICON_KEY = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="8" cy="15" r="4"/><path d="m10.8 12.2 9.2-9.2M17 6l3 3M14 9l2 2"/></svg>';

$('#open').textContent = T.open;
$('#open').onclick = () => { chrome.tabs.create({ url: chrome.runtime.getURL('app/index.html') }); window.close(); };
$('#lock').title = T.lock;
$('#lock').onclick = async () => { await chrome.storage.session.remove('unlocked'); render(); };

let tab = null;

function toast(msg) {
  const el = document.createElement('div'); el.className = 'toast'; el.textContent = msg;
  document.body.appendChild(el); setTimeout(() => el.remove(), 2200);
}

async function copy(text) {
  try {
    await navigator.clipboard.writeText(text);
    toast(T.copied);
    // The popup closes quickly, so the background worker clears the clipboard after 30 seconds.
    chrome.runtime.sendMessage({ type: 'clear-clipboard-later' });
  } catch (_) {}
}

function avatar(l) {
  const name = (l.title || '?').trim();
  let h = 0; for (const c of name.toLowerCase()) h = (h * 31 + c.charCodeAt(0)) >>> 0;
  return `<div class="av" style="background:${PALETTE[h % PALETTE.length]}">${esc([...name][0] || '?')}</div>`;
}

async function fill(l) {
  if (!tab || !tab.id || !/^https?:/.test(tab.url || '')) { toast(T.cantFill); return; }
  try {
    const [res] = await chrome.scripting.executeScript({ target: { tabId: tab.id }, func: VaultCore.fillInPage, args: [l.username, l.password] });
    if (res && res.result) { window.close(); } else toast(T.nofields);
  } catch (_) { toast(T.cantFill); }
}

function rows(list) {
  if (!list.length) return '';
  return `<div class="list">${list.map((l, i) => `
    <div class="row" data-i="${i}">${avatar(l)}
      <div class="meta" data-act="fill"><div class="t">${esc(l.title || VaultCore.hostOf(l.url))}</div><div class="s">${esc(l.username)}</div></div>
      ${l.username ? `<button class="icon" data-act="user" title="${T.copyUser}" aria-label="${T.copyUser}">${ICON_USER}</button>` : ''}
      ${l.password ? `<button class="icon" data-act="pw" title="${T.copyPw}" aria-label="${T.copyPw}">${ICON_KEY}</button>` : ''}
      <button class="fill" data-act="fill">${T.fill}</button>
    </div>`).join('')}</div>`;
}
function bindRows(container, list) {
  container.querySelectorAll('.row').forEach((r) => {
    const l = list[+r.dataset.i];
    r.querySelectorAll('[data-act]').forEach((b) => b.onclick = () => {
      if (b.dataset.act === 'fill') fill(l);
      else if (b.dataset.act === 'user') copy(l.username);
      else copy(l.password);
    });
  });
}

async function render() {
  [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const { vault } = await chrome.storage.local.get('vault');
  let { unlocked } = await chrome.storage.session.get('unlocked');
  if (unlocked && Date.now() > unlocked.until) { await chrome.storage.session.remove('unlocked'); unlocked = null; }
  $('#lock').hidden = !unlocked;

  if (!vault) { main.innerHTML = `<p class="hint">${T.noVault}</p>`; return; }
  if (!unlocked) return renderUnlock(vault);

  // Using the popup counts as activity: extend the auto-lock window.
  unlocked.until = Date.now() + unlocked.lockMs;
  chrome.storage.session.set({ unlocked });

  const matches = VaultCore.match(unlocked.logins, tab && tab.url);
  main.innerHTML = `
    <div class="section">${T.forSite}</div>
    <div id="matches">${matches.length ? rows(matches) : `<div class="list"><div class="empty">${T.none}</div></div>`}</div>
    <div class="section">${T.all}</div>
    <input id="q" type="search" placeholder="${T.search}" autocomplete="off">
    <div id="all" style="margin-top:8px"></div>
    <p class="hint">${T.shortcut}</p>`;
  bindRows($('#matches'), matches);
  const draw = () => {
    const q = $('#q').value.trim().toLowerCase();
    const list = unlocked.logins.filter((l) => !q || `${l.title} ${l.username} ${l.url}`.toLowerCase().includes(q)).slice(0, 50);
    $('#all').innerHTML = rows(list); bindRows($('#all'), list);
  };
  $('#q').oninput = draw; draw();
  (matches.length ? null : $('#q'))?.focus();
}

function renderUnlock(vault) {
  main.innerHTML = `<form id="f"><input id="pw" type="password" placeholder="${T.master}" autocomplete="current-password" autofocus>
    <p class="err" id="err"></p><button class="btn" id="go">${T.unlock}</button></form>`;
  const pw = $('#pw'); pw.focus();
  $('#f').onsubmit = async (e) => {
    e.preventDefault();
    const go = $('#go'); go.disabled = true; go.textContent = T.working; $('#err').textContent = '';
    try {
      const data = await VaultCore.decrypt(JSON.parse(vault), pw.value);
      const lockMs = ((data.settings && data.settings.autoLockMin) || 5) * 60000;
      await chrome.storage.session.set({ unlocked: { logins: VaultCore.loginsOf(data), lockMs, until: Date.now() + lockMs } });
      render();
    } catch (_) {
      go.disabled = false; go.textContent = T.unlock; $('#err').textContent = T.wrong; pw.select();
    }
  };
}

render();
