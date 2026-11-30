'use strict';
chrome.runtime.onMessage.addListener((msg, sender) => {
  if (sender.id !== chrome.runtime.id || !msg || msg.type !== 'clear-clipboard') return;
  const t = document.getElementById('t');
  t.value = ' ';
  t.select();
  document.execCommand('copy');
});
