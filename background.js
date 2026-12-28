// CyberOps Bench — Manifest V3 Service Worker (Zero Permissions, 100% Offline)
chrome.action.onClicked.addListener(() => {
  chrome.tabs.create({
    url: chrome.runtime.getURL("index.html")
  });
});
