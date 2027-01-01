"use strict";

// CyberOps Bench v3.0.0 — Manifest V3 Service Worker (Zero Permissions, 100% Offline)
chrome.action.onClicked.addListener(async () => {
  const targetUrl = chrome.runtime.getURL("index.html");
  try {
    const existing = await chrome.tabs.query({ url: targetUrl + "*" });
    if (existing && existing.length > 0 && existing[0].id !== undefined) {
      await chrome.tabs.update(existing[0].id, { active: true });
      if (existing[0].windowId !== undefined) {
        await chrome.windows.update(existing[0].windowId, { focused: true });
      }
      return;
    }
  } catch (_) {
    // Graceful fallback if tab query filter is unavailable
  }
  await chrome.tabs.create({ url: targetUrl });
});
