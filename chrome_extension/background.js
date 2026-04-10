/**
 * background.js — Service Worker
 *
 * Receives "analyzeEmail" messages from content scripts,
 * calls the local Flask API, and stores the result so the
 * popup can display it.
 */

const API_URL = "http://localhost:5000/predict";

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.action === "analyzeEmail") {
    analyzeEmail(message.text, sender.tab?.id)
      .then(result => sendResponse(result))
      .catch(err => sendResponse({ error: err.message }));

    // Return true to keep the message channel open for async response
    return true;
  }

  if (message.action === "getResult") {
    chrome.storage.session.get("lastResult", data => {
      sendResponse(data.lastResult || null);
    });
    return true;
  }
});

async function analyzeEmail(text, tabId) {
  let result;

  try {
    const response = await fetch(API_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text })
    });

    if (!response.ok) {
      const err = await response.json().catch(() => ({}));
      throw new Error(err.error || `API returned ${response.status}`);
    }

    result = await response.json();
    result.apiError = null;

  } catch (err) {
    console.error("[PhishingDetector] API error:", err.message);
    result = {
      error: err.message,
      apiError: true
    };
  }

  // Store result keyed by tab so popup can retrieve it
  await chrome.storage.session.set({
    lastResult: result,
    lastTabId: tabId
  });

  // Update extension badge
  updateBadge(result, tabId);

  return result;
}

function updateBadge(result, tabId) {
  if (!tabId) return;

  if (result.apiError || result.error) {
    chrome.action.setBadgeText({ text: "!", tabId });
    chrome.action.setBadgeBackgroundColor({ color: "#888888", tabId });
    return;
  }

  const badges = {
    0: { text: "OK",  color: "#28a745" },
    1: { text: "⚠",   color: "#dc3545" },
    2: { text: "AI",  color: "#fd7e14" }
  };

  const badge = badges[result.label] ?? { text: "?", color: "#888888" };
  chrome.action.setBadgeText({ text: badge.text, tabId });
  chrome.action.setBadgeBackgroundColor({ color: badge.color, tabId });
}
