/**
 * outlook.js — Content script for Outlook Web
 * Supports: outlook.live.com, outlook.office.com, outlook.office365.com
 *
 * Watches for email opens via URL changes and DOM mutations,
 * extracts subject + body, sends to background for analysis,
 * and injects a result banner.
 */

(function () {
  "use strict";

  let lastAnalyzedUrl = "";
  let analyzeTimer = null;

  // -------------------------------------------------------------------------
  // Text extraction
  // -------------------------------------------------------------------------

  function getSubject() {
    const selectors = [
      // Outlook new UI
      "[data-testid='subject']",
      "[aria-label='Message subject']",
      // Reading pane heading
      ".subject",
      "div[role='heading']",
      // Fallback: any h1/h2 in reading pane
      ".ReadingPaneContent h1",
      ".ReadingPaneContent h2",
    ];
    for (const sel of selectors) {
      const el = document.querySelector(sel);
      if (el && el.innerText.trim()) return el.innerText.trim();
    }
    return "";
  }

  function getBody() {
    const selectors = [
      // Outlook new web (OWA / New Outlook)
      "[data-testid='message-body-content']",
      "[aria-label='Message body']",
      // Classic OWA reading pane
      ".ReadingPaneContent [role='document']",
      ".ReadingPaneContent .allowTextSelection",
      // Outlook Live
      "[id^='UniqueMessageBody']",
      // Generic fallback
      ".message-body",
      ".body-content",
    ];
    for (const sel of selectors) {
      const el = document.querySelector(sel);
      if (el && el.innerText.trim().length > 20) {
        return el.innerText.trim();
      }
    }
    return "";
  }

  function extractEmailText() {
    const subject = getSubject();
    const body = getBody();
    if (!body) return null;
    return subject ? `${subject}\n\n${body}` : body;
  }

  // -------------------------------------------------------------------------
  // Banner UI
  // -------------------------------------------------------------------------

  const STYLES = {
    0: { bg: "#d4edda", border: "#28a745", color: "#155724", label: "Legitimate",            icon: "✅" },
    1: { bg: "#f8d7da", border: "#dc3545", color: "#721c24", label: "Phishing",               icon: "🚨" },
    2: { bg: "#fff3cd", border: "#fd7e14", color: "#6d4c00", label: "AI-Generated Phishing",  icon: "⚠️" },
  };

  function removeBanner() {
    const old = document.getElementById("phishing-detector-banner");
    if (old) old.remove();
  }

  function showBanner(result) {
    removeBanner();

    if (result.error || result.apiError) {
      showErrorBanner(result.error || "Could not connect to Phishing Detector API. Is it running?");
      return;
    }

    const s = STYLES[result.label] ?? STYLES[0];
    const topReasons = (result.reasons || []).slice(0, 3);

    const banner = document.createElement("div");
    banner.id = "phishing-detector-banner";
    banner.style.cssText = `
      position: fixed;
      top: 64px;
      right: 20px;
      z-index: 99999;
      background: ${s.bg};
      border: 2px solid ${s.border};
      color: ${s.color};
      padding: 12px 16px;
      border-radius: 10px;
      font-family: 'Segoe UI', Arial, sans-serif;
      font-size: 13px;
      max-width: 320px;
      box-shadow: 0 4px 16px rgba(0,0,0,0.18);
      cursor: pointer;
      line-height: 1.5;
    `;

    const reasonHtml = topReasons.length
      ? `<ul style="margin:6px 0 0 16px;padding:0;font-size:11px;opacity:0.85">
           ${topReasons.map(r => `<li>${r}</li>`).join("")}
         </ul>`
      : "";

    banner.innerHTML = `
      <div style="display:flex;justify-content:space-between;align-items:center">
        <span style="font-weight:700;font-size:14px">${s.icon} ${s.label}</span>
        <span style="font-size:11px;opacity:0.7;cursor:pointer" id="phish-close">✕</span>
      </div>
      <div style="margin-top:4px">Confidence: <strong>${result.confidence}%</strong></div>
      ${reasonHtml}
      <div style="font-size:10px;margin-top:8px;opacity:0.6">Click icon for full report</div>
    `;

    banner.querySelector("#phish-close").addEventListener("click", e => {
      e.stopPropagation();
      removeBanner();
    });

    document.body.appendChild(banner);

    if (result.label === 0) {
      setTimeout(removeBanner, 8000);
    }
  }

  function showErrorBanner(msg) {
    const banner = document.createElement("div");
    banner.id = "phishing-detector-banner";
    banner.style.cssText = `
      position: fixed;
      top: 64px;
      right: 20px;
      z-index: 99999;
      background: #f0f0f0;
      border: 2px solid #888;
      color: #333;
      padding: 10px 14px;
      border-radius: 10px;
      font-family: 'Segoe UI', Arial, sans-serif;
      font-size: 12px;
      max-width: 280px;
      box-shadow: 0 4px 12px rgba(0,0,0,0.15);
    `;
    banner.innerHTML = `
      <strong>🔌 Phishing Detector</strong>
      <div style="margin-top:4px;opacity:0.8">${msg}</div>
    `;
    banner.addEventListener("click", removeBanner);
    document.body.appendChild(banner);
    setTimeout(removeBanner, 12000);
  }

  // -------------------------------------------------------------------------
  // Analysis trigger
  // -------------------------------------------------------------------------

  function scheduleAnalysis() {
    clearTimeout(analyzeTimer);
    analyzeTimer = setTimeout(runAnalysis, 1500);
  }

  function runAnalysis() {
    const url = window.location.href;

    // Outlook URL contains message ID when email is open
    const isEmailOpen =
      url.includes("/id/") ||
      url.includes("/item/") ||
      url.includes("ItemID=") ||
      url.includes("MessageId=");

    if (!isEmailOpen) {
      removeBanner();
      lastAnalyzedUrl = "";
      return;
    }

    if (url === lastAnalyzedUrl) return;
    lastAnalyzedUrl = url;

    const text = extractEmailText();
    if (!text || text.length < 20) {
      // Body may not have rendered yet — retry once
      setTimeout(runAnalysis, 1500);
      return;
    }

    chrome.runtime.sendMessage(
      { action: "analyzeEmail", text },
      result => {
        if (chrome.runtime.lastError) return;
        if (result) showBanner(result);
      }
    );
  }

  // -------------------------------------------------------------------------
  // Observers
  // -------------------------------------------------------------------------

  // Watch for URL changes (Outlook is a SPA)
  let previousUrl = location.href;
  const urlObserver = new MutationObserver(() => {
    if (location.href !== previousUrl) {
      previousUrl = location.href;
      scheduleAnalysis();
    }
  });
  urlObserver.observe(document, { subtree: true, childList: true });

  // Also watch for reading pane content changes
  const bodyObserver = new MutationObserver(() => {
    const url = window.location.href;
    if (url !== lastAnalyzedUrl) {
      scheduleAnalysis();
    }
  });

  // Start observing once body is available
  if (document.body) {
    bodyObserver.observe(document.body, { childList: true, subtree: true });
  } else {
    document.addEventListener("DOMContentLoaded", () => {
      bodyObserver.observe(document.body, { childList: true, subtree: true });
    });
  }

  // Initial check
  scheduleAnalysis();
})();
