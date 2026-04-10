/**
 * gmail.js — Content script for mail.google.com
 *
 * Watches for email opens (URL hash changes + DOM mutations),
 * extracts subject + body text, sends to background for analysis,
 * and injects a result banner into the page.
 */

(function () {
  "use strict";

  let lastAnalyzedHash = "";
  let analyzeTimer = null;

  // -------------------------------------------------------------------------
  // Text extraction
  // -------------------------------------------------------------------------

  function getSubject() {
    // Gmail reading pane subject (multiple selector fallbacks)
    const selectors = [
      ".ha h2",          // full reading pane
      ".hP",             // thread list subject
      "h2.hP",
    ];
    for (const sel of selectors) {
      const el = document.querySelector(sel);
      if (el && el.innerText.trim()) return el.innerText.trim();
    }
    return "";
  }

  function getBody() {
    // .a3s.aiL is the rendered message body Gmail uses
    // When multiple emails in a thread are expanded, take all visible bodies
    const bodies = document.querySelectorAll(".a3s.aiL");
    if (!bodies.length) return "";

    const parts = [];
    bodies.forEach(el => {
      const text = el.innerText.trim();
      if (text) parts.push(text);
    });
    return parts.join("\n\n---\n\n");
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
      font-family: 'Google Sans', Roboto, Arial, sans-serif;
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

    // Auto-dismiss legitimate emails after 8 seconds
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
      font-family: 'Google Sans', Roboto, Arial, sans-serif;
      font-size: 12px;
      max-width: 280px;
      box-shadow: 0 4px 12px rgba(0,0,0,0.15);
      cursor: pointer;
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
    analyzeTimer = setTimeout(runAnalysis, 1200);
  }

  function runAnalysis() {
    const hash = window.location.hash;

    // Only run when an email is open (hash contains a message ID after #inbox/ etc.)
    const isEmailOpen = /^#[a-z]+\/[a-zA-Z0-9]+/.test(hash);
    if (!isEmailOpen) {
      removeBanner();
      lastAnalyzedHash = "";
      return;
    }

    if (hash === lastAnalyzedHash) return;
    lastAnalyzedHash = hash;

    const text = extractEmailText();
    if (!text || text.length < 20) return;

    chrome.runtime.sendMessage(
      { action: "analyzeEmail", text },
      result => {
        if (chrome.runtime.lastError) return; // Extension context invalidated
        if (result) showBanner(result);
      }
    );
  }

  // -------------------------------------------------------------------------
  // Observers
  // -------------------------------------------------------------------------

  // 1. Hash change (Gmail SPA navigation)
  window.addEventListener("hashchange", () => scheduleAnalysis());

  // 2. MutationObserver to catch email body loading after URL change
  const observer = new MutationObserver(() => {
    const hash = window.location.hash;
    if (hash !== lastAnalyzedHash && /^#[a-z]+\/[a-zA-Z0-9]+/.test(hash)) {
      scheduleAnalysis();
    }
  });

  observer.observe(document.body, { childList: true, subtree: true });

  // 3. Initial check (page might already show an email on load)
  scheduleAnalysis();
})();
