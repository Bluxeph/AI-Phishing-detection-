/**
 * popup.js — Extension popup controller
 *
 * 1. Pings the Flask API to show online/offline status
 * 2. Retrieves the last analysis result from session storage
 * 3. Renders the result in the popup UI
 */

const API_HEALTH_URL = "http://localhost:5000/health";

// -------------------------------------------------------------------------
// UI helpers
// -------------------------------------------------------------------------

function showState(name) {
  ["idle", "error", "result"].forEach(s => {
    document.getElementById(`state-${s}`).classList.add("hidden");
  });
  document.getElementById(`state-${name}`).classList.remove("hidden");
}

function setBar(index, pct) {
  const bar = document.getElementById(`bar-${index}`);
  const label = document.getElementById(`pct-${index}`);
  if (bar) bar.style.width = `${pct}%`;
  if (label) label.textContent = `${pct}%`;
}

function renderResult(result) {
  const classNames = ["legitimate", "traditional_phishing", "ai_phishing"];
  const badgeLabels = {
    0: "✅ Legitimate",
    1: "🚨 Phishing",
    2: "⚠️ AI-Generated Phishing",
  };
  const badgeClasses = {
    0: "badge-legit",
    1: "badge-phish",
    2: "badge-ai",
  };

  const badge = document.getElementById("result-badge");
  badge.textContent = badgeLabels[result.label] ?? "Unknown";
  badge.className = `badge ${badgeClasses[result.label] ?? ""}`;

  document.getElementById("confidence-value").textContent = `${result.confidence}%`;

  // Probability bars
  const cpc = result.confidence_per_class || {};
  [0, 1, 2].forEach(i => {
    const pct = cpc[classNames[i]] ?? 0;
    setBar(i, Math.round(pct));
  });

  // Reasons list
  const list = document.getElementById("reasons-list");
  list.innerHTML = "";
  const reasons = result.reasons || [];
  if (reasons.length === 0) {
    const li = document.createElement("li");
    li.textContent = "No signals detected.";
    list.appendChild(li);
  } else {
    reasons.forEach(r => {
      const li = document.createElement("li");
      li.textContent = r;
      list.appendChild(li);
    });
  }

  showState("result");
}

// -------------------------------------------------------------------------
// API health check
// -------------------------------------------------------------------------

async function checkApiHealth() {
  const dot = document.getElementById("api-status");
  const label = document.getElementById("api-label");

  try {
    const res = await fetch(API_HEALTH_URL, { cache: "no-store" });
    if (res.ok) {
      dot.className = "api-dot online";
      label.textContent = "API online";
      return true;
    }
  } catch {
    // fall through
  }

  dot.className = "api-dot offline";
  label.textContent = "API offline — run: python api/app.py";
  return false;
}

// -------------------------------------------------------------------------
// Main
// -------------------------------------------------------------------------

async function main() {
  const apiOnline = await checkApiHealth();

  if (!apiOnline) {
    showState("error");
    return;
  }

  // Ask background for last stored result
  chrome.runtime.sendMessage({ action: "getResult" }, result => {
    if (chrome.runtime.lastError || !result) {
      showState("idle");
      return;
    }

    if (result.error || result.apiError) {
      showState("error");
      return;
    }

    renderResult(result);
  });
}

document.addEventListener("DOMContentLoaded", main);
