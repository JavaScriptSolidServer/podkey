/**
 * Podkey - Signing Approval Popup
 * Presents signing requests to the user for explicit approval/denial.
 *
 * Security contract:
 *   - Read requestId/origin/action/preview from the query string.
 *   - On a choice: chrome.runtime.sendMessage(
 *       { type: 'APPROVE_SIGNING', requestId, approved: <bool>, trust: <bool> }).
 *   - Closing the popup (beforeunload) or pressing Escape sends approved:false.
 *   - A 60-second auto-deny countdown denies if the user does nothing.
 *   - While open it pings the worker (APPROVAL_KEEPALIVE) every 20 seconds.
 *   - A brief anti-clickjacking grace delay keeps Approve disabled on initial paint.
 *
 * All origin and payload strings come from web pages and are written strictly
 * via textContent, never innerHTML.
 */

import { summarizePreview } from '../src/event-preview.js';

const APPROVAL_TIMEOUT_MS = 60_000;
const APPROVE_GRACE_MS = 350;

const params = new URLSearchParams(window.location.search);
const requestId = params.get('id');
const origin = params.get('origin') || 'Unknown';
const action = params.get('action') || 'sign';
const preview = params.get('preview') || '';

// One-shot guard: the decision is sent exactly once, whichever path fires
// first (button click, Escape, auto-deny timeout, or window close).
let decisionSent = false;

function sendDecision (approved, trust = false) {
  if (decisionSent) return;
  decisionSent = true;
  chrome.runtime.sendMessage({
    type: 'APPROVE_SIGNING',
    requestId,
    approved,
    // always sent: the worker trusts the site only for an explicit true
    trust: approved && trust === true
  });
}

// An open prompt keeps the service worker alive, as the spend window does, so a
// slow decision is not lost to the worker being stopped.
const KEEPALIVE_MS = 20_000;
const keepalive = setInterval(() => {
  if (decisionSent) {
    clearInterval(keepalive);
    return;
  }
  chrome.runtime.sendMessage({ type: 'APPROVAL_KEEPALIVE', requestId }).catch?.(() => {});
}, KEEPALIVE_MS);

// ---- Populate UI (textContent only — never innerHTML for untrusted data) ----

document.getElementById('origin').textContent = origin;
document.getElementById('action').textContent = action;

const summary = summarizePreview(preview);
const previewWrap = document.getElementById('previewWrap');
const summaryList = document.getElementById('summaryList');
const previewEl = document.getElementById('preview');
const rawDetails = document.getElementById('rawDetails');

if (summary) {
  previewWrap.hidden = false;
  previewEl.textContent = summary.rawText;

  if (summary.rows.length > 0) {
    summaryList.hidden = false;
    summaryList.replaceChildren();
    for (const row of summary.rows) {
      const wrap = document.createElement('div');
      wrap.className = 'summary-row';
      const dt = document.createElement('dt');
      dt.textContent = row.label;
      const dd = document.createElement('dd');
      dd.textContent = row.value;
      if (row.mono) dd.className = 'mono';
      wrap.append(dt, dd);
      summaryList.appendChild(wrap);
    }
  } else {
    summaryList.hidden = true;
    rawDetails.open = true;
  }
}

// ---- Trust checkbox & dynamic Approve label ----

const trustCheckbox = document.getElementById('trustSite');
const trustDesc = document.getElementById('trustDesc');
const approveBtn = document.getElementById('approve');
const denyBtn = document.getElementById('deny');

function syncApproveLabel () {
  const willTrust = trustCheckbox.checked;
  approveBtn.textContent = willTrust ? 'Approve & trust' : 'Approve once';
  trustDesc.textContent = willTrust
    ? 'Future requests from this site will be signed automatically. You can revoke it anytime under Sites in Podkey.'
    : 'Only this single request will be allowed. Podkey will ask again next time.';
}

trustCheckbox.addEventListener('change', syncApproveLabel);
// Some prompts have no single request to approve; they offer trust or nothing.
if (params.get('once') === '0') {
  trustCheckbox.checked = true;
  trustCheckbox.disabled = true;
}
syncApproveLabel();

// Brief anti-clickjacking grace period before Approve can be clicked.
setTimeout(() => {
  if (!decisionSent) approveBtn.disabled = false;
}, APPROVE_GRACE_MS);

// ---- Buttons & keyboard ----

approveBtn.addEventListener('click', () => {
  sendDecision(true, trustCheckbox.checked);
  window.close();
});

denyBtn.addEventListener('click', () => {
  sendDecision(false, false);
  window.close();
});

window.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') {
    e.preventDefault();
    sendDecision(false, false);
    window.close();
  }
});

// Closing the popup without choosing is a denial.
window.addEventListener('beforeunload', () => {
  sendDecision(false, false);
});

// ---- 60-second auto-deny countdown (lightweight 250ms tick) ----

const countdownEl = document.getElementById('countdown');
const barEl = document.getElementById('timeoutBar');
const startedAt = Date.now();

function tickCountdown () {
  if (decisionSent) return;

  const elapsed = Date.now() - startedAt;
  const remainingMs = Math.max(0, APPROVAL_TIMEOUT_MS - elapsed);
  const remainingSec = Math.ceil(remainingMs / 1000);
  const fraction = remainingMs / APPROVAL_TIMEOUT_MS;

  countdownEl.textContent = String(remainingSec);
  barEl.style.width = `${(fraction * 100).toFixed(2)}%`;
  barEl.classList.toggle('urgent', remainingSec <= 10);

  if (remainingMs <= 0) {
    sendDecision(false, false);
    window.close();
    return;
  }

  setTimeout(tickCountdown, 250);
}

tickCountdown();
