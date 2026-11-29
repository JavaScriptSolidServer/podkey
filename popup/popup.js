/**
 * Podkey - Popup UI Logic
 */
import {
  PASSKEY_CONFIG_KEY,
  createPasskey,
  deriveNostrKey,
  fromBase64Url,
  getPasskeyPrf,
  newPasskeySalt,
  toBase64Url,
  unwrapPrivateKey,
  wrapPrivateKey
} from '../src/passkey.js';
import { equalBytes } from '@noble/ciphers/utils.js';
import { hexToBytes } from '@noble/hashes/utils';
import { hexToNsec } from '../src/keyformat.js';
import * as sidestrSettings from '../src/sidestr/settings.js';
import {
  changeSite,
  evaluatePassphrasePair,
  evaluatePrivateKeyInput,
  extractWebOrigin,
  finishDerivedIdentity,
  formatIdentity,
  loadSiteState,
  readLegacyKey,
  sealLegacy,
  storeWrappedPasskey,
  unlockForExport
} from './popup-helpers.js';

// Set DEBUG=true to log identity material (public key / DID) for local
// debugging. Off by default so the popup never prints the user's pubkey.
const DEBUG = false;

// UI State
let currentScreen = 'setup';
let currentStatus = null;
let selectedIdentityFormat = 'hex';
let activeMainTab = 'identity';
let resetReturnScreen = 'main';
let activeTabOrigin = null;

// Export screen state (cleared immediately on exit)
let exportKeyHex = null;
let exportFormat = 'nsec';
let exportRevealed = false;

// A derived identity waiting on the backup acknowledgment. Nothing is
// persisted until the user confirms the backup, so abandoning this screen
// (cancel or closing the window) leaves no partial state anywhere.
let pendingDerivedIdentity = null;

const MAIN_TABS = [
  { id: 'identity', tab: 'tabIdentity', panel: 'panelIdentity' },
  { id: 'sites', tab: 'tabSites', panel: 'panelSites' },
  { id: 'settings', tab: 'tabSettings', panel: 'panelSettings' }
];

/**
 * Show the version quietly at the foot of every screen: the manifest's version,
 * plus the commit CI built it from when the package carries build.json.
 */
async function showVersion () {
  const el = document.getElementById('version');
  if (!el) return;
  const version = chrome.runtime.getManifest().version;
  el.textContent = `v${version}`;
  el.title = `Podkey ${version}`;
  try {
    const res = await fetch(chrome.runtime.getURL('build.json'));
    if (!res.ok) return;
    const build = await res.json();
    if (typeof build.commit !== 'string' || !/^[0-9a-f]{7,40}$/.test(build.commit)) return;
    el.textContent = `v${version} · ${build.commit.slice(0, 7)}`;
    el.title = `Podkey ${version}, built from ${build.commit}${build.built ? ` on ${build.built}` : ''}`;
  } catch {
    // no build.json: a source build, version alone
  }
}

// Initialize
document.addEventListener('DOMContentLoaded', async () => {
  showVersion();
  if (await inOwnWindow()) document.body.classList.add('own-window');
  await checkKeypairStatus();
  setupEventListeners();

  // When relaunched as a dedicated passkey window (?flow=…), start the
  // requested ceremony only once this window has focus (WebAuthn refuses an
  // unfocused document with the same NotAllowedError as a cancel).
  const handler = FLOW_HANDLERS[new URLSearchParams(location.search).get('flow')];
  if (handler) {
    showFlowStatus('Getting your passkey ready…');
    await whenFocused();
    handler();
  }
});

const FLOW_HANDLERS = {
  create: () => handleCreatePasskeyIdentity(),
  enable: () => handleEnablePasskeyUnlock(),
  unlock: () => handlePasskeyUnlock(),
  export: () => handleDerivedExport()
};

const send = (message) => chrome.runtime.sendMessage(message);
const readSessionKey = async () => (await chrome.storage.session.get(['podkey_private_key'])).podkey_private_key;

/** Resolve once this document has focus (at once if it already has). */
function whenFocused () {
  if (document.hasFocus()) return Promise.resolve();
  return new Promise(resolve => window.addEventListener('focus', () => resolve(), { once: true }));
}

/**
 * Inline status banner at the top of the window for passkey ceremonies,
 * confirmations, and recoverable errors.
 */
function showFlowStatus (text, { error = false, retry = null, dismissible = false } = {}) {
  const box = document.getElementById('flowStatus');
  document.getElementById('flowStatusText').textContent = text;
  box.classList.toggle('error', error);
  box.hidden = false;
  const dismissBtn = document.getElementById('flowDismissBtn');
  dismissBtn.hidden = !dismissible;
  const btn = document.getElementById('flowRetryBtn');
  btn.hidden = !retry;
  btn.onclick = retry ? () => { btn.hidden = true; retry(); } : null;
}

function hideFlowStatus () {
  document.getElementById('flowStatus').hidden = true;
}

function setFieldError (errorId, message, inputIds = []) {
  const el = document.getElementById(errorId);
  if (!el) return;
  if (message) {
    el.textContent = message;
    el.hidden = false;
  } else {
    el.textContent = '';
    el.hidden = true;
  }
  for (const id of inputIds) {
    const input = document.getElementById(id);
    if (input) input.setAttribute('aria-invalid', message ? 'true' : 'false');
  }
}

/** Whether this page runs in one of Podkey's own popup windows, not the toolbar popup. */
async function inOwnWindow () {
  try {
    return (await chrome.windows.getCurrent()).type === 'popup';
  } catch {
    return false;
  }
}

/**
 * A window Podkey opened only so the person could unlock closes itself once
 * unlocked, handing focus back to the site that asked.
 */
async function closeIfUnlockWindow () {
  if (await inOwnWindow()) setTimeout(() => window.close(), 700);
}

/**
 * Run a WebAuthn ceremony in a context that survives losing focus.
 */
async function runPasskeyFlow (flow, handler) {
  if (await inOwnWindow()) {
    await handler();
    return;
  }
  await chrome.windows.create({
    url: chrome.runtime.getURL(`popup/popup.html?flow=${flow}`),
    type: 'popup',
    width: 420,
    height: 620,
    focused: true
  });
  window.close();
}

/**
 * Check if keypair exists and show appropriate screen.
 */
async function checkKeypairStatus () {
  try {
    const response = await chrome.runtime.sendMessage({ type: 'GET_KEYPAIR_STATUS' });
    if (DEBUG) console.log('[Podkey Popup] Keypair status response:', response);

    const state = response.state || (response.exists ? 'unlocked' : 'none');
    // A key an older Podkey left unencrypted, and nothing else: the person has
    // to export or seal it before it is lost or left on disk. Where a vault or
    // passkey identity exists the screen is not shown, because its only way out
    // deletes those too.
    if (response.legacyPlaintextKey && state === 'none') {
      showLegacyScreen(response);
      return;
    }
    if (state === 'unlocked') {
      await showMainScreen(response);
    } else if (state === 'locked') {
      await showUnlockScreen(response);
    } else {
      showSetupScreen();
    }
  } catch (error) {
    console.error('[Podkey Popup] Error checking keypair status:', error);
    showSetupScreen();
  }
}

function hideAllScreens () {
  clearExportState();
  document.querySelectorAll('.screen').forEach(screen => {
    screen.hidden = true;
  });
}

function resetPasswordToggle (inputId) {
  const input = document.getElementById(inputId);
  if (input) {
    input.type = 'password';
    input.setAttribute('aria-invalid', 'false');
  }
  const btn = document.querySelector(`.input-toggle[data-toggle-for="${inputId}"]`);
  if (btn) {
    btn.textContent = 'Show';
    btn.setAttribute('aria-pressed', 'false');
  }
}

function showSetupScreen () {
  hideAllScreens();
  currentStatus = null;
  document.getElementById('setupScreen').hidden = false;
  currentScreen = 'setup';
}

function showLegacyScreen (status) {
  hideAllScreens();
  hideFlowStatus();
  currentStatus = status || null;
  document.getElementById('legacyPassphrase').value = '';
  document.getElementById('legacyPassphraseConfirm').value = '';
  resetPasswordToggle('legacyPassphrase');
  resetPasswordToggle('legacyPassphraseConfirm');
  setFieldError('legacyError', null, ['legacyPassphrase', 'legacyPassphraseConfirm']);
  document.getElementById('legacyScreen').hidden = false;
  currentScreen = 'legacy';
  document.getElementById('legacyPassphrase').focus();
}

async function handleLegacySeal () {
  const pass = document.getElementById('legacyPassphrase').value;
  const confirm = document.getElementById('legacyPassphraseConfirm').value;
  const btn = document.getElementById('legacySealBtn');
  const original = btn.textContent;
  setFieldError('legacyError', null, ['legacyPassphrase', 'legacyPassphraseConfirm']);
  try {
    btn.textContent = 'Sealing…';
    btn.disabled = true;
    await sealLegacy(pass, confirm, { send });
    document.getElementById('legacyPassphrase').value = '';
    document.getElementById('legacyPassphraseConfirm').value = '';
    await checkKeypairStatus();
  } catch (error) {
    setFieldError('legacyError', error.message || 'Could not seal the key.', ['legacyPassphrase', 'legacyPassphraseConfirm']);
  } finally {
    btn.textContent = original;
    btn.disabled = false;
  }
}

function showPasskeyConfirmScreen () {
  hideAllScreens();
  hideFlowStatus();
  document.getElementById('passkeyConfirmScreen').hidden = false;
  currentScreen = 'passkeyConfirm';
}

async function getPasskeyConfig () {
  const { [PASSKEY_CONFIG_KEY]: config } = await chrome.storage.local.get([PASSKEY_CONFIG_KEY]);
  return config || null;
}

function updateGenerateChecklist () {
  const pass = document.getElementById('generatePassphrase').value;
  const confirm = document.getElementById('generatePassphraseConfirm').value;
  const { lengthOk, matchOk } = evaluatePassphrasePair(pass, confirm);
  document.getElementById('genCheckLen').classList.toggle('ok', lengthOk);
  document.getElementById('genCheckMatch').classList.toggle('ok', matchOk);
  setFieldError('generateError', null, ['generatePassphrase', 'generatePassphraseConfirm']);
}

function updateImportChecklist () {
  const key = document.getElementById('privateKeyInput').value;
  const pass = document.getElementById('importPassphrase').value;
  const confirm = document.getElementById('importPassphraseConfirm').value;
  const keyCheck = evaluatePrivateKeyInput(key);
  const { lengthOk, matchOk } = evaluatePassphrasePair(pass, confirm);
  document.getElementById('impCheckKey').classList.toggle('ok', keyCheck.valid);
  document.getElementById('impCheckLen').classList.toggle('ok', lengthOk);
  document.getElementById('impCheckMatch').classList.toggle('ok', matchOk);
  setFieldError('importError', null, ['privateKeyInput', 'importPassphrase', 'importPassphraseConfirm']);
}

function showGenerateScreen () {
  hideAllScreens();
  hideFlowStatus();
  document.getElementById('generatePassphrase').value = '';
  document.getElementById('generatePassphraseConfirm').value = '';
  resetPasswordToggle('generatePassphrase');
  resetPasswordToggle('generatePassphraseConfirm');
  updateGenerateChecklist();
  document.getElementById('generateScreen').hidden = false;
  currentScreen = 'generate';
  document.getElementById('generatePassphrase').focus();
}

async function showUnlockScreen (status) {
  hideAllScreens();
  currentStatus = status || null;
  const pk = status && status.publicKey;
  document.getElementById('unlockIdentity').textContent = pk
    ? `Unlock ${pk.slice(0, 8)}…${pk.slice(-4)}`
    : 'Enter your passphrase to unlock your key';
  document.getElementById('unlockPassphrase').value = '';
  resetPasswordToggle('unlockPassphrase');
  setFieldError('unlockError', null, ['unlockPassphrase']);

  // Await passkey config BEFORE showing the screen so derived-passkey users
  // never see a flash of the passphrase form.
  const config = await getPasskeyConfig();
  const hasPasskey = !!config;
  const isDerived = config?.mode === 'derived';
  document.getElementById('passkeyUnlockBtn').hidden = !hasPasskey;
  document.getElementById('unlockDivider').hidden = !hasPasskey || isDerived;
  document.getElementById('unlockPassphraseLabel').hidden = isDerived;
  document.getElementById('unlockPassphraseWrap').hidden = isDerived;
  document.getElementById('unlockBtn').hidden = isDerived;

  document.getElementById('unlockScreen').hidden = false;
  currentScreen = 'unlock';
  if (!hasPasskey) {
    document.getElementById('unlockPassphrase').focus();
  } else {
    document.getElementById('passkeyUnlockBtn').focus();
  }
}

function clearImportInputs () {
  document.getElementById('privateKeyInput').value = '';
  document.getElementById('importPassphrase').value = '';
  document.getElementById('importPassphraseConfirm').value = '';
  resetPasswordToggle('privateKeyInput');
  resetPasswordToggle('importPassphrase');
  resetPasswordToggle('importPassphraseConfirm');
  updateImportChecklist();
}

function showImportScreen () {
  hideAllScreens();
  hideFlowStatus();
  clearImportInputs();
  document.getElementById('importScreen').hidden = false;
  currentScreen = 'import';
  document.getElementById('privateKeyInput').focus();
}

function renderIdentityField () {
  if (!currentStatus?.publicKey) return;
  const { value, copyLabel } = formatIdentity(currentStatus.publicKey, selectedIdentityFormat);
  document.getElementById('identityValue').textContent = value;
  const copyBtn = document.getElementById('copyBtn');
  copyBtn.classList.remove('copied');
  copyBtn.querySelector('.btn-copy-label').textContent = copyLabel;
  document.querySelectorAll('[data-id-format]').forEach(btn => {
    const active = btn.dataset.idFormat === selectedIdentityFormat;
    btn.classList.toggle('active', active);
    btn.setAttribute('aria-pressed', String(active));
  });
}

function switchMainTab (tabId) {
  activeMainTab = tabId;
  for (const entry of MAIN_TABS) {
    const active = entry.id === tabId;
    const tabEl = document.getElementById(entry.tab);
    const panelEl = document.getElementById(entry.panel);
    tabEl.classList.toggle('active', active);
    tabEl.setAttribute('aria-selected', String(active));
    panelEl.hidden = !active;
  }
  if (tabId !== 'sites') {
    document.getElementById('clearAllConfirm').hidden = true;
  }
}

async function refreshCurrentSiteBar () {
  const bar = document.getElementById('currentSiteBar');
  if (!chrome.tabs?.query || (await inOwnWindow())) {
    bar.hidden = true;
    activeTabOrigin = null;
    return;
  }
  try {
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    const origin = extractWebOrigin(tabs?.[0]?.url);
    if (!origin) {
      bar.hidden = true;
      activeTabOrigin = null;
      return;
    }
    activeTabOrigin = origin;
    const site = await loadSiteState(origin, { send });
    document.getElementById('currentSiteOrigin').textContent = new URL(origin).host;
    document.getElementById('currentSiteOrigin').title = origin;
    document.getElementById('currentSiteDot').classList.toggle('trusted', site.trusted);
    const state = document.getElementById('currentSiteState');
    state.classList.toggle('trusted', site.trusted);
    state.textContent = site.stateText;
    document.getElementById('currentSiteTrustBtn').hidden = !site.showTrust;
    document.getElementById('currentSiteRevokeBtn').hidden = !site.showRevoke;
    document.getElementById('currentSiteOffToggle').checked = site.disabled;
    bar.hidden = false;
  } catch {
    bar.hidden = true;
    activeTabOrigin = null;
  }
}

/** Apply one per-site change through the worker, then redraw the strip and list. */
async function applySiteAction (action) {
  if (!activeTabOrigin) return;
  setFieldError('currentSiteError', null);
  try {
    await changeSite(action, activeTabOrigin, { send });
    // Disabling or re-enabling changes which scripts the page loads: only a reload applies it.
    document.getElementById('currentSiteReload').hidden = action !== 'disable' && action !== 'enable';
  } catch (error) {
    setFieldError('currentSiteError', error.message || 'Could not change this site.');
  }
  const reloadHidden = document.getElementById('currentSiteReload').hidden;
  await Promise.all([loadTrustedSites(), refreshCurrentSiteBar()]);
  document.getElementById('currentSiteReload').hidden = reloadHidden;
}

async function refreshPasskeySetting () {
  const config = await getPasskeyConfig();
  const isDerived = config?.mode === 'derived';
  const passkeyBtn = document.getElementById('enablePasskeyBtn');
  const removeBtn = document.getElementById('removePasskeyBtn');
  passkeyBtn.hidden = isDerived;
  passkeyBtn.textContent = config ? 'Replace' : 'Set up';
  removeBtn.hidden = !config || isDerived;
  document.getElementById('passkeySettingDesc').textContent = isDerived
    ? 'This identity is derived from your passkey.'
    : config
      ? 'Enabled. Your passphrase remains available for recovery.'
      : 'Use biometrics or a security key instead of typing your passphrase.';
}

async function showMainScreen (status) {
  hideAllScreens();
  currentStatus = status;
  document.getElementById('mainScreen').hidden = false;
  currentScreen = 'main';

  renderIdentityField();
  setFieldError('copyError', null);
  switchMainTab(activeMainTab);

  await Promise.all([
    loadTrustedSites(),
    loadSidestrSettings(),
    refreshPasskeySetting(),
    refreshCurrentSiteBar(),
    chrome.storage.local.get(['podkey_auto_sign', 'podkey_auto_lock', 'podkey_json_viewer']).then(({ podkey_auto_sign: autoSign = false, podkey_auto_lock: autoLock = false, podkey_json_viewer: jsonViewer = false }) => {
      document.getElementById('autoSignToggle').checked = autoSign;
      document.getElementById('autoLockToggle').checked = autoLock === true;
      document.getElementById('jsonViewerToggle').checked = jsonViewer === true;
    })
  ]);
}

function clearExportState () {
  exportKeyHex = null;
  exportRevealed = false;
  const valEl = document.getElementById('exportKeyValue');
  if (valEl) valEl.textContent = '••••••••••••••••••••••••••••••••';
  const pass = document.getElementById('exportPassphrase');
  if (pass) pass.value = '';
  const content = document.getElementById('exportContent');
  if (content) content.hidden = true;
  const gate = document.getElementById('exportGateForm');
  if (gate) gate.hidden = false;
}

function renderExportValue () {
  const valEl = document.getElementById('exportKeyValue');
  const revealBtn = document.getElementById('exportRevealBtn');
  const copyBtn = document.getElementById('exportCopyBtn');
  const copyLabel = copyBtn.querySelector('.btn-copy-label');

  document.querySelectorAll('[data-export-format]').forEach(btn => {
    const active = btn.dataset.exportFormat === exportFormat;
    btn.classList.toggle('active', active);
    btn.setAttribute('aria-pressed', String(active));
  });

  revealBtn.textContent = exportRevealed ? 'Hide' : 'Reveal';
  revealBtn.setAttribute('aria-pressed', String(exportRevealed));
  copyBtn.classList.remove('copied');
  copyLabel.textContent = exportFormat === 'nsec' ? 'Copy nsec' : 'Copy hex key';

  if (!exportKeyHex) {
    valEl.textContent = '••••••••••••••••••••••••••••••••';
    return;
  }
  const formatted = exportFormat === 'nsec' ? hexToNsec(exportKeyHex) : exportKeyHex;
  valEl.textContent = exportRevealed ? formatted : '••••••••••••••••••••••••••••••••';
}

/** Show the key controls. Only called with a key the person has proved they may see. */
function revealExportContent (privateKey) {
  exportKeyHex = privateKey;
  exportFormat = 'nsec';
  exportRevealed = false;
  document.getElementById('exportPassphrase').value = '';
  document.getElementById('exportGateForm').hidden = true;
  document.getElementById('exportContent').hidden = false;
  renderExportValue();
}

/**
 * Open the export screen. A vault key stays hidden behind the passphrase (or a
 * fresh passkey for a derived identity); only the legacy plaintext key, which
 * has no passphrase to ask for, is shown without the gate.
 */
async function showExportScreen (source = 'vault') {
  setFieldError('exportError', null);
  let legacyKey = null;
  let derived = false;
  if (source === 'legacy') {
    legacyKey = await readLegacyKey(chrome.storage.local);
    if (!legacyKey) {
      showFlowStatus('No unencrypted key was found to export.', { error: true, dismissible: true });
      return;
    }
  } else {
    if (!(await readSessionKey())) {
      showFlowStatus('Podkey is locked. Unlock your key first to export a backup.', { error: true, dismissible: true });
      return;
    }
    derived = (await getPasskeyConfig())?.mode === 'derived';
  }
  hideAllScreens();
  hideFlowStatus();
  document.getElementById('exportPassphraseLabel').hidden = derived;
  document.getElementById('exportPassphraseWrap').hidden = derived;
  document.getElementById('exportGateBtn').textContent = derived ? 'Confirm with your passkey' : 'Show backup key';
  document.getElementById('exportScreen').hidden = false;
  currentScreen = 'export';
  if (legacyKey) {
    revealExportContent(legacyKey);
  } else {
    renderExportValue();
    document.getElementById(derived ? 'exportGateBtn' : 'exportPassphrase').focus();
  }
}

async function handleExportGate () {
  setFieldError('exportError', null);
  if (document.getElementById('exportPassphraseWrap').hidden) {
    await runPasskeyFlow('export', handleDerivedExport);
    return;
  }
  const btn = document.getElementById('exportGateBtn');
  const original = btn.textContent;
  try {
    btn.textContent = 'Checking…';
    btn.disabled = true;
    const key = await unlockForExport(document.getElementById('exportPassphrase').value, { send, readSessionKey });
    revealExportContent(key);
  } catch (error) {
    setFieldError('exportError', error.message || 'Could not verify your passphrase.', ['exportPassphrase']);
  } finally {
    btn.textContent = original;
    btn.disabled = false;
  }
}

/**
 * Export for an identity derived from a passkey, which has no passphrase: the
 * person proves themselves by asserting the passkey again, and the key it
 * derives must equal the unlocked one.
 */
async function handleDerivedExport () {
  try {
    const config = await getPasskeyConfig();
    if (config?.mode !== 'derived') throw new Error('This identity is not derived from a passkey');
    showFlowStatus('Use your passkey to confirm. With a security key, insert it, enter its PIN if asked, and touch it.');
    const prfOutput = await getPasskeyPrf(config.credentialId, fromBase64Url(config.prfSalt), config.transports);
    const derived = await deriveNostrKey(prfOutput, fromBase64Url(config.derivationSalt));
    const session = await readSessionKey();
    if (!session || !equalBytes(hexToBytes(derived), hexToBytes(session))) {
      throw new Error('That passkey does not match the unlocked identity');
    }
    await showExportScreen('vault');
    revealExportContent(derived);
    hideFlowStatus();
  } catch (error) {
    showFlowStatus(error.message || 'Could not confirm your passkey.', { error: true, retry: handleDerivedExport });
  }
}

function showResetScreen (returnTo) {
  hideAllScreens();
  hideFlowStatus();
  resetReturnScreen = returnTo;
  document.getElementById('resetExportFirstBtn').hidden = returnTo !== 'main' && returnTo !== 'legacy';
  document.getElementById('resetClearSitesCheck').checked = true;
  document.getElementById('resetAckCheck').checked = false;
  document.getElementById('resetConfirmBtn').disabled = true;
  document.getElementById('resetScreen').hidden = false;
  currentScreen = 'reset';
}

/**
 * Setup event listeners
 */
function setupEventListeners () {
  // Dismissible status banner
  document.getElementById('flowDismissBtn').addEventListener('click', hideFlowStatus);

  // Show/hide password toggles (shared across generate, import, unlock)
  document.querySelectorAll('.input-toggle').forEach(btn => {
    btn.addEventListener('click', () => {
      const target = document.getElementById(btn.dataset.toggleFor);
      if (!target) return;
      const showing = target.type === 'text';
      target.type = showing ? 'password' : 'text';
      btn.textContent = showing ? 'Show' : 'Hide';
      btn.setAttribute('aria-pressed', String(!showing));
    });
  });

  // Setup screen
  document.getElementById('generateBtn').addEventListener('click', () => showGenerateScreen());
  document.getElementById('importBtn').addEventListener('click', () => showImportScreen());
  document.getElementById('passkeyDerivedBtn').addEventListener('click', () => showPasskeyConfirmScreen());

  // Passkey confirmation screen
  document.getElementById('passkeyConfirmCancelBtn').addEventListener('click', () => showSetupScreen());
  document.getElementById('passkeyConfirmProceedBtn').addEventListener('click', () => {
    runPasskeyFlow('create', handleCreatePasskeyIdentity);
  });

  // Generate screen
  document.getElementById('generatePassphrase').addEventListener('input', updateGenerateChecklist);
  document.getElementById('generatePassphraseConfirm').addEventListener('input', updateGenerateChecklist);
  document.getElementById('generateForm').addEventListener('submit', (e) => {
    e.preventDefault();
    handleGenerate();
  });
  document.getElementById('generateCancelBtn').addEventListener('click', () => showSetupScreen());

  // Unlock screen
  document.getElementById('unlockForm').addEventListener('submit', (e) => {
    e.preventDefault();
    handleUnlock();
  });
  document.getElementById('unlockPassphrase').addEventListener('input', () => {
    setFieldError('unlockError', null, ['unlockPassphrase']);
  });
  document.getElementById('passkeyUnlockBtn').addEventListener('click', () => runPasskeyFlow('unlock', handlePasskeyUnlock));
  document.getElementById('forgetKeyBtn').addEventListener('click', () => showResetScreen('unlock'));

  // Import screen
  document.getElementById('privateKeyInput').addEventListener('input', updateImportChecklist);
  document.getElementById('importPassphrase').addEventListener('input', updateImportChecklist);
  document.getElementById('importPassphraseConfirm').addEventListener('input', updateImportChecklist);
  document.getElementById('importForm').addEventListener('submit', (e) => {
    e.preventDefault();
    handleImport();
  });
  document.getElementById('importCancelBtn').addEventListener('click', () => {
    clearImportInputs();
    showSetupScreen();
  });

  // Main screen navigation tabs (click + ArrowLeft/ArrowRight)
  for (const entry of MAIN_TABS) {
    const tabEl = document.getElementById(entry.tab);
    tabEl.addEventListener('click', () => switchMainTab(entry.id));
    tabEl.addEventListener('keydown', (e) => {
      if (e.key !== 'ArrowLeft' && e.key !== 'ArrowRight') return;
      e.preventDefault();
      const idx = MAIN_TABS.findIndex(t => t.id === entry.id);
      const next = MAIN_TABS[(idx + (e.key === 'ArrowRight' ? 1 : -1) + MAIN_TABS.length) % MAIN_TABS.length];
      switchMainTab(next.id);
      document.getElementById(next.tab).focus();
    });
  }

  // Identity format switcher
  document.querySelectorAll('[data-id-format]').forEach(btn => {
    btn.addEventListener('click', () => {
      selectedIdentityFormat = btn.dataset.idFormat;
      renderIdentityField();
    });
  });

  // Main screen actions
  document.getElementById('copyBtn').addEventListener('click', handleCopy);
  document.getElementById('autoSignToggle').addEventListener('change', handleAutoSignToggle);
  document.getElementById('autoLockToggle').addEventListener('change', (event) => chrome.storage.local.set({ podkey_auto_lock: event.target.checked }));
  document.getElementById('jsonViewerToggle').addEventListener('change', handleJsonViewerToggle);
  document.getElementById('sidestrToggle').addEventListener('change', handleSidestrToggle);
  document.getElementById('exportBtn').addEventListener('click', () => showExportScreen());
  document.getElementById('settingsExportBtn').addEventListener('click', () => showExportScreen());
  document.getElementById('lockBtn').addEventListener('click', handleLock);
  document.getElementById('resetKeyBtn').addEventListener('click', () => showResetScreen('main'));
  document.getElementById('enablePasskeyBtn').addEventListener('click', () => runPasskeyFlow('enable', handleEnablePasskeyUnlock));
  document.getElementById('removePasskeyBtn').addEventListener('click', handleRemovePasskeyUnlock);

  // Current site: trust, revoke, and the per-site off switch
  document.getElementById('currentSiteTrustBtn').addEventListener('click', () => applySiteAction('trust'));
  document.getElementById('currentSiteRevokeBtn').addEventListener('click', () => applySiteAction('revoke'));
  document.getElementById('currentSiteOffToggle').addEventListener('change', (e) => {
    applySiteAction(e.target.checked ? 'disable' : 'enable');
  });

  // Legacy plaintext key screen
  document.getElementById('legacyExportBtn').addEventListener('click', () => showExportScreen('legacy'));
  document.getElementById('legacyForm').addEventListener('submit', (e) => {
    e.preventDefault();
    handleLegacySeal();
  });
  document.getElementById('legacyForgetBtn').addEventListener('click', () => showResetScreen('legacy'));

  // Bulk remove trusted sites (inline confirmation)
  document.getElementById('clearAllSitesBtn').addEventListener('click', () => {
    document.getElementById('clearAllConfirm').hidden = false;
  });
  document.getElementById('clearAllCancelBtn').addEventListener('click', () => {
    document.getElementById('clearAllConfirm').hidden = true;
  });
  document.getElementById('clearAllConfirmBtn').addEventListener('click', async () => {
    const { podkey_trusted_origins: trusted = {} } = await chrome.storage.local.get(['podkey_trusted_origins']);
    try {
      for (const origin of Object.keys(trusted)) await removeTrustedSite(origin);
    } catch (error) {
      showFlowStatus(error.message || 'Could not remove every site.', { error: true, dismissible: true });
    }
    document.getElementById('clearAllConfirm').hidden = true;
    await Promise.all([loadTrustedSites(), refreshCurrentSiteBar()]);
  });

  // Export screen
  document.querySelectorAll('[data-export-format]').forEach(btn => {
    btn.addEventListener('click', () => {
      exportFormat = btn.dataset.exportFormat;
      renderExportValue();
    });
  });
  document.getElementById('exportRevealBtn').addEventListener('click', () => {
    exportRevealed = !exportRevealed;
    renderExportValue();
  });
  document.getElementById('exportGateForm').addEventListener('submit', (e) => {
    e.preventDefault();
    handleExportGate();
  });
  document.getElementById('exportCopyBtn').addEventListener('click', handleExportCopy);
  document.getElementById('exportDoneBtn').addEventListener('click', async () => {
    clearExportState();
    await checkKeypairStatus();
  });

  // Reset screen
  document.getElementById('resetExportFirstBtn').addEventListener('click', () => {
    return showExportScreen(resetReturnScreen === 'legacy' ? 'legacy' : 'vault');
  });
  document.getElementById('resetAckCheck').addEventListener('change', (e) => {
    document.getElementById('resetConfirmBtn').disabled = !e.target.checked;
  });
  document.getElementById('resetCancelBtn').addEventListener('click', async () => {
    if (resetReturnScreen !== 'main') {
      await checkKeypairStatus();
    } else if (currentStatus) {
      await showMainScreen(currentStatus);
    } else {
      await checkKeypairStatus();
    }
  });
  document.getElementById('resetConfirmBtn').addEventListener('click', handleConfirmReset);

  // Passkey backup screen
  document.getElementById('backupAckCheck').addEventListener('change', (e) => {
    document.getElementById('backupFinishBtn').disabled = !e.target.checked;
  });
  document.getElementById('backupCopyBtn').addEventListener('click', handleBackupCopy);
  document.getElementById('backupFinishBtn').addEventListener('click', handleBackupFinish);
  document.getElementById('backupCancelBtn').addEventListener('click', () => {
    pendingDerivedIdentity = null;
    showSetupScreen();
  });
}

async function registerPrfPasskey (label) {
  const prfSalt = newPasskeySalt();
  showFlowStatus('Step 1 of 2: register a passkey. With a security key, insert it, enter its PIN if asked, and touch it.');
  const { credentialId, transports } = await createPasskey(prfSalt, label);
  showFlowStatus('Step 2 of 2: confirm the same passkey once more. Touch your security key again.');
  const prfOutput = await getPasskeyPrf(credentialId, prfSalt, transports);
  hideFlowStatus();
  return { credentialId, transports, prfOutput, prfSalt };
}

async function handleCreatePasskeyIdentity () {
  const btn = document.getElementById('passkeyDerivedBtn');
  try {
    btn.disabled = true;
    btn.textContent = 'Creating passkey…';
    const { credentialId, transports, prfOutput, prfSalt } = await registerPrfPasskey('Podkey Nostr identity');
    const derivationSalt = newPasskeySalt();
    const privateKey = await deriveNostrKey(prfOutput, derivationSalt);
    pendingDerivedIdentity = {
      privateKey,
      config: {
        v: 1, mode: 'derived', credentialId, transports,
        prfSalt: toBase64Url(prfSalt), derivationSalt: toBase64Url(derivationSalt)
      }
    };
    showBackupScreen(privateKey);
  } catch (error) {
    showFlowStatus(error.message || 'Could not create a passkey identity.', { error: true, retry: handleCreatePasskeyIdentity });
  } finally {
    btn.disabled = false;
    btn.textContent = 'Create identity from a passkey';
  }
}

function showBackupScreen (privateKey) {
  hideAllScreens();
  document.getElementById('backupNsec').textContent = hexToNsec(privateKey);
  document.getElementById('backupAckCheck').checked = false;
  document.getElementById('backupFinishBtn').disabled = true;
  setFieldError('backupError', null);
  document.getElementById('passkeyBackupScreen').hidden = false;
  currentScreen = 'passkeyBackup';
}

async function handleBackupCopy () {
  if (!pendingDerivedIdentity) return;
  setFieldError('backupError', null);
  try {
    await navigator.clipboard.writeText(hexToNsec(pendingDerivedIdentity.privateKey));
    const btn = document.getElementById('backupCopyBtn');
    const label = btn.querySelector('.btn-copy-label');
    const original = label.textContent;
    label.textContent = 'Copied';
    btn.classList.add('copied');
    setTimeout(() => {
      label.textContent = original;
      btn.classList.remove('copied');
    }, 2000);
  } catch (error) {
    setFieldError('backupError', 'Failed to copy: ' + error.message);
  }
}

async function handleBackupFinish () {
  if (!pendingDerivedIdentity) return;
  const btn = document.getElementById('backupFinishBtn');
  setFieldError('backupError', null);
  try {
    btn.disabled = true;
    btn.textContent = 'Creating…';
    const response = await finishDerivedIdentity(pendingDerivedIdentity, {
      send, storage: chrome.storage.local, configKey: PASSKEY_CONFIG_KEY
    });
    pendingDerivedIdentity = null;
    await showMainScreen(response);
  } catch (error) {
    setFieldError('backupError', error.message || 'Could not create a passkey identity.');
    btn.disabled = !document.getElementById('backupAckCheck').checked;
  } finally {
    btn.textContent = 'Create identity';
  }
}

async function handleEnablePasskeyUnlock () {
  const btn = document.getElementById('enablePasskeyBtn');
  try {
    btn.disabled = true;
    btn.textContent = 'Waiting…';
    const { podkey_private_key: privateKey } = await chrome.storage.session.get(['podkey_private_key']);
    if (!privateKey) throw new Error('Unlock Podkey before setting up passkey unlock');
    const { credentialId, transports, prfOutput, prfSalt } = await registerPrfPasskey('Podkey unlock');
    await storeWrappedPasskey(privateKey, { credentialId, transports, prfOutput, prfSalt }, {
      storage: chrome.storage.local,
      configKey: PASSKEY_CONFIG_KEY,
      wrap: wrapPrivateKey,
      unwrap: unwrapPrivateKey,
      encode: toBase64Url
    });
    await showMainScreen(await send({ type: 'GET_KEYPAIR_STATUS' }));
    showFlowStatus('Passkey unlock is ready. Next time, unlock with your passkey instead of your passphrase.', { dismissible: true });
  } catch (error) {
    showFlowStatus(error.message || 'Could not set up passkey unlock.', { error: true, retry: handleEnablePasskeyUnlock });
    await refreshPasskeySetting();
  } finally {
    btn.disabled = false;
  }
}

async function handleRemovePasskeyUnlock () {
  const config = await getPasskeyConfig();
  if (!config || config.mode === 'derived') return;
  await chrome.storage.local.remove([PASSKEY_CONFIG_KEY]);
  await refreshPasskeySetting();
  showFlowStatus('Passkey unlock removed. Unlock with your passphrase next time.', { dismissible: true });
}

async function handlePasskeyUnlock () {
  const btn = document.getElementById('passkeyUnlockBtn');
  try {
    btn.disabled = true;
    btn.textContent = 'Waiting for your passkey…';
    const config = await getPasskeyConfig();
    if (!config) throw new Error('No passkey is set up on this browser');
    showFlowStatus('Use your passkey. With a security key, insert it, enter its PIN if asked, and touch it.');
    const prfOutput = await getPasskeyPrf(config.credentialId, fromBase64Url(config.prfSalt), config.transports);
    const privateKey = config.mode === 'derived'
      ? await deriveNostrKey(prfOutput, fromBase64Url(config.derivationSalt))
      : await unwrapPrivateKey(config.wrapped, prfOutput);
    const response = await chrome.runtime.sendMessage({ type: 'SET_SESSION_KEY', privateKey });
    if (response?.error) throw new Error(response.error);
    showFlowStatus('Unlocked.', { dismissible: true });
    await showMainScreen(response);
    await closeIfUnlockWindow();
  } catch (error) {
    showFlowStatus(error.message || 'Passkey unlock failed.', { error: true, retry: handlePasskeyUnlock });
  } finally {
    btn.disabled = false;
    btn.textContent = 'Unlock with passkey';
  }
}

async function handleGenerate () {
  const pass = document.getElementById('generatePassphrase').value;
  const confirm = document.getElementById('generatePassphraseConfirm').value;
  const check = evaluatePassphrasePair(pass, confirm);
  if (!check.valid) {
    setFieldError('generateError', check.error, ['generatePassphrase', 'generatePassphraseConfirm']);
    return;
  }

  const btn = document.getElementById('generateConfirmBtn');
  const original = btn.textContent;
  try {
    btn.textContent = 'Generating…';
    btn.disabled = true;

    const response = await chrome.runtime.sendMessage({ type: 'GENERATE_KEYPAIR', passphrase: pass });
    if (response?.error) throw new Error(response.error);

    if (DEBUG) console.log('[Podkey] Keypair generated:', response.publicKey);

    document.getElementById('generatePassphrase').value = '';
    document.getElementById('generatePassphraseConfirm').value = '';
    await showMainScreen({
      exists: true,
      publicKey: response.publicKey,
      did: response.did
    });
  } catch (error) {
    setFieldError('generateError', error.message || 'Error generating keypair.', ['generatePassphrase']);
  } finally {
    btn.textContent = original;
    btn.disabled = false;
  }
}

async function handleUnlock () {
  const passphrase = document.getElementById('unlockPassphrase').value;
  if (!passphrase) {
    setFieldError('unlockError', 'Please enter your passphrase.', ['unlockPassphrase']);
    return;
  }

  const btn = document.getElementById('unlockBtn');
  const original = btn.textContent;
  try {
    btn.textContent = 'Unlocking…';
    btn.disabled = true;

    const response = await chrome.runtime.sendMessage({ type: 'UNLOCK_VAULT', passphrase });
    if (response?.error) throw new Error(response.error);

    document.getElementById('unlockPassphrase').value = '';
    setFieldError('unlockError', null, ['unlockPassphrase']);
    await showMainScreen({
      exists: true,
      publicKey: response.publicKey,
      did: response.did
    });
    await closeIfUnlockWindow();
  } catch (error) {
    setFieldError('unlockError', error.message || 'Unlock failed.', ['unlockPassphrase']);
  } finally {
    btn.textContent = original;
    btn.disabled = false;
  }
}

async function handleLock () {
  hideFlowStatus();
  await chrome.runtime.sendMessage({ type: 'LOCK_VAULT' });
  const status = await chrome.runtime.sendMessage({ type: 'GET_KEYPAIR_STATUS' });
  await showUnlockScreen(status);
}

async function handleConfirmReset () {
  const clearSites = document.getElementById('resetClearSitesCheck').checked;
  await chrome.storage.session.remove(['podkey_private_key']);
  // podkey_private_key is the unencrypted copy older versions left behind
  const localKeys = ['podkey_vault', 'podkey_public_key', 'podkey_private_key', PASSKEY_CONFIG_KEY];
  if (clearSites) {
    localKeys.push('podkey_trusted_origins', 'podkey_disabled_origins', 'podkey_auto_sign', 'podkey_auto_lock');
    await sidestrSettings.disable(chrome.storage.local);
  }
  await chrome.storage.local.remove(localKeys);
  activeMainTab = 'identity';
  showSetupScreen();
}

async function handleImport () {
  const privateKey = document.getElementById('privateKeyInput').value.trim();
  const keyCheck = evaluatePrivateKeyInput(privateKey);
  if (!keyCheck.valid) {
    setFieldError('importError', keyCheck.error, ['privateKeyInput']);
    return;
  }

  const pass = document.getElementById('importPassphrase').value;
  const confirm = document.getElementById('importPassphraseConfirm').value;
  const passCheck = evaluatePassphrasePair(pass, confirm);
  if (!passCheck.valid) {
    setFieldError('importError', passCheck.error, ['importPassphrase', 'importPassphraseConfirm']);
    return;
  }

  const btn = document.getElementById('importConfirmBtn');
  const original = btn.textContent;
  try {
    btn.textContent = 'Importing…';
    btn.disabled = true;

    const response = await chrome.runtime.sendMessage({
      type: 'IMPORT_KEYPAIR',
      privateKey,
      passphrase: pass
    });
    if (response?.error) throw new Error(response.error);

    if (DEBUG) console.log('[Podkey] Keypair imported:', response.publicKey);

    clearImportInputs();
    await showMainScreen({
      exists: true,
      publicKey: response.publicKey,
      did: response.did
    });
  } catch (error) {
    setFieldError('importError', error.message || 'Error importing keypair.', ['privateKeyInput']);
  } finally {
    btn.textContent = original;
    btn.disabled = false;
  }
}

async function handleCopy () {
  if (!currentStatus?.publicKey) return;
  const { value, copyLabel } = formatIdentity(currentStatus.publicKey, selectedIdentityFormat);
  setFieldError('copyError', null);

  try {
    await navigator.clipboard.writeText(value);
    const btn = document.getElementById('copyBtn');
    const labelEl = btn.querySelector('.btn-copy-label');
    labelEl.textContent = 'Copied';
    btn.classList.add('copied');

    setTimeout(() => {
      labelEl.textContent = copyLabel;
      btn.classList.remove('copied');
    }, 2000);
  } catch (error) {
    setFieldError('copyError', 'Failed to copy: ' + error.message);
  }
}

async function handleExportCopy () {
  if (!exportKeyHex) return;
  setFieldError('exportError', null);
  const value = exportFormat === 'nsec' ? hexToNsec(exportKeyHex) : exportKeyHex;
  const defaultLabel = exportFormat === 'nsec' ? 'Copy nsec' : 'Copy hex key';

  try {
    await navigator.clipboard.writeText(value);
    const btn = document.getElementById('exportCopyBtn');
    const labelEl = btn.querySelector('.btn-copy-label');
    labelEl.textContent = 'Copied';
    btn.classList.add('copied');

    setTimeout(() => {
      labelEl.textContent = defaultLabel;
      btn.classList.remove('copied');
    }, 2000);
  } catch (error) {
    setFieldError('exportError', 'Failed to copy: ' + error.message);
  }
}

async function handleAutoSignToggle (event) {
  await chrome.storage.local.set({ podkey_auto_sign: event.target.checked });
}

// The worker sees the change and registers or removes the viewer's script (#48).
async function handleJsonViewerToggle (event) {
  await chrome.storage.local.set({ podkey_json_viewer: event.target.checked === true });
}

async function loadSidestrSettings () {
  const s = await sidestrSettings.load(chrome.storage.local);
  document.getElementById('sidestrToggle').checked = s.enabled;
  const listEl = document.getElementById('sidestrChains');
  const ids = Object.keys(s.chains).sort();
  listEl.replaceChildren();
  listEl.hidden = !s.enabled || ids.length === 0;
  for (const chainId of ids) {
    const row = document.createElement('div');
    row.className = 'trusted-item';
    const label = document.createElement('span');
    label.className = 'trusted-origin';
    const signer = s.chains[chainId].signer;
    label.textContent = `${chainId} · signer ${signer.slice(0, 8)}…`;
    label.title = `${chainId}, signer ${signer}`;
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'btn-remove';
    btn.textContent = 'Forget';
    btn.addEventListener('click', async () => {
      await sidestrSettings.forgetChain(chrome.storage.local, chainId);
      await loadSidestrSettings();
    });
    row.appendChild(label);
    row.appendChild(btn);
    listEl.appendChild(row);
  }
}

async function handleSidestrToggle (event) {
  if (event.target.checked) await sidestrSettings.enable(chrome.storage.local);
  else await sidestrSettings.disable(chrome.storage.local);
  await loadSidestrSettings();
}

async function loadTrustedSites () {
  const { podkey_trusted_origins: trusted = {} } = await chrome.storage.local.get(['podkey_trusted_origins']);

  const listEl = document.getElementById('trustedList');
  const origins = Object.keys(trusted);
  document.getElementById('sitesCount').textContent = String(origins.length);
  document.getElementById('clearAllSitesBtn').hidden = origins.length < 2;
  if (origins.length < 2) {
    document.getElementById('clearAllConfirm').hidden = true;
  }

  // Rebuild with DOM API only — never innerHTML for page-origin strings.
  listEl.replaceChildren();

  if (origins.length === 0) {
    const empty = document.createElement('div');
    empty.className = 'empty-state';
    empty.textContent = 'No trusted sites yet. Sites you approve appear here so you can revoke access anytime.';
    listEl.appendChild(empty);
    return;
  }

  origins.sort().forEach(origin => {
    const div = document.createElement('div');
    div.className = 'trusted-item';

    const span = document.createElement('span');
    span.className = 'trusted-origin';
    span.textContent = origin;
    span.title = origin;

    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'btn-remove';
    btn.dataset.origin = origin;
    btn.textContent = 'Remove';

    btn.addEventListener('click', async () => {
      try {
        await removeTrustedSite(origin);
      } catch (error) {
        showFlowStatus(error.message || 'Could not remove this site.', { error: true, dismissible: true });
      }
      await Promise.all([loadTrustedSites(), refreshCurrentSiteBar()]);
    });

    div.appendChild(span);
    div.appendChild(btn);
    listEl.appendChild(div);
  });
}

async function removeTrustedSite (origin) {
  await changeSite('revoke', origin, { send });
}

// Keep the open popup in sync with lock/unlock and settings changes from other windows
chrome.storage.onChanged.addListener((changes, areaName) => {
  if (areaName === 'session' && 'podkey_private_key' in changes) {
    if (currentScreen === 'main' || currentScreen === 'export' || currentScreen === 'unlock') {
      checkKeypairStatus();
    }
    return;
  }
  if (areaName !== 'local' || currentScreen !== 'main') return;
  if ('podkey_trusted_origins' in changes || 'podkey_disabled_origins' in changes) {
    loadTrustedSites();
    refreshCurrentSiteBar();
  }
  if ('podkey_auto_sign' in changes) {
    document.getElementById('autoSignToggle').checked = Boolean(changes.podkey_auto_sign.newValue);
  }
  if ('podkey_auto_lock' in changes) {
    document.getElementById('autoLockToggle').checked = changes.podkey_auto_lock.newValue === true;
  }
  if ('podkey_json_viewer' in changes) {
    document.getElementById('jsonViewerToggle').checked = changes.podkey_json_viewer.newValue === true;
  }
  if ('podkey_sidestr' in changes) {
    loadSidestrSettings();
  }
  if (PASSKEY_CONFIG_KEY in changes) {
    refreshPasskeySetting();
  }
});
