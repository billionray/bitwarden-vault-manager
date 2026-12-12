import { planMerge, selectFields, changedUrls, runChunks, executeMerges, resumeMerges, checkBatchSnapshot } from './operations.js';
import { encryptCredentials, decryptCredentials } from './credential-file.js';
import { BitwardenClient, normalizeServerUrl, normalizeCipher } from './bitwarden-api.js';
import { makeMasterKey, stretchKey, decryptSymmetricKey, decryptToString, encryptString } from './crypto.js';
import { analyzeCiphers } from './dedup-engine.js';
import { searchAndFilter, QUICK_FILTERS, getFilterCounts } from './search-engine.js';
import { analyzeHealth } from './health-engine.js';
import { generateDemoData } from './demo-data.js';
import { t, getLocale, setLocale, initLocale } from './i18n.js';
import { getTheme, toggleTheme, initTheme } from './theme.js';
import { saveAs } from 'file-saver';
import { decryptItem, decryptItems, canEdit, demoItem, prepareWrite, draftFromItem, verifyWrite } from './vault-items.js';
import { generatePassword, totp, site, origins, matches, healthIndex } from './vault-tools.js';
import { createActivityLog, idleTimeout, sealSession, unlockSession, verifyMasterPassword } from './vault-session.js';
import { encryptBackup, readBackup } from './backup.js';
import './style.css';

const L = (zh, en) => getLocale() === 'zh' ? zh : en;
let dirty = false, saving = false, loginInProgress = false;
let authentication, activity;
let syncQueue = Promise.resolve();
let stopClock = () => {};


// --- State ---
let client = null;
let symmetricKey = null;
let allDecryptedCiphers = [];
let allDecryptedTrash = [];
let analysisResult = null;
let healthResult = null;
let folderMap = {};
let folderList = []; // { id, name } sorted
let currentAuthMode = 'apikey';
let currentView = 'overview';
let selectedFolderId = null; // for folder view filtering
let activeFilters = new Set();
let compact = false, icons = false;
let issuesByItem = new Map(), baselineIssues = new Set();
let searchQuery = '';
let sortId = 'name-asc';
let selectedItems = new Set();
let isDemoMode = false;
let isMergeLocked = false; // Lock to prevent concurrent merge operations
let deadUrlItems = []; // Items whose URLs failed liveness check
let deadUrlCheckDone = false; // Whether the check has completed
let deadUrlCheckProgress = { checked: 0, total: 0 }; // Progress tracking

// --- DOM ---
const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => document.querySelectorAll(sel);
const SELF_HOST_OPTION_VALUE = 'selfhost';

const TYPE_META = {
  1: { view: 'type-login', key: 'type.login' },
  2: { view: 'type-note', key: 'type.note' },
  3: { view: 'type-card', key: 'type.card' },
  4: { view: 'type-identity', key: 'type.identity' },
  5: { view: 'type-sshkey', key: 'type.sshkey' },
};

const VIEW_TYPE_ID = {
  'type-login': 1,
  'type-note': 2,
  'type-card': 3,
  'type-identity': 4,
  'type-sshkey': 5,
};

function typeName(typeId) {
  return t(TYPE_META[typeId]?.key || 'type.item');
}

function renderCurrentView() {
  switchView(currentView);
}

function getSelectedServerUrl(selectId = 'server-url', inputId = 'selfhost-url') {
  const choice = $(`#${selectId}`)?.value || '';
  if (choice !== SELF_HOST_OPTION_VALUE) return choice;

  const raw = $(`#${inputId}`)?.value.trim() || '';
  if (!raw) {
    throw new Error(t('status.server.url.required'));
  }

  try {
    return normalizeServerUrl(raw);
  } catch {
    throw new Error(t('status.server.url.invalid'));
  }
}

function setServerSelection(serverUrl = '', selectId = 'server-url', inputId = 'selfhost-url') {
  const select = $(`#${selectId}`);
  const input = $(`#${inputId}`);
  if (!select || !input) return;

  let value = String(serverUrl || '').trim();
  if (value) {
    try {
      value = normalizeServerUrl(value);
    } catch {
      value = value.replace(/\/+$/g, '');
    }
  }

  if (!value || value === 'https://vault.bitwarden.com') {
    select.value = '';
    input.value = '';
  } else if (value === 'https://vault.bitwarden.eu') {
    select.value = 'https://vault.bitwarden.eu';
    input.value = '';
  } else {
    select.value = SELF_HOST_OPTION_VALUE;
    input.value = value;
  }

  updateSelfHostField(selectId, inputId);
}

function updateSelfHostField(selectId = 'server-url', inputId = 'selfhost-url') {
  const select = $(`#${selectId}`);
  const input = $(`#${inputId}`);
  if (!select || !input) return;

  const isSelfHosted = select.value === SELF_HOST_OPTION_VALUE;
  input.hidden = !isSelfHosted;
  input.disabled = !isSelfHosted;
  input.setAttribute('aria-required', isSelfHosted ? 'true' : 'false');
}

function setupServerSelector(selectId = 'server-url', inputId = 'selfhost-url') {
  const select = $(`#${selectId}`);
  if (!select) return;
  select.addEventListener('change', () => updateSelfHostField(selectId, inputId));
  updateSelfHostField(selectId, inputId);
}

// ========================
// SESSION PERSISTENCE
// ========================
const SESSION_KEY = 'bw_session';

function clearSession() {
  try { sessionStorage.removeItem(SESSION_KEY); } catch { /* private browsing */ }
}

let dialogNumber = 0;
function promptDialog(title, html, submit = t('modal.confirm'), setup, safe = false) {
  return new Promise(resolve => {
    const dialog = document.createElement('dialog');
    dialog.className = 'modal-card tool-dialog';
    const id = 'dialog-' + (++dialogNumber);
    dialog.setAttribute('aria-labelledby', id);
    dialog.innerHTML = `<form method="dialog" autocomplete="off"><h1 id="${id}">${escHtml(title)}</h1>
      ${html}<div class="modal-actions"><button class="btn-outline" type="button" data-cancel ${safe ? 'autofocus' : ''}>${t('modal.cancel')}</button>
      <button class="btn-primary" value="ok">${escHtml(submit)}</button></div></form>`;
    document.body.append(dialog);
    const form = dialog.querySelector('form');
    dialog.querySelector('[data-cancel]').onclick = () => dialog.close();
    dialog.onclose = () => {
      dialog.remove();
      resolve(dialog.returnValue === 'ok' ? new FormData(form) : null);
    };
    setup?.(form, dialog);
    dialog.showModal();
  });
}

async function askPassword(title) {
  const result = await promptDialog(title, `<input type="password" name="secret" aria-label="${escAttr(title)}" required autofocus autocomplete="current-password">`);
  return result?.get('secret');
}

async function requireAccess(items, force = false) {
  if (isDemoMode || (!force && !items.some(i => i.decrypted.reprompt === 1 || i.raw.Reprompt === 1))) return true;
  const password = await askPassword(L('验证主密码','Verify master password'));
  if (!password || !authentication) return false;
  try {
    if (await verifyMasterPassword(password, authentication, symmetricKey)) return true;
  } catch { /* no key details */ }
  showToast(L('主密码错误','Incorrect master password'), 'error');
  return false;
}

async function saveSession(stretched) {
  try {
    sessionStorage.setItem(SESSION_KEY, await sealSession(authentication, client, stretched));
  } catch { clearSession(); }
}

function offerUnlock() {
  let saved;
  try { saved = JSON.parse(sessionStorage.getItem(SESSION_KEY)); } catch { clearSession(); }
  if (!saved?.encrypted) return clearSession();
  const button = document.createElement('button');
  button.className = 'btn-primary';
  button.type = 'button';
  button.textContent = L('解锁密码库','Unlock vault');
  $('#login-form').before(button);
  button.onclick = async () => {
    if (loginInProgress) return;
    const password = await askPassword(button.textContent);
    if (!password) return;
    loginInProgress = true;
    try {
      const session = await unlockSession(saved, password);
      client = new BitwardenClient(session.serverUrl);
      client.accessToken = session.accessToken;
      symmetricKey = session.symmetricKey;
      authentication = session.authentication;
      setLoginState('loading', t('status.sync'));
      await loadVault();
      enterDashboard();
    } catch (error) {
      if (error.message === 'expired') { clearSession(); button.remove(); }
      client = symmetricKey = authentication = null;
      setLoginState('error', L('解锁失败，请检查主密码或重新登录','Unlock failed. Check your password or sign in again.'));
    } finally { loginInProgress = false; }
  };
}

function endSession(lock = false) {
  dirty = false;
  if (!lock || isDemoMode) clearSession();
  activity = symmetricKey = authentication = client = analysisResult = healthResult = null;
  allDecryptedCiphers = [];
  allDecryptedTrash = [];
  stopClock();
  document.body.replaceChildren();
  history.replaceState(null, '', location.pathname + location.search);
  location.reload();
}

function startIdleLock() {
  if (isDemoMode) return;
  let last = Date.now();
  let warned = false;
  function check(event) {
    const elapsed = Date.now() - last;
    if (elapsed >= idleTimeout) return endSession(true);
    if (dirty && !warned && elapsed >= idleTimeout - 30_000) {
      warned = true;
      showToast(L('即将自动锁定，请保存草稿','Locking soon. Save your draft.'),'warning');
    }
    if (elapsed < 10000) warned = false;
    if (event?.isTrusted && event.type !== 'visibilitychange') last = Date.now();
  }
  for (const event of ['pointerdown', 'keydown', 'wheel', 'visibilitychange']) {
    document.addEventListener(event, check, { passive: true, capture: true });
  }
  setInterval(check, 5000);
  window.addEventListener('pageshow', e => { if (e.persisted) endSession(true); });
}

// --- Init ---
document.addEventListener('DOMContentLoaded', async () => {
  // Initialize i18n and theme BEFORE anything else
  initLocale();
  initTheme();
  updateControlButtons();

  setupAuthModeTabs();
  setupServerSelector();
  setupLoginForm();
  setupProfiles();
  const small = window.matchMedia('(max-width: 580px)');
  const searchLabel = () => {
    const label = L('搜索','Search');
    $('#global-search').placeholder = small.matches ? label : t('search.placeholder');
    $('#global-search').setAttribute('aria-label', label);
  };
  searchLabel();
  small.addEventListener('change', searchLabel);
  window.addEventListener('localeChanged', searchLabel);
  setupCredFileImport();
  $('#inspect-backup').onclick = inspectBackup;
  setupKeyboardShortcuts();

  // Network awareness
  window.addEventListener('offline', () => {
    if (!isDemoMode) showToast(t('toast.network.lost'), 'warning');
  });
  window.addEventListener('online', () => {
    if (!isDemoMode) {
      showToast(t('toast.network.back'), 'success');
      if (client && symmetricKey && !loginInProgress && !saving && !isMergeLocked && !$('dialog[open]')) resyncVault();
    }
  });

  // Demo mode button
  $('#demo-btn')?.addEventListener('click', enterDemoMode);

  // Language toggle buttons (login + dashboard)
  $('#lang-toggle-login')?.addEventListener('click', () => {
    setLocale(getLocale() === 'zh' ? 'en' : 'zh');
    updateControlButtons();
  });
  $('#lang-toggle-dash')?.addEventListener('click', () => {
    setLocale(getLocale() === 'zh' ? 'en' : 'zh');
    updateControlButtons();
  });

  // Theme toggle buttons (login + dashboard)
  $('#theme-toggle-login')?.addEventListener('click', () => {
    toggleTheme();
    updateControlButtons();
  });
  $('#theme-toggle-dash')?.addEventListener('click', () => {
    toggleTheme();
    updateControlButtons();
  });

  // When locale changes, refresh dynamic content
  window.addEventListener('localeChanged', () => {
    if (isDemoMode) {
      // Update demo banner text
      const banner = document.querySelector('.demo-banner');
      if (banner) {
        banner.innerHTML = `${t('demo.banner')}<br><small>${t('demo.banner.sub')}</small>`;
      }
    }
    if ($('#dashboard-view').style.display === 'block') {
      analysisResult = analyzeCiphers(allDecryptedCiphers);
      healthResult = analyzeHealth(allDecryptedCiphers);
      issuesByItem = healthIndex(healthResult);
      updateSidebarBadges();
      renderFolderList();
      switchView(currentView);
    }
  });

  // A reload always requires the master password, including when a session exists.
  if (['#demo', '#demo-logins', '#demo-detail', '#demo-edit', '#demo-duplicates', '#demo-health', '#demo-trash', '#demo-dead-urls'].includes(location.hash)) {
    enterDemoMode();
    if (location.hash !== '#demo') switchView(({ '#demo-duplicates': 'duplicates', '#demo-health': 'health', '#demo-trash': 'trash', '#demo-dead-urls': 'dead-urls' })[location.hash] || 'type-login');
    const sample = allDecryptedCiphers.find(c => c.type === 1 && c.decrypted?.password);
    if (sample && location.hash === '#demo-detail') openDetailDrawer(sample);
    if (sample && location.hash === '#demo-edit') openEditDrawer(sample);
  }
  else offerUnlock();
  window.addEventListener('beforeunload', event => {
    if (dirty) { event.preventDefault(); event.returnValue = ''; }
  });
});

function updateControlButtons() {
  const locale = getLocale();
  const theme = getTheme();
  // Language labels
  const langText = locale === 'zh' ? 'EN' : '中';
  const el1 = $('#lang-label-login');
  const el2 = $('#lang-label-dash');
  if (el1) el1.textContent = langText;
  if (el2) el2.textContent = langText;
  // Theme icons
  const themeIcon = theme === 'dark' ? '◐' : '◑';
  const ti1 = $('#theme-icon-login');
  const ti2 = $('#theme-icon-dash');
  if (ti1) ti1.textContent = themeIcon;
  if (ti2) ti2.textContent = themeIcon;
}

// ========================
// AUTH MODE TOGGLE
// ========================
function setupAuthModeTabs() {
  $$('.auth-tab').forEach(tab => {
    tab.addEventListener('click', () => {
      if (loginInProgress) return;
      currentAuthMode = tab.dataset.mode;
      $$('.auth-tab').forEach(t => t.classList.remove('active'));
      tab.classList.add('active');
      $$('.auth-panel').forEach(p => p.classList.remove('active'));
      $(`#auth-${currentAuthMode}`).classList.add('active');
      setLoginState('idle', '');
    });
  });
}

// ========================
// LOGIN
// ========================
function setupLoginForm() {
  $('#login-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    if (currentAuthMode === 'apikey') await handleApiKeyLogin();
    else $('#cred-file-input').click();
  });
}

async function handleApiKeyLogin() {
  const clientId = $('#client-id').value.trim();
  const clientSecret = $('#client-secret').value.trim();
  const email = $('#api-email').value.trim();
  const password = $('#api-password').value;
  let serverUrl = '';

  if (!clientId || !clientSecret || !email || !password) {
    setLoginState('error', t('status.fill.all'));
    return;
  }

  try {
    serverUrl = getSelectedServerUrl();
  } catch (err) {
    setLoginState('error', err.message);
    return;
  }

  if (loginInProgress) return;
  loginInProgress = true;
  await signIn({ clientId, clientSecret, email, password, serverUrl });
}

// File credentials stay in memory and never populate the API login form.
async function signIn({ clientId, clientSecret, email, password, serverUrl }) {
  setLoginState('loading', t('status.connecting'));

  try {
    if (!crypto.subtle || !crypto.randomUUID) throw new Error(L('需要 HTTPS 或 localhost','Use HTTPS or localhost'));
    client = new BitwardenClient(serverUrl);

    setLoginState('loading', t('status.apikey.login'));
    const loginResult = await client.loginWithApiKey(clientId, clientSecret, email);

    const kdfConfig = loginResult.kdfConfig;
    setLoginState('loading', `${t('status.kdf')} (${kdfConfig.kdfIterations} ${t('status.kdf.rounds')})...`);
    const masterKey = await makeMasterKey(password, email, kdfConfig);
    const stretched = await stretchKey(masterKey);

    setLoginState('loading', t('status.decrypt.key'));
    try {
      symmetricKey = await decryptSymmetricKey(loginResult.encryptedKey, stretched);
    } catch {
      throw new Error(L('无法解锁，请检查邮箱、主密码和服务器地址。','Could not unlock. Check your email, master password and server URL.'));
    }

    setLoginState('loading', t('status.sync'));
    await loadVault();
    authentication = { email, kdfConfig, encryptedKey: loginResult.encryptedKey };
    await saveSession(stretched);
    enterDashboard();
  } catch (err) {
    symmetricKey = client = authentication = null;
    setLoginState('error', err.message || t('status.login.fail'));
  } finally { loginInProgress = false; }
}

function setLoginState(state, message) {
  const statusEl = $('#login-status');
  const submitBtn = $('#login-btn');
  statusEl.textContent = message;
  statusEl.className = `login-status ${state}`;
  if (state === 'loading') {
    submitBtn.disabled = true;
    submitBtn.textContent = t('modal.processing');
  } else {
    submitBtn.disabled = false;
    submitBtn.textContent = t('login.btn');
  }
}

// ========================
// DASHBOARD ENTRY
// ========================
function enterDashboard() {
  // ── Idempotency guard: if dashboard already showing, don't re-init ──
  const dashEl = $('#dashboard-view');
  if (dashEl.style.display === 'block') {
    // Data may have changed (e.g. second decrypt finished) — refresh badges
    updateSidebarBadges();
    renderFolderList();
    return;
  }

  $('#login-view').style.display = 'none';
  dashEl.style.display = 'block';

  issuesByItem = healthIndex(healthResult);
  baselineIssues = issueKeys();
  if (!isDemoMode) {
    try {
      createActivityLog(symmetricKey, client.serverUrl, localStorage)
        .then(log => { if (client) activity = log; }).catch(() => {});
    } catch { /* local storage is optional */ }
  }
  setupTools();
  setupSidebarNav();
  setupSearch();
  setupFilterTags();
  setupBatchOps();
  setupDetailDrawer();
  setupFolderManagement();
  setupSyncButton();
  setupLogout();
  startIdleLock();
  setLoginState('idle','');
  $('#login-form').reset();
  for (const id of ['client-secret','client-id','api-email','api-password','cred-import-password']) {
    const el = document.getElementById(id);
    if (el) el.value = '';
  }

  // Demo mode banner
  if (isDemoMode) {
    const sidebar = $('#sidebar');
    if (sidebar && !sidebar.querySelector('.demo-banner')) {
      const banner = document.createElement('div');
      banner.className = 'demo-banner';
      banner.innerHTML = `${t('demo.banner')}<br><small>${t('demo.banner.sub')}</small>`;
      sidebar.querySelector('.sidebar-header')?.after(banner);
    }
  }

  updateSidebarBadges();
  renderFolderList();
  switchView('overview');
}

/**
 * Enter demo mode — generate fake data, skip all API calls
 */
function enterDemoMode() {
  if (loginInProgress) return;
  isDemoMode = true;
  const demo = generateDemoData(getLocale());

  // Build demo client stub (all methods are no-ops that return instantly)
  client = {
    softDeleteBulk: async () => {},
    permanentDeleteBulk: async () => {},
    restoreBulk: async () => {},
    bulkMoveCiphersToFolder: async () => {},
    createFolder: async (name) => ({ Id: 'folder-' + Date.now(), Name: name }),
    updateFolder: async () => {},
    deleteFolder: async () => {},
  };

  // Set data directly (plaintext, no decryption needed)
  allDecryptedCiphers = demo.ciphers;
  allDecryptedTrash = demo.trash;
  folderMap = {};
  demo.folders.forEach(f => { folderMap[f.id] = f.name; });
  analysisResult = analyzeCiphers(allDecryptedCiphers);
  healthResult = analyzeHealth(allDecryptedCiphers);

  // Override symmetric key with a dummy so encrypt/decrypt functions don't crash
  // In demo mode we intercept operations before they need real crypto
  symmetricKey = { encKey: new Uint8Array(32), macKey: new Uint8Array(32) };

  enterDashboard();
}

function updateSidebarBadges() {
  const stats = analysisResult.stats;
  const dupCount = stats.exactDuplicateGroups + stats.sameSiteDuplicateGroups;
  $('#badge-dup').textContent = dupCount > 0 ? dupCount : '';
  const noFolderCount = allDecryptedCiphers.filter(c => !c.raw?.FolderId).length;
  $('#badge-nofolder').textContent = noFolderCount > 0 ? noFolderCount : '';
  const issueCount = healthResult.issues.reduce((s, i) => s + i.count, 0);
  $('#badge-health').textContent = issueCount > 0 ? issueCount : '';
  if (issueCount > 0) $('#badge-health').classList.add('danger');
  const trashBadge = $('#badge-trash');
  if (trashBadge) trashBadge.textContent = allDecryptedTrash.length > 0 ? allDecryptedTrash.length : '';
  // Corrupted badge
  const corruptedCount = allDecryptedCiphers.filter(c => c.decrypted?.error || !c.decrypted?.name).length;
  const corruptedBadge = $('#badge-corrupted');
  if (corruptedBadge) corruptedBadge.textContent = corruptedCount > 0 ? corruptedCount : '';
  // Dead URL badge
  const deadBadge = $('#badge-dead-urls');
  if (deadBadge) {
    if (deadUrlCheckDone) {
      deadBadge.textContent = deadUrlItems.length > 0 ? deadUrlItems.length : '';
      if (deadUrlItems.length > 0) deadBadge.classList.add('warn');
    } else {
      deadBadge.textContent = '…';
    }
  }
  // All five type badges
  const typeMap = { 'type-login': 1, 'type-card': 3, 'type-identity': 4, 'type-note': 2, 'type-sshkey': 5 };
  for (const [viewName, typeId] of Object.entries(typeMap)) {
    const count = allDecryptedCiphers.filter(c => (c.raw?.Type ?? c.raw?.type) === typeId).length;
    const badge = $(`#badge-${viewName}`);
    if (badge) badge.textContent = count > 0 ? count : '';
  }
  // Favorites badge
  const favCount = allDecryptedCiphers.filter(c => c.raw?.Favorite || c.decrypted?.favorite).length;
  const favBadge = $('#badge-favorites');
  if (favBadge) favBadge.textContent = favCount > 0 ? favCount : '';
}

// ========================
// SIDEBAR NAVIGATION
// ========================
function setupSidebarNav() {
  const menu = $('#library-menu');
  menu.onclick = () => {
    const opened = $('#sidebar').classList.toggle('open');
    menu.setAttribute('aria-expanded', String(opened));
    if (opened) $('#sidebar .nav-item.active')?.focus();
  };
  $('#sidebar').onkeydown = e => {
    if (e.key === 'Escape' && $('#sidebar').classList.contains('open')) {
      $('#sidebar').classList.remove('open');
      menu.setAttribute('aria-expanded', 'false');
      menu.focus();
    }
  };
  $$('.nav-item[data-view]').forEach(item => {
    item.addEventListener('click', () => {
      switchView(item.dataset.view);
    });
  });
}

let listScroll;
function switchView(view) {
  if ($('#sidebar').classList.contains('open')) {
    $('#sidebar').classList.remove('open');
    $('#library-menu').setAttribute('aria-expanded', 'false');
    $('#library-menu').focus();
  }
  if (currentView !== view) {
    $('#main-content').scrollTop = 0;
    const previous = $('#view-' + currentView);
    previous.onclick = previous.onchange = null;
    previous.replaceChildren();
  }
  currentView = view;

  listScroll?.abort();
  // Update nav active states
  $$('.nav-item[data-view]').forEach(n => { n.classList.remove('active'); n.removeAttribute('aria-current'); });
  $(`.nav-item[data-view="${view}"]`)?.classList.add('active');
  $(`.nav-item[data-view="${view}"]`)?.setAttribute('aria-current', 'page');

  // Also highlight folder item if folder view
  $$('.folder-item').forEach(f => f.classList.remove('active'));
  if (view === 'folder' && selectedFolderId) {
    $(`.folder-item[data-folder-id="${CSS.escape(selectedFolderId)}"]`)?.classList.add('active');
  }

  // Hide all views, show target
  $$('.content-view').forEach(v => v.classList.remove('active'));
  $(`#view-${view}`)?.classList.add('active');

  // Show/hide filter bar (only for folder view)
  const filterBar = $('#filter-bar');
  filterBar.style.display = view === 'folder' ? 'flex' : 'none';

  // Clear selection on view change
  selectedItems.clear();
  updateBatchBar();

  // Render the view
  if (VIEW_TYPE_ID[view]) {
    renderTypeFilteredView(view, VIEW_TYPE_ID[view]);
    return;
  }

  switch (view) {
    case 'search': renderInventory('search', allDecryptedCiphers, L('搜索结果','Search results')); break;
    case 'overview': renderOverview(); break;
    case 'favorites': renderFavoritesView(); break;
    case 'duplicates': renderDuplicatesView(); break;
    case 'nofolder': renderNoFolderView(); break;
    case 'health': renderHealthView(); break;
    case 'folder': renderFolderView(); break;
    case 'credfile': renderCredFileView(); break;
    case 'trash': renderTrashView(); break;
    case 'corrupted': renderCorruptedView(); break;
    case 'dead-urls': renderDeadUrlsView(); break;
  }
}

// ========================
// SEARCH
// ========================
function setupSearch() {
  const input = $('#global-search');
  let timeout;
  input.addEventListener('input', () => {
    clearTimeout(timeout);
    timeout = setTimeout(() => {
      searchQuery = input.value;
      $('#main-content').scrollTop = 0;
      if (currentView === 'overview' && searchQuery.trim()) return switchView('search');
      if (currentView === 'search' && !searchQuery.trim()) return switchView('overview');
      // Re-render whichever view is active
      renderCurrentView();
    }, 200);
  });
}

/**
 * Get the first letter (A-Z) for grouping. Supports Chinese pinyin initials.
 * Uses Intl.Collator with pinyin collation for zero-dependency CJK support.
 */
let _pinyinCollator;
try { _pinyinCollator = new Intl.Collator('zh-CN-u-co-pinyin'); } catch(e) { _pinyinCollator = null; }

function getFirstLetter(name) {
  if (!name) return '#';
  const ch = name.trim().charAt(0);
  if (!ch) return '#';
  const upper = ch.toUpperCase();
  if (upper >= 'A' && upper <= 'Z') return upper;
  // CJK Unified Ideographs range
  if (_pinyinCollator && ch >= '\u4e00' && ch <= '\u9fff') {
    // Boundary characters: first common char for each pinyin initial group
    // Iterate from Z→A, return first match where ch >= boundary
    const letters = 'ZYXWTSRQPONMLKJHGFEDCBA';
    const bounds  = '匝压夕挖他撒然七啪哦拿妈垃咖击哈嘎发鹅搭擦八阿';
    for (let i = 0; i < bounds.length; i++) {
      if (_pinyinCollator.compare(ch, bounds[i]) >= 0) {
        return letters[i];
      }
    }
  }
  return '#';
}

/**
 * Check if a cipher matches the current search query
 */
function matchesSearch(item) {
  return matches(item, searchQuery, folderMap, issuesByItem, activity?.data);
}

function setupKeyboardShortcuts() {
  document.addEventListener('keydown', (e) => {
    const editing = e.target instanceof Element &&
      (e.target.closest('input, textarea, select') || e.target.isContentEditable);
    // "/" to focus search
    if (e.key === '/' && !e.ctrlKey && !e.metaKey && !e.altKey && !e.isComposing && !editing && $('#dashboard-view')?.style.display === 'block') {
      const search = $('#global-search');
      if (search && document.activeElement !== search) {
        e.preventDefault();
        search.focus();
      }
    }
  });
}

// ========================
// FILTER TAGS
// ========================
function renderFilterTags(folderItems) {
  const counts = getFilterCounts(folderItems);

  $('#filter-tags').innerHTML = QUICK_FILTERS.map(f => `
    <button class="filter-tag ${activeFilters.has(f.id) ? 'active' : ''}" aria-pressed="${activeFilters.has(f.id)}" data-filter="${f.id}">
      ${t(f.labelKey)}<span class="tag-count">${counts[f.id]}</span>
    </button>
  `).join('');
}

function setupFilterTags() {
  const container = $('#filter-tags');
  container.addEventListener('click', (e) => {
    const tag = e.target.closest('.filter-tag');
    if (!tag) return;
    const filterId = tag.dataset.filter;
    if (activeFilters.has(filterId)) {
      activeFilters.delete(filterId);
    } else {
      activeFilters.add(filterId);
    }
    switchView(currentView);
  });

  // Sort select
  $('#sort-select').addEventListener('change', (e) => {
    sortId = e.target.value;
    switchView(currentView);
  });
}

// ========================
// BATCH OPERATIONS
// ========================
function moveItemsToTrash(ids) {
  const deletedAt = new Date().toISOString();
  for (const item of allDecryptedCiphers) {
    if (ids.has(item.id)) {
      item.raw.DeletedDate = deletedAt;
      allDecryptedTrash.push(item);
    }
  }
  allDecryptedCiphers = allDecryptedCiphers.filter(item => !ids.has(item.id));
  deadUrlItems = deadUrlItems.filter(item => !ids.has(item.id));
}

function setupBatchOps() {
  $('#batch-cancel-btn').addEventListener('click', () => {
    selectedItems.clear();
    updateBatchBar();
    switchView(currentView);
  });

  $('#batch-delete-btn').addEventListener('click', () => {
    if (selectedItems.size === 0) return;
    const ids = [...selectedItems];
    showConfirm(
      t('batch.delete.title'),
      t('batch.delete.msg', ids.length),
      async () => {
        await runBatch('trash', ids);
      }
    );
  });

  // Batch move to folder
  $('#batch-move-btn').addEventListener('click', () => {
    if (selectedItems.size === 0) return;
    showMoveFolderModal();
  });
}

function updateSelectAll(container) {
  if (container?.classList.contains('inventory')) return;
  const toggle = container?.querySelector('input[id$="-select-all-cb"]');
  if (!toggle) return;
  const boxes = container.querySelectorAll('.item-cb, .item-select-cb');
  const count = Array.from(boxes).filter(box => box.checked).length;
  toggle.checked = count > 0 && count === boxes.length;
  toggle.indeterminate = count > 0 && count < boxes.length;
}

function updateBatchBar() {
  updateSelectAll($('.content-view.active'));
  const bar = $('#batch-bar');
  $('#main-content').classList.toggle('has-selection', selectedItems.size > 0);
  if (selectedItems.size > 0) {
    $('#batch-urls').hidden = !allDecryptedCiphers.some(item => item.type === 1 && selectedItems.has(item.id) && canEdit(item));
    bar.style.display = 'flex';
    $('#batch-count').textContent = `${selectedItems.size} ${t('batch.selected')}`;
  } else {
    bar.style.display = 'none';
  }
}

// ========================
// FOLDER MANAGEMENT
// ========================
function setupFolderManagement() {
  // Add folder button
  $('#folder-add-btn').addEventListener('click', () => showFolderNameModal('create'));

  // Folder modal events
  $('#folder-modal-cancel').addEventListener('click', closeFolderModal);
  $('#move-folder-cancel').addEventListener('click', () => {
    $('#move-folder-modal').close();
  });
}

function renderFolderList() {
  // Build sorted folder list from folderMap
  folderList = Object.entries(folderMap)
    .map(([id, name]) => ({ id, name }))
    .sort((a, b) => a.name.localeCompare(b.name));

  const container = $('#folder-list');
  if (folderList.length === 0) {
    container.innerHTML = `<div class="folder-empty">${t('folder.empty')}</div>`;
    return;
  }

  // Count items per folder
  const folderCounts = {};
  for (const c of allDecryptedCiphers) {
    const fid = c.raw?.FolderId;
    if (fid) folderCounts[fid] = (folderCounts[fid] || 0) + 1;
  }

  container.innerHTML = folderList.map(f => `
    <div class="folder-item ${selectedFolderId === f.id && currentView === 'folder' ? 'active' : ''}" data-folder-id="${escAttr(f.id)}">
      <button type="button" class="entry-name folder-name">${escHtml(f.name)}</button>
      <span class="folder-count">${folderCounts[f.id] || 0}</span>
      <div class="folder-actions">
        <button class="folder-action-btn rename" data-folder-id="${escAttr(f.id)}" title="${t('folder.rename')}">${t('folder.rename')}</button>
        <button class="folder-action-btn delete" data-folder-id="${escAttr(f.id)}" title="${t('folder.delete')}">${t('folder.delete')}</button>
      </div>
    </div>
  `).join('');

  // Click folder item to view
  container.querySelectorAll('.folder-item').forEach(el => {
    el.addEventListener('click', (e) => {
      if (e.target.closest('.folder-action-btn')) return;
      if (selectedFolderId !== el.dataset.folderId) {
        activeFilters.clear();
        $('#main-content').scrollTop = 0;
      }
      selectedFolderId = el.dataset.folderId;
      switchView('folder');
    });
  });

  // Rename buttons
  container.querySelectorAll('.folder-action-btn.rename').forEach(btn => {
    btn.addEventListener('click', (e) => {
      e.stopPropagation();
      showFolderNameModal('rename', btn.dataset.folderId);
    });
  });

  // Delete buttons
  container.querySelectorAll('.folder-action-btn.delete').forEach(btn => {
    btn.addEventListener('click', (e) => {
      e.stopPropagation();
      const folderId = btn.dataset.folderId;
      const folderName = folderMap[folderId] || '';
      const count = folderCounts[folderId] || 0;
      showConfirm(
        t('folder.delete.title'),
        `${t('folder.delete.msg1')}${folderName}${t('folder.delete.msg2')}${count}${t('folder.delete.msg3')}`,
        async () => {
          try {
            await client.deleteFolder(folderId);
            if (isDemoMode) {
              delete folderMap[folderId];
              for (const item of allDecryptedCiphers) if (item.raw.FolderId === folderId) item.raw.FolderId = null;
            }
            if (selectedFolderId === folderId) {
              selectedFolderId = null;
              switchView('type-login');
            }
            showToast(`${folderName} ${t('folder.deleted.ok')}`, 'success');
          } catch (err) {
            showToast(t('server.folder.delete.fail.rollback', err.message), 'error');
            await resyncVault();
            return;
          }
          resyncVault();
        }
      );
    });
  });
}

function showFolderNameModal(mode, folderId = null) {
  const modal = $('#folder-modal');
  const input = $('#folder-name-input');
  const title = $('#folder-modal-title');
  const confirmBtn = $('#folder-modal-confirm');

  if (mode === 'create') {
    title.textContent = t('folder.new');
    input.value = '';
  } else {
    title.textContent = t('folder.rename.title');
    input.value = folderMap[folderId] || '';
  }

  modal.showModal();
  input.focus();

  const handleConfirm = async () => {
    const name = input.value.trim();
    if (!name) { showToast(t('folder.name.required'), 'error'); return; }

    confirmBtn.disabled = true;
    confirmBtn.textContent = t('modal.processing');

    try {
      const encName = isDemoMode ? name : await encryptString(name, symmetricKey);
      if (mode === 'create') {
        const result = await client.createFolder(encName);
        if (isDemoMode) folderMap[result.Id] = name;
        showToast(`${name} ${t('folder.created.ok')}`, 'success');
      } else {
        await client.updateFolder(folderId, encName);
        if (isDemoMode) folderMap[folderId] = name;
        showToast(`${t('folder.renamed.ok')} ${name}`, 'success');
      }
      closeFolderModal();
      await resyncVault();
    } catch (err) {
      showToast(`${t('toast.op.fail')}: ${err.message}`, 'error');
    } finally {
      confirmBtn.disabled = false;
      confirmBtn.textContent = t('modal.confirm');
    }
  };

  confirmBtn.onclick = handleConfirm;
  input.onkeydown = (e) => { if (e.key === 'Enter') { e.preventDefault(); handleConfirm(); } };
}

function closeFolderModal() {
  $('#folder-modal').close();
}

function showMoveFolderModal(ids = Array.from(selectedItems)) {
  const modal = $('#move-folder-modal');
  $('#move-title').textContent = t('move.title');
  const list = $('#move-folder-list');

  list.innerHTML = `
    <button class="move-folder-option" data-folder-id="__none__">
      <span>${t('folder.none')}</span>
    </button>
    ${folderList.map(f => `
      <button class="move-folder-option" data-folder-id="${escAttr(f.id)}">
        <span>${escHtml(f.name)}</span>
      </button>
    `).join('')}
  `;

  modal.showModal();

  list.querySelectorAll('.move-folder-option').forEach(btn => {
    btn.addEventListener('click', async () => {
      const targetFolderId = btn.dataset.folderId;
      const realFolderId = targetFolderId === '__none__' ? null : targetFolderId;
      const folderName = realFolderId ? folderMap[realFolderId] : t('item.no.folder');

      modal.close();
      await runBatch('move', ids, { folderId: realFolderId, folderName });
    });
  });
}

// ========================
// FOLDER VIEW
// ========================
function renderFolderView() {
  if (!selectedFolderId) {
    $('#view-folder').textContent = t('folder.select');
    return;
  }
  const items = allDecryptedCiphers.filter(c => c.raw.FolderId === selectedFolderId);
  renderFilterTags(items);
  renderInventory('folder', searchAndFilter(items, { activeFilters, sortId }), folderMap[selectedFolderId] || t('folder.unknown'));
}

function setupDetailDrawer() {
  $('#detail-close-btn').addEventListener('click', closeDetailDrawer);
  const dialog = $('#detail-overlay');
  dialog.addEventListener('cancel', event => {
    event.preventDefault();
    closeDetailDrawer();
  });
  $('#detail-overlay').addEventListener('click', (e) => {
    if (e.target === $('#detail-overlay')) closeDetailDrawer();
  });
}

async function openDetailDrawer(cipher) {
  if (dirty || (cipher.decrypted.reprompt === 1 && !await requireAccess([cipher]))) return;
  stopClock();
  const overlay = $('#detail-overlay');
  if (!overlay.open) overlay.showModal();
  $('#detail-body').scrollTop = 0;

  $('#detail-title').textContent = cipher.decrypted?.name || t('item.untitled');

  const body = $('#detail-body');
  const typeLabels = { 1: t('detail.type.login'), 2: t('detail.type.note'), 3: t('detail.type.card'), 4: t('detail.type.identity'), 5: t('detail.type.ssh') };
  const d = cipher.decrypted;

  const actions = [];
  const action = (kind, value) => {
    const index = actions.push({ kind, value }) - 1;
    return `<button type="button" class="${kind === 'show' ? 'pw-toggle' : 'copy-btn'}" data-drawer-action="${index}" ${kind === 'show' ? 'aria-pressed="false"' : ''}>${t('drawer.' + kind)}</button>`;
  };
  const detailField = (label, value, copyable) => `<div class="detail-field"><div class="detail-label">${escHtml(label)}</div>
    <div class="detail-value"><span>${escHtml(value)}</span>${copyable ? action('copy', value) : ''}</div></div>`;
  let html = '';

  // ── Section: Item Info ──
  html += `<div class="detail-section">
    <div class="detail-section-title">${t('detail.section.info')}</div>
    ${detailField(t('detail.type'), typeLabels[cipher.type] || t('detail.type.unknown'), false)}
    ${detailField(t('detail.folder'), folderMap[cipher.raw?.FolderId] || t('item.no.folder'), false)}
    ${d.favorite ? `<div class="detail-field"><div class="detail-label">${t('detail.favorite')}</div><div class="detail-value">${t('detail.favorited')}</div></div>` : ''}
    ${d.organizationId ? detailField(t('detail.org'), d.organizationId, false) : ''}
  </div>`;

  // ── Section: Login Credentials ──
  if (cipher.type === 1) {
    html += `<div class="detail-section"><div class="detail-section-title">${t('detail.section.login')}</div>`;
    if (d.username) html += detailField(t('detail.username'), d.username, true);

    const pw = d.password || '';
    if (pw) {
      html += `<div class="detail-field">
        <div class="detail-label">${t('detail.password')}</div>
        <div class="detail-value">
          <span class="detail-pw" id="pw-display">${'•'.repeat(Math.min(pw.length, 20))}</span>
          ${action('show', pw)}
          ${action('copy', pw)}
        </div>
      </div>`;
    }

    if (d.totp) {
      html += `<div class="detail-field"><div class="detail-label">TOTP</div>
        <div class="detail-value"><strong id="otp-code"></strong><span id="otp-time"></span>
        <button class="copy-btn" id="otp-copy" disabled>${t('drawer.copy')}</button></div></div>`;
      html += `<div class="detail-field">
        <div class="detail-label">${t('detail.totp.key')}</div>
        <div class="detail-value">
          <span class="detail-pw">${'•'.repeat(12)}</span>
          ${action('show', d.totp)}
          ${action('copy', d.totp)}
        </div>
      </div>`;
    }

    if (d.passwordRevisionDate) {
      html += detailField(t('detail.pw.date'), new Date(d.passwordRevisionDate).toLocaleString(getLocale() === 'zh' ? 'zh-CN' : 'en-US'), false);
    }

    // Passkeys
    const passkeys = cipher.raw?.Login?.Fido2Credentials || [];
    if (passkeys.length > 0) {
      html += `<div class="detail-field"><div class="detail-label">${t('detail.passkey')}</div>
        <div class="detail-value"><span class="has-passkey">${passkeys.length}${t('detail.passkey.count')}</span></div></div>`;
    }
    html += '</div>';
  }

  // ── Section: URIs ──
  const uris = d.uris?.filter(Boolean) || [];
  if (uris.length > 0) {
    html += `<div class="detail-section"><div class="detail-section-title">${t('detail.section.autofill')}</div>`;
    uris.forEach((u, idx) => {
      html += `<div class="detail-field"><div class="detail-label">${t('detail.uri')} ${uris.length > 1 ? idx + 1 : ''}</div>
        <div class="detail-value">${escHtml(u)}
          ${action('copy', u)}
        </div></div>`;
    });
    html += '</div>';
  }

  // ── Section: Card ──
  if (cipher.type === 3 && d.card) {
    html += `<div class="detail-section"><div class="detail-section-title">${t('detail.section.card')}</div>`;
    if (d.card.brand) html += detailField(t('detail.card.brand'), d.card.brand, false);
    if (d.card.cardholderName) html += detailField(t('detail.card.holder'), d.card.cardholderName, true);
    if (d.card.number) {
      html += `<div class="detail-field"><div class="detail-label">${t('detail.card.number')}</div>
        <div class="detail-value">
          <span class="detail-pw">${'•'.repeat(12)}</span>
          ${action('show', d.card.number)}
          ${action('copy', d.card.number)}
        </div></div>`;
    }
    if (d.card.expMonth || d.card.expYear) {
      html += detailField(t('detail.card.expiry'), `${d.card.expMonth || '??'}/${d.card.expYear || '????'}`, false);
    }
    if (d.card.code) {
      html += `<div class="detail-field"><div class="detail-label">${t('detail.card.cvv')}</div>
        <div class="detail-value">
          <span class="detail-pw">•••</span>
          ${action('show', d.card.code)}
          ${action('copy', d.card.code)}
        </div></div>`;
    }
    html += '</div>';
  }

  // ── Section: Identity ──
  if (cipher.type === 4 && d.identity) {
    const id = d.identity;
    html += `<div class="detail-section"><div class="detail-section-title">${t('detail.section.identity')}</div>`;
    const idFields = [
      [t('detail.id.title'), id.title], [t('detail.id.first'), id.firstName], [t('detail.id.middle'), id.middleName],
      [t('detail.id.last'), id.lastName], [t('detail.id.company'), id.company], [t('detail.id.email'), id.email],
      [t('detail.id.phone'), id.phone], [t('detail.id.user'), id.username],
      [t('detail.id.passport'), id.passportNumber], [t('detail.id.license'), id.licenseNumber],
      ['SSN', id.ssn],
      [t('detail.id.addr1'), id.address1], [t('detail.id.addr2'), id.address2], [t('detail.id.addr3'), id.address3],
      [t('detail.id.city'), id.city], [t('detail.id.state'), id.state],
      [t('detail.id.zip'), id.postalCode], [t('detail.id.country'), id.country],
    ];
    idFields.forEach(([label, val]) => {
      if (val) html += detailField(label, val, true);
    });
    html += '</div>';
  }

  // ── Section: SSH Key ──
  if (cipher.type === 5 && d.sshKey) {
    const ssh = d.sshKey;
    html += `<div class="detail-section"><div class="detail-section-title">${t('detail.type.ssh')}</div>`;
    if (ssh.publicKey) html += detailField(t('detail.ssh.public'), ssh.publicKey, true);
    if (ssh.keyFingerprint) html += detailField(t('detail.ssh.fingerprint'), ssh.keyFingerprint, true);
    if (ssh.privateKey) {
      html += `<div class="detail-field"><div class="detail-label">${t('detail.ssh.private')}</div>
        <div class="detail-value">
          <span class="detail-pw">${'•'.repeat(20)}</span>
          ${action('show', ssh.privateKey)}
          ${action('copy', ssh.privateKey)}
        </div></div>`;
    }
    html += '</div>';
  }

  // ── Section: Custom Fields ──
  if (d.fields && d.fields.length > 0) {
    html += `<div class="detail-section"><div class="detail-section-title">${t('detail.section.fields')}</div>`;
    d.fields.forEach(f => {
      if (f.type === 1) { // hidden
        html += `<div class="detail-field"><div class="detail-label">${escHtml(f.name || t('detail.field.noname'))}</div>
          <div class="detail-value">
            <span class="detail-pw">${'•'.repeat(8)}</span>
            ${action('show', f.value || '')}
            ${action('copy', f.value || '')}
          </div></div>`;
      } else if (f.type === 2) { // boolean
        html += detailField(f.name || t('detail.field.noname'), f.value === 'true' ? t('detail.field.yes') : t('detail.field.no'), false);
      } else if (f.type === 3) {
        html += detailField(f.name || t('detail.field.noname'), `${t('edit.field.linked')} #${f.linkedId ?? '—'}`, false);
      } else {
        html += detailField(f.name || t('detail.field.noname'), f.value || '', true);
      }
    });
    html += '</div>';
  }

  // ── Section: Password History ──
  if (d.passwordHistory && d.passwordHistory.length > 0) {
    html += `<div class="detail-section"><div class="detail-section-title">${t('detail.password.history')} (${d.passwordHistory.length})</div>`;
    d.passwordHistory.forEach((ph, idx) => {
      const pw = ph.password || '';
      const date = ph.lastUsedDate ? new Date(ph.lastUsedDate).toLocaleString(getLocale() === 'zh' ? 'zh-CN' : 'en-US') : '';
      html += `<div class="detail-field">
        <div class="detail-label">${date || `#${idx + 1}`}</div>
        <div class="detail-value">
          <span class="detail-pw">${'•'.repeat(Math.min(pw.length, 16))}</span>
          ${action('show', pw)}
          ${action('copy', pw)}
        </div>
      </div>`;
    });
    html += '</div>';
  }

  // ── Section: Notes ──
  if (d.notes) {
    html += `<div class="detail-section"><div class="detail-section-title">${t('detail.section.extra')}</div>
      <div class="detail-field"><div class="detail-label">${t('detail.notes')}</div>
        <div class="detail-value" style="white-space:pre-wrap">${escHtml(d.notes)}</div></div>`;
    if (d.reprompt === 1) {
      html += `<div class="detail-field"><div class="detail-label">${t('detail.reprompt')}</div><div class="detail-value">${t('detail.reprompt.enabled')}</div></div>`;
    }
    html += '</div>';
  } else if (d.reprompt === 1) {
    html += `<div class="detail-section"><div class="detail-section-title">${t('detail.section.extra')}</div>
      <div class="detail-field"><div class="detail-label">${t('detail.reprompt')}</div><div class="detail-value">${t('detail.reprompt.enabled')}</div></div></div>`;
  }

  // ── Section: Metadata ──
  html += `<details class="detail-section detail-meta-section"><summary>${t('drawer.metadata')}</summary>
    ${detailField(t('detail.date.modified'), new Date(cipher.raw?.RevisionDate).toLocaleString(getLocale() === 'zh' ? 'zh-CN' : 'en-US'), false)}
    ${d.creationDate ? detailField(t('detail.date.created'), new Date(d.creationDate).toLocaleString(getLocale() === 'zh' ? 'zh-CN' : 'en-US'), false) : ''}
    ${detailField('ID', cipher.id, true)}
  </details>`;

  // ── Edit + Delete Buttons ──
  if (currentView !== 'trash') html += `<div class="detail-actions">
    <button class="detail-edit-btn" id="detail-edit-btn" ${canEdit(cipher) ? '' : 'disabled'}>${t('detail.btn.edit')}</button>
    <button class="detail-delete-btn" id="detail-delete-btn">${t('detail.btn.delete')}</button>
  </div>`;

  // ── Diagnostic Buttons (only for corrupted items) ──
  const isCorrupted = d.error || !d.name;
  if (isCorrupted) {
    html += `<div class="detail-actions detail-diag-actions" style="margin-top:4px;gap:8px">
      <button class="detail-diag-btn" id="detail-log-btn">${t('detail.diag.log')}</button>
      <button class="detail-diag-btn detail-refetch-btn" id="detail-refetch-btn">${t('detail.diag.refetch')}</button>
    </div>`;
  }

  body.innerHTML = html;
  if ($('#otp-code')) startOtp(d.totp, cipher.id);
  body.querySelectorAll('[data-drawer-action]').forEach(btn => {
    const { kind, value } = actions[Number(btn.dataset.drawerAction)];
    btn.onclick = async () => {
      if (kind === 'show') {
        const shown = btn.getAttribute('aria-pressed') === 'true';
        btn.previousElementSibling.textContent = shown ? '••••••••' : value;
        btn.setAttribute('aria-pressed', String(!shown));
        btn.textContent = t(shown ? 'drawer.show' : 'drawer.hide');
      } else {
        try {
          await navigator.clipboard.writeText(value);
          if (cipher.type === 1 && !cipher.raw.DeletedDate) recordUse(cipher.id);
          btn.textContent = t('drawer.copied');
          setTimeout(() => { btn.textContent = t('drawer.copy'); }, 1500);
        } catch { showToast(t('drawer.copy.fail'), 'error'); }
      }
    };
  });

  // Wire up edit button
  $('#detail-edit-btn')?.addEventListener('click', () => {
    closeDetailDrawer();
    openEditDrawer(cipher);
  });

  // Wire up delete button
  $('#detail-delete-btn')?.addEventListener('click', () => deleteCurrentCipher(cipher));

  // Wire up diagnostic buttons
  if (isCorrupted) {
    $('#detail-log-btn')?.addEventListener('click', () => showDecryptLog(cipher));
    $('#detail-refetch-btn')?.addEventListener('click', () => refetchSingleCipher(cipher));
  }
}

/**
 * Show decrypt log modal for a cipher
 */
function showDecryptLog(cipher) {
  const log = cipher.decrypted?.decryptLog || [];
  const errors = cipher.decrypted?.decryptErrors || [];

  const html = `<dialog class="decrypt-log-overlay" id="decrypt-log-overlay" aria-labelledby="decrypt-title">
    <div class="decrypt-log-modal">
      <div class="decrypt-log-header">
        <span id="decrypt-title">${t('log.title')} · ${escHtml(cipher.decrypted?.name || t('item.untitled'))}</span>
        <button class="decrypt-log-close" id="decrypt-log-close" aria-label="Close" autofocus>✕</button>
      </div>
      <div class="decrypt-log-summary">
        <span>ID: <code>${escHtml(cipher.id)}</code></span>
        <span>${t('log.status')}: ${errors.length > 0 ? `<span style="color:#f87171">${errors.length} ${t('log.fields.failed')}</span>` : `<span style="color:#4ade80">${t('log.all.ok')}</span>`}</span>
        ${errors.length > 0 ? `<span>${t('log.failed.fields')}: <code>${escHtml(errors.join(', '))}</code></span>` : ''}
      </div>
      <div class="decrypt-log-body">
        <table class="decrypt-log-table">
          <thead><tr><th>${t('log.field')}</th><th>${t('log.status')}</th><th>${t('log.detail')}</th></tr></thead>
          <tbody>
            ${log.map(entry => {
              const icon = entry.status;
              const cls = entry.status === 'fail' ? 'log-fail' : entry.status === 'ok' ? 'log-ok' : 'log-skip';
              return `<tr class="${cls}"><td>${escHtml(entry.field)}</td><td>${icon}</td><td>${escHtml(entry.detail)}</td></tr>`;
            }).join('')}
          </tbody>
        </table>
        ${log.length === 0 ? `<div style="padding:16px;text-align:center;color:var(--text-secondary)">${t('log.empty')}</div>` : ''}
      </div>
    </div>
  </dialog>`;

  document.body.insertAdjacentHTML('beforeend', html);

  const overlay = $('#decrypt-log-overlay');
  overlay.onclose = () => overlay.remove();
  overlay.showModal();
  overlay.addEventListener('click', (e) => {
    if (e.target === overlay) overlay.close();
  });
  $('#decrypt-log-close')?.addEventListener('click', () => overlay.close());
}

/**
 * Re-fetch a single cipher from the API and re-decrypt it
 */
async function refetchSingleCipher(cipher) {
  try {
    if (isDemoMode) return;
    const entry = normalizeCipher(await client.getCipher(cipher.id));
    if (entry.Id !== cipher.id || !!entry.DeletedDate !== !!cipher.raw.DeletedDate) throw new Error('Item changed. Sync first.');
    const fresh = await decryptItem(entry, symmetricKey);
    if (fresh.decrypted.error) throw new Error(t('item.decrypt.fail'));
    Object.assign(cipher, fresh);
    refreshViews();
    closeDetailDrawer();
    await openDetailDrawer(fresh);
    showToast(t('sync.vault.ok'), 'success');
  } catch (error) { showToast(error.message, 'error'); }
}

function closeDetailDrawer() {
  if (saving) return;
  if (dirty) {
    const drawer = $('#detail-overlay');
    drawer.setAttribute('closedby', 'none');
    $('#confirm-modal').addEventListener('close', () => drawer.removeAttribute('closedby'), { once:true });
    showConfirm(L('放弃更改？','Discard changes?'), L('未保存的内容将丢失。','Unsaved edits will be lost.'), () => {
      dirty = false;
      closeDetailDrawer();
    });
    return;
  }
  stopClock();
  $('#detail-overlay').close();
  $('#detail-body').replaceChildren();
  $('#detail-title').textContent = '';
}

async function openEditDrawer(cipher) {
  if (!canEdit(cipher) || dirty || (cipher.decrypted.reprompt === 1 && !await requireAccess([cipher]))) return;
  stopClock();
  const overlay = $('#detail-overlay');
  if (!overlay.open) overlay.showModal();
  $('#detail-body').scrollTop = 0;

  $('#detail-title').textContent = t('edit.title.prefix') + (cipher.decrypted?.name || t('item.untitled'));

  const body = $('#detail-body');
  const d = cipher.decrypted;
  const uris = d.uris || [];
  const fields = d.fields || [];

  // Build folder options
  const folderOptions = Object.entries(folderMap)
    .map(([id, name]) => `<option value="${escAttr(id)}" ${cipher.raw?.FolderId === id ? 'selected' : ''}>${escHtml(name)}</option>`)
    .join('');

  let html = '<div class="edit-form">';

  // ── Item Info ──
  html += `<div class="edit-section">
    <div class="edit-section-title">${t('edit.section.info')}</div>
    <div class="edit-field">
      <label for="edit-name">${t('edit.label.name')}</label>
      <input type="text" id="edit-name" value="${escAttr(d.name || '')}">
    </div>
    <div class="edit-field">
      <label for="edit-folder">${t('edit.label.folder')}</label>
      <select id="edit-folder">
        <option value="">${t('edit.folder.none')}</option>
        ${folderOptions}
      </select>
    </div>
  </div>`;

  // ── Login Credentials ──
  if (cipher.type === 1) {
    html += `<div class="edit-section">
      <div class="edit-section-title">${t('edit.section.login')}</div>
      <div class="edit-field">
        <label for="edit-username">${t('edit.label.user')}</label>
        <input type="text" id="edit-username" value="${escAttr(d.username || '')}">
      </div>
      <div class="edit-field">
        <label for="edit-password">${t('edit.label.pw')}</label>
        <input type="password" id="edit-password" autocomplete="new-password">
      </div>
      <div class="edit-field">
        <label for="edit-totp">${t('detail.totp.key')}</label>
        <input type="text" id="edit-totp" autocomplete="off" placeholder="otpauth:// or key">
      </div>
    </div>`;

    // ── URIs ──
    html += `<div class="edit-section">
      <div class="edit-section-title">${t('edit.section.uris')}</div>
      <div id="edit-uris-container">
        ${uris.map((u, i) => `<div class="uri-row" data-idx="${i}">
          <input type="text" class="edit-uri" value="${escAttr(u)}">
          <button class="uri-remove-btn" type="button">✕</button>
        </div>`).join('')}
      </div>
      <button class="add-btn" type="button" id="add-uri-btn">${t('edit.add.uri')}</button>
    </div>`;
  }

  // ── Card Fields ──
  if (cipher.type === 3) {
    const card = d.card || {};
    const brandOptions = ['', 'Visa', 'Mastercard', 'Amex', 'Discover', 'Diners Club', 'JCB', 'Maestro', 'UnionPay', 'RuPay', 'Other']
      .map(b => `<option value="${b}" ${(card.brand || '') === b ? 'selected' : ''}>${b || t('edit.none')}</option>`).join('');
    html += `<div class="edit-section">
      <div class="edit-section-title">${t('edit.section.card')}</div>
      <div class="edit-field">
        <label for="edit-card-cardholderName">${t('edit.card.holder')}</label>
        <input type="text" id="edit-card-cardholderName" value="${escAttr(card.cardholderName || '')}">
      </div>
      <div class="edit-field">
        <label for="edit-card-number">${t('edit.card.number')}</label>
        <input type="text" id="edit-card-number" value="${escAttr(card.number || '')}" placeholder="1234 5678 9012 3456">
      </div>
      <div class="edit-field" style="display:flex;gap:12px">
        <div style="flex:1">
          <label for="edit-card-expMonth">${t('edit.card.exp.month')}</label>
          <input type="text" id="edit-card-expMonth" value="${escAttr(card.expMonth || '')}" placeholder="MM">
        </div>
        <div style="flex:1">
          <label for="edit-card-expYear">${t('edit.card.exp.year')}</label>
          <input type="text" id="edit-card-expYear" value="${escAttr(card.expYear || '')}" placeholder="YYYY">
        </div>
      </div>
      <div class="edit-field">
        <label for="edit-card-code">${t('edit.card.cvv')}</label>
        <input type="password" id="edit-card-code" autocomplete="off">
      </div>
      <div class="edit-field">
        <label for="edit-card-brand">${t('edit.card.brand')}</label>
        <select id="edit-card-brand">${brandOptions}</select>
      </div>
    </div>`;
  }

  // ── Identity Fields ──
  if (cipher.type === 4) {
    const id = d.identity || {};
    const titleOptions = [
      { v: '', l: t('edit.none') }, { v: 'Mr', l: 'Mr' }, { v: 'Mrs', l: 'Mrs' },
      { v: 'Ms', l: 'Ms' }, { v: 'Mx', l: 'Mx' }, { v: 'Dr', l: 'Dr' }
    ].map(o => `<option value="${o.v}" ${(id.title || '') === o.v ? 'selected' : ''}>${o.l}</option>`).join('');

    html += `<div class="edit-section">
      <div class="edit-section-title">${t('edit.section.identity')}</div>
      <div class="edit-field">
        <label for="edit-id-title">${t('edit.id.title')}</label>
        <select id="edit-id-title">${titleOptions}</select>
      </div>
      <div class="edit-field" style="display:flex;gap:12px">
        <div style="flex:1"><label for="edit-id-firstName">${t('edit.id.first')}</label><input type="text" id="edit-id-firstName" value="${escAttr(id.firstName || '')}"></div>
        <div style="flex:1"><label for="edit-id-middleName">${t('edit.id.middle')}</label><input type="text" id="edit-id-middleName" value="${escAttr(id.middleName || '')}"></div>
        <div style="flex:1"><label for="edit-id-lastName">${t('edit.id.last')}</label><input type="text" id="edit-id-lastName" value="${escAttr(id.lastName || '')}"></div>
      </div>
      <div class="edit-field">
        <label for="edit-id-username">${t('edit.id.username')}</label>
        <input type="text" id="edit-id-username" value="${escAttr(id.username || '')}">
      </div>
      <div class="edit-field">
        <label for="edit-id-company">${t('edit.id.company')}</label>
        <input type="text" id="edit-id-company" value="${escAttr(id.company || '')}">
      </div>
      <div class="edit-field" style="display:flex;gap:12px">
        <div style="flex:1"><label for="edit-id-email">${t('edit.id.email')}</label><input type="email" id="edit-id-email" value="${escAttr(id.email || '')}"></div>
        <div style="flex:1"><label for="edit-id-phone">${t('edit.id.phone')}</label><input type="tel" id="edit-id-phone" value="${escAttr(id.phone || '')}"></div>
      </div>
      <div class="edit-field" style="display:flex;gap:12px">
        <div style="flex:1"><label for="edit-id-ssn">${t('edit.id.ssn')}</label><input type="text" id="edit-id-ssn" value="${escAttr(id.ssn || '')}"></div>
        <div style="flex:1"><label for="edit-id-passportNumber">${t('edit.id.passport')}</label><input type="text" id="edit-id-passportNumber" value="${escAttr(id.passportNumber || '')}"></div>
      </div>
      <div class="edit-field">
        <label for="edit-id-licenseNumber">${t('edit.id.license')}</label>
        <input type="text" id="edit-id-licenseNumber" value="${escAttr(id.licenseNumber || '')}">
      </div>
    </div>
    <div class="edit-section">
      <div class="edit-section-title">${t('edit.section.address')}</div>
      <div class="edit-field"><label for="edit-id-address1">${t('edit.id.address1')}</label><input type="text" id="edit-id-address1" value="${escAttr(id.address1 || '')}"></div>
      <div class="edit-field"><label for="edit-id-address2">${t('edit.id.address2')}</label><input type="text" id="edit-id-address2" value="${escAttr(id.address2 || '')}"></div>
      <div class="edit-field"><label for="edit-id-address3">${t('edit.id.address3')}</label><input type="text" id="edit-id-address3" value="${escAttr(id.address3 || '')}"></div>
      <div class="edit-field" style="display:flex;gap:12px">
        <div style="flex:1"><label for="edit-id-city">${t('edit.id.city')}</label><input type="text" id="edit-id-city" value="${escAttr(id.city || '')}"></div>
        <div style="flex:1"><label for="edit-id-state">${t('edit.id.state')}</label><input type="text" id="edit-id-state" value="${escAttr(id.state || '')}"></div>
      </div>
      <div class="edit-field" style="display:flex;gap:12px">
        <div style="flex:1"><label for="edit-id-postalCode">${t('edit.id.postal')}</label><input type="text" id="edit-id-postalCode" value="${escAttr(id.postalCode || '')}"></div>
        <div style="flex:1"><label for="edit-id-country">${t('edit.id.country')}</label><input type="text" id="edit-id-country" value="${escAttr(id.country || '')}"></div>
      </div>
    </div>`;
  }

  // ── SSH Key Fields ──
  if (cipher.type === 5) {
    const ssh = d.sshKey || {};
    html += `<div class="edit-section">
      <div class="edit-section-title">${t('edit.section.ssh')}</div>
      <div class="edit-field">
        <label for="edit-ssh-publicKey">${t('detail.ssh.public')}</label>
        <textarea id="edit-ssh-publicKey" rows="3" style="font-family:monospace;font-size:0.82rem">${escHtml(ssh.publicKey || '')}</textarea>
      </div>
      <div class="edit-field">
        <label for="edit-ssh-privateKey">${t('detail.ssh.private')}</label>
        <textarea id="edit-ssh-privateKey" rows="5" style="font-family:monospace;font-size:0.82rem"></textarea>
      </div>
      <div class="edit-field">
        <label for="edit-ssh-keyFingerprint">${t('detail.ssh.fingerprint')}</label>
        <input type="text" id="edit-ssh-keyFingerprint" value="${escAttr(ssh.keyFingerprint || '')}" style="font-family:monospace">
      </div>
    </div>`;
  }

  // ── Notes + Reprompt ──
  html += `<div class="edit-section">
    <div class="edit-section-title">${t('detail.section.extra')}</div>
    <div class="edit-field">
      <label for="edit-notes">${t('edit.section.notes')}</label>
      <textarea id="edit-notes">${escHtml(d.notes || '')}</textarea>
    </div>
    <div class="edit-field" style="display:flex;align-items:center;gap:8px">
      <input type="checkbox" id="edit-favorite" ${d.favorite ? 'checked' : ''}>
      <label for="edit-favorite" style="margin:0;text-transform:none;font-size:0.88rem">${t('edit.favorite')}</label>
    </div>
    <div class="edit-field" style="display:flex;align-items:center;gap:8px">
      <input type="checkbox" id="edit-reprompt" ${d.reprompt === 1 ? 'checked' : ''}>
      <label for="edit-reprompt" style="margin:0;text-transform:none;font-size:0.88rem">${t('detail.reprompt')}</label>
    </div>
  </div>`;

  // ── Custom Fields (4 types: 0=text, 1=hidden, 2=boolean, 3=linked) ──
  const fieldTypeLabel = { 0: t('edit.field.text'), 1: t('edit.field.hidden'), 2: t('edit.field.boolean'), 3: t('edit.field.linked') };
  function linkedInput(value) {
    if (cipher.type === 1) return `<select class="edit-field-value" aria-label="Linked ID">${[...new Set([100,101,value].filter(v=>v!=null))].map(id => `<option value="${Number(id)}" ${id === value ? 'selected' : ''}>${id===100?t('detail.username'):id===101?t('detail.password'):Number(id)}</option>`).join('')}</select>`;
    return `<input type="number" min="0" step="1" class="edit-field-value" value="${escAttr(String(value ?? ''))}" placeholder="Linked ID" required>`;
  }
  function buildFieldRow(f = { name: '', value: '', type: 0 }, idx = 0) {
    const typeOptions = [0,1,2,3].map(t =>
      `<option value="${t}" ${f.type === t ? 'selected' : ''}>${fieldTypeLabel[t]}</option>`
    ).join('');
    let valueHtml = '';
    if (f.type === 3) {
      valueHtml = linkedInput(f.linkedId);
    } else if (f.type === 2) {
      valueHtml = `<label class="cf-checkbox-wrap"><input type="checkbox" class="edit-field-value" ${f.value === 'true' ? 'checked' : ''} data-field-type="2"><span>${t('edit.field.enabled')}</span></label>`;
    } else {
      const inputType = f.type === 1 ? 'password' : 'text';
      const placeholder = f.type === 3 ? t('edit.field.placeholder.linked') : t('edit.field.placeholder.value');
      valueHtml = `<input type="${inputType}" class="edit-field-value" autocomplete="off" placeholder="${placeholder}" data-field-type="${f.type}">`;
    }
    return `<div class="custom-field-row" data-idx="${idx}">
      <div class="cf-name-type">
        <input type="text" class="edit-field-name" value="${escAttr(f.name || '')}" placeholder="${t('edit.field.placeholder.name')}">
        <select class="edit-field-type">${typeOptions}</select>
      </div>
      <div class="cf-value-action">
        ${valueHtml}
        <button class="field-remove-btn" type="button">✕</button>
      </div>
    </div>`;
  }
  html += `<div class="edit-section">
    <div class="edit-section-title">${t('detail.section.fields')}</div>
    <div id="edit-fields-container">
      ${fields.map((f, i) => buildFieldRow(f, i)).join('')}
    </div>
    <button class="add-btn" type="button" id="add-field-btn">${t('edit.field.add')}</button>
  </div>`;

  // ── Passkeys (read-only info) ──
  const passkeys = cipher.raw?.Login?.Fido2Credentials || [];
  if (passkeys.length > 0) {
    html += `<div class="edit-section">
      <div class="edit-section-title">${t('detail.passkey')}</div>
      <div class="detail-field"><div class="detail-value"><span class="has-passkey">${passkeys.length}${t('detail.passkey.count')} ${t('edit.passkey.readonly')}</span></div></div>
    </div>`;
  }

  // ── Actions ──
  html += `<div class="edit-actions">
    <button class="edit-save-btn" id="edit-save-btn">${t('edit.btn.save')}</button>
    <button class="edit-cancel-btn" id="edit-cancel-btn">${t('edit.btn.cancel')}</button>
  </div>
  <div class="edit-danger-zone">
    <button class="edit-delete-btn" id="edit-delete-btn">${t('detail.delete')}</button>
  </div>`;

  html += '</div>';
  body.innerHTML = html;

  // Wire up add buttons
  function addMatch(row, match) {
    const select = document.createElement('select');
    select.className = 'uri-match';
    select.setAttribute('aria-label', L('匹配方式','Match rule'));
    select.innerHTML = matchOptions(match);
    row.querySelector('input').after(select);
  }
  body.querySelectorAll('.uri-row').forEach(row => addMatch(row, cipher.raw.Login?.Uris?.[row.dataset.idx]?.Match));
  if ($('#edit-password')) {
    const button = document.createElement('button');
    button.className = 'add-btn';
    button.textContent = L('生成密码','Generate password');
    button.onclick = () => passwordGenerator($('#edit-password'));
    $('#edit-password').after(button);
  }
  $('#add-uri-btn')?.addEventListener('click', () => {
    const container = $('#edit-uris-container');
    const div = document.createElement('div');
    div.className = 'uri-row';
    div.innerHTML = `<input type="text" class="edit-uri" value="" placeholder="https://">
      <button class="uri-remove-btn" type="button">✕</button>`;
    addMatch(div, null);
    container.appendChild(div);
  });

  $('#add-field-btn')?.addEventListener('click', () => {
    const container = $('#edit-fields-container');
    const idx = container.children.length;
    const tmp = document.createElement('div');
    tmp.innerHTML = buildFieldRow({ name: '', value: '', type: 0 }, idx);
    const row = tmp.firstElementChild;
    container.appendChild(row);
    wireFieldTypeChange(row);
  });

  // Wire type selector on all existing rows
  function wireFieldTypeChange(row) {
    const sel = row.querySelector('.edit-field-type');
    sel?.addEventListener('change', () => {
      const fieldType = Number(sel.value);
      const wrap = row.querySelector('.cf-value-action');
      const oldVal = wrap.querySelector('.edit-field-value');
      const removeBtn = wrap.querySelector('.field-remove-btn');
      let newEl;
      if (fieldType === 3) {
        const temp = document.createElement('div');
        temp.innerHTML = linkedInput();
        newEl = temp.firstElementChild;
      } else if (fieldType === 2) {
        const label = document.createElement('label');
        label.className = 'cf-checkbox-wrap';
        label.innerHTML = `<input type="checkbox" class="edit-field-value" data-field-type="2"><span>${t('edit.field.enabled')}</span>`;
        newEl = label;
      } else {
        newEl = document.createElement('input');
        newEl.type = fieldType === 1 ? 'password' : 'text';
        newEl.className = 'edit-field-value';
        if (['text','password'].includes(oldVal?.type)) initEditorField(newEl, editorValue(oldVal));
        newEl.placeholder = fieldType === 3 ? t('edit.field.placeholder.linked') : t('edit.field.placeholder.value');
        newEl.dataset.fieldType = String(fieldType);
      }
      oldVal?.remove();
      // Also remove old checkbox wrap if exists
      wrap.querySelector('.cf-checkbox-wrap')?.remove();
      wrap.insertBefore(newEl, removeBtn);
    });
  }
  document.querySelectorAll('.custom-field-row').forEach(wireFieldTypeChange);

  // Save
  for (const [selector, val] of [['#edit-card-brand', d.card?.brand], ['#edit-id-title', d.identity?.title], ['#edit-folder',cipher.raw.FolderId]]) {
    const el = $(selector);
    if (el && val && el.value !== val) el.add(new Option(val, val, true, true));
  }
  for (const field of ['name','notes','username','password','totp']) {
    initEditorField($('#edit-' + field), d[field]);
  }
  for (const [prefix, section] of [['card',d.card],['id',d.identity],['ssh',d.sshKey]]) {
    for (const [field, value] of Object.entries(section || {})) {
      initEditorField(document.getElementById('edit-' + prefix + '-' + field), value);
    }
  }
  body.querySelectorAll('.edit-uri').forEach((input,i) => initEditorField(input, uris[i]));
  body.querySelectorAll('.custom-field-row').forEach((row,i) => {
    initEditorField(row.querySelector('.edit-field-name'), fields[i].name);
    if (fields[i].type < 2) initEditorField(row.querySelector('.edit-field-value'), fields[i].value);
  });
  const form = body.querySelector('.edit-form');
  $('#edit-name').focus({ preventScroll:true });
  form.oninput = form.onchange = () => { dirty = true; };
  form.addEventListener('click', e => {
    if (e.target.closest('#add-uri-btn,#add-field-btn,.uri-remove-btn,.field-remove-btn')) dirty = true;
    if (e.target.closest('.uri-remove-btn,.field-remove-btn')) e.target.closest('.uri-row,.custom-field-row').remove();
  }, true);
  $('#edit-save-btn').addEventListener('click', () => saveEditedCipher(cipher));

  // Cancel
  $('#edit-cancel-btn').addEventListener('click', closeDetailDrawer);

  // Delete
  $('#edit-delete-btn')?.addEventListener('click', () => deleteCurrentCipher(cipher));
}

// ========================
// CREATE NEW ITEM DRAWER
// ========================
function openCreateDrawer(typeId) {
  const newItem = {
    id: null,
    type: typeId,
    raw: { Type: typeId, FolderId: null },
    decrypted: {
      name: '',
      notes: '',
      reprompt: 0,
      username: '', password: '', totp: '',
      uris: [],
      fields: [],
      card: {},
      identity: {},
      sshKey: {},
    },
  };

  openEditDrawer(newItem);

  // Override title
  $('#detail-title').textContent = `${t('edit.create.prefix')}${typeName(typeId)}`;

  $('#edit-delete-btn').remove();
}

function matchOptions(match) {
  const labels = getLocale() === 'zh' ? ['默认','域名','主机','前缀','完全','正则','永不'] : ['Default','Domain','Host','Starts with','Exact','Regex','Never'];
  return labels.map((label,i) => `<option value="${i ? i-1 : ''}" ${(match ?? -1) === i-1 ? 'selected' : ''}>${label}</option>`).join('');
}

// HTML controls normalize CRLF and single-line inputs remove newlines. A change
// to a different field must never change the original password or private key.
const normalizedFields = new WeakMap();
function initEditorField(input, original) {
  if (!input || original == null || input.tagName === 'SELECT') return;
  input.value = original;
  if (input.value !== original) normalizedFields.set(input, { original, displayed:input.value });
}
function editorValue(input) {
  const saved = normalizedFields.get(input);
  return saved && saved.displayed === input.value ? saved.original : input.value;
}

function readDraft(cipher) {
  const data = draftFromItem(cipher);
  data.name = editorValue($('#edit-name'));
  if (!data.name.trim()) throw new Error(t('edit.label.name'));
  data.notes = editorValue($('#edit-notes'));
  data.folderId = $('#edit-folder').value || null;
  data.favorite = $('#edit-favorite').checked;
  data.reprompt = $('#edit-reprompt').checked ? 1 : 0;
  if (cipher.type === 1) {
    for (const field of ['username', 'password', 'totp']) data[field] = editorValue($('#edit-' + field));
    data.uris = [...$$('.uri-row')].map(row => ({
      uri: editorValue(row.querySelector('.edit-uri')),
      match: row.querySelector('select').value ? Number(row.querySelector('select').value) : null,
    })).filter(u => u.uri.trim());
  }
  for (const [prefix, field] of [['card','card'], ['id','identity'], ['ssh','sshKey']]) {
    const inputs = $$('[id^="edit-' + prefix + '-"]');
    if (inputs.length) data[field] = Object.fromEntries([...inputs].map(el => [el.id.slice(prefix.length + 6), editorValue(el)]));
  }
  data.fields = [...$$('.custom-field-row')].map(row => {
    const name = editorValue(row.querySelector('.edit-field-name'));
    const type = Number(row.querySelector('.edit-field-type').value);
    const input = row.querySelector('.edit-field-value');
    if (type === 3 && !input.reportValidity()) throw new Error(t('edit.field.linked'));
    const value = type === 3 ? null : type === 2 ? String(input.checked) : editorValue(input);
    return { name, type, value, linkedId: type === 3 ? Number(input.value) : null };
  });
  return data;
}

async function writeItem(item, data, verify = false) {
  const prepared = await prepareWrite(item, data, symmetricKey, isDemoMode);
  if (isDemoMode) {
    const fresh = demoItem(item, prepared);
    if (item.id) Object.assign(item, fresh);
    else allDecryptedCiphers.push(fresh);
    return item.id ? item : fresh;
  } else if (item.id) {
    await client.updateCipher(item, prepared.payload);
    if (verify) {
      const fresh = await client.getCipher(item.id);
      if ((fresh.id || fresh.Id) !== item.id || fresh.deletedDate || fresh.DeletedDate) throw new Error('Missing item');
      verifyWrite(prepared.payload, fresh);
      return { id:item.id, type:item.type, raw:normalizeCipher(fresh) };
    }
  } else await client.createCipher(prepared.payload);
}

async function saveEditedCipher(cipher) {
  if (saving || isMergeLocked) return;
  saving = true;
  const button = $('#edit-save-btn');
  button.disabled = true;
  button.textContent = t('edit.saving');
  try {
    const draft = readDraft(cipher);
    $('#detail-body').inert = true;
    await writeItem(cipher, draft);
    dirty = false;
  } catch (err) {
    showToast(`${t('detail.save.fail')}: ${err.message}`, 'error');
    return;
  } finally {
    saving = false;
    $('#detail-body').inert = false;
    button.disabled = false;
    button.textContent = t('edit.btn.save');
  }
  closeDetailDrawer();
  showToast(t('edit.saved.ok'), 'success');
  await resyncVault();
}

function deleteCurrentCipher(cipher) {
  showConfirm(t('delete.confirm.title'), t('delete.confirm.msg', cipher.decrypted?.name || t('item.untitled')), async () => {
    if (await runBatch('trash', [cipher.id])) {
      dirty = false;
      closeDetailDrawer();
    }
  });
}

function showConfirm(title, message, onConfirm) {
  const modal = $('#confirm-modal');
  $('#modal-title').textContent = title;
  $('#modal-message').textContent = message;
  modal.showModal();

  const confirmBtn = $('#modal-confirm');
  const cancelBtn = $('#modal-cancel');

  const cleanup = () => modal.close();
  modal.onclose = () => { confirmBtn.onclick = cancelBtn.onclick = null; };

  confirmBtn.onclick = () => { cleanup(); onConfirm(); };
  cancelBtn.onclick = cleanup;
}

// ========================
// TOAST
// ========================
function showToast(message, type = 'info') {
  const container = $('#toast-container');
  const modal = document.activeElement?.closest('dialog[open]');
  if (modal && modal.id !== 'merge-progress-overlay') {
    modal.append(container);
    modal.addEventListener('close', () => {
      if (container.parentElement === modal) document.body.append(container);
    }, { once:true });
  }
  const toast = document.createElement('div');
  toast.className = `toast ${type}`;
  toast.textContent = message;
  container.appendChild(toast);
  setTimeout(() => toast.remove(), 4000);
}

// ========================
// MERGE PROGRESS & REPORT
// ========================
function showMergeProgress(title = t('merge.merging')) {
  $('#progress-title').textContent = title;
  const overlay = $('#merge-progress-overlay');
  const bar = $('#merge-progress-bar');
  const text = $('#merge-progress-text');
  bar.style.width = '0%';
  text.textContent = t('merge.progress.ready');
  overlay.oncancel = event => event.preventDefault();
  overlay.showModal();
}

function updateMergeProgress(pct, label) {
  const bar = $('#merge-progress-bar');
  const text = $('#merge-progress-text');
  bar.style.width = `${Math.min(pct, 100)}%`;
  text.textContent = `${pct}% — ${label}`;
}

function hideMergeProgress() {
  const overlay = $('#merge-progress-overlay');
  overlay.close();
}

function showMergeReport(successGroups, successDeletes, failures) {
  const modal = $('#merge-report-modal');
  const title = $('#merge-report-title');
  const body = $('#merge-report-body');
  const closeBtn = $('#merge-report-close');

  const hasFails = failures.length > 0;
  title.textContent = !hasFails ? t('merge.report.all.ok') :
    (successGroups || successDeletes ? t('merge.report.partial') : t('merge.fail'));

  let html = '<div class="report-summary">';
  html += `<div><span class="success">${t('merge.report.success')}</span> ${successGroups} ${t('dup.groups')}`;
  if (successDeletes > 0) html += t('merge.report.deleted', successDeletes);
  html += '</div>';
  if (hasFails) {
    html += `<div><span class="fail">${t('merge.report.failed')}</span> ${failures.length} ${t('dup.groups')}</div>`;
  }
  html += '</div>';

  if (hasFails) {
    html += '<ul class="report-fail-list">';
    for (const f of failures) {
      html += `<li>
        <div class="fail-detail">
          <div class="fail-label">${escHtml(f.label)}</div>
          <div class="fail-reason">${escHtml(f.reason)}</div>
        </div>
      </li>`;
    }
    html += '</ul>';
  }

  body.innerHTML = html;
  modal.showModal();
  closeBtn.onclick = () => { modal.close(); };
}

// ========================
// SYNC VAULT
// ========================
async function loadVault() {
  const data = await client.sync();
  const items = await decryptItems(data.Ciphers, symmetricKey);
  const trash = await decryptItems(data.Trash, symmetricKey);
  const folders = {};
  for (const f of data.Folders) {
    try { folders[f.Id] = await decryptToString(f.Name, symmetricKey) || t('item.unnamed.folder'); }
    catch { folders[f.Id] = t('item.decrypt.fail'); }
  }
  allDecryptedCiphers = items;
  allDecryptedTrash = trash;
  folderMap = folders;
  analysisResult = analyzeCiphers(items);
  healthResult = analyzeHealth(items);
}

function issueKeys() {
  return new Set([...issuesByItem].flatMap(([id, issues]) => [...issues].map(issue => id + ':' + issue)));
}

function refreshViews() {
  analysisResult = analyzeCiphers(allDecryptedCiphers);
  healthResult = analyzeHealth(allDecryptedCiphers);
  issuesByItem = healthIndex(healthResult);
  deadUrlCheckDone = false;
  deadUrlItems = [];
  selectedItems.clear();
  updateBatchBar();
  updateSidebarBadges();
  renderFolderList();
  switchView(currentView);
}

function resyncVault() {
  syncQueue = syncQueue.then(async () => {
    if (!isDemoMode) await loadVault();
    refreshViews();
    return true;
  }).catch(error => {
    showToast(`${t('toast.sync.fail')}: ${error.message}`, 'error');
    return false;
  });
  return syncQueue;
}

// ========================
// SYNC BUTTON
// ========================
function setupSyncButton() {
  const btn = $('#sync-btn');
  if (!btn) return;
  btn.addEventListener('click', async () => {
    if (btn.classList.contains('syncing')) return;
    btn.classList.add('syncing');
    btn.querySelector('span').textContent = t('syncing.label');
    try {
      if (await resyncVault()) showToast(t('sync.vault.ok'), 'success');
    } catch (err) {
      showToast(`${t('toast.sync.fail')}: ${err.message}`, 'error');
    } finally {
      btn.classList.remove('syncing');
      btn.querySelector('span').textContent = t('sync.label');
    }
  });
}

// ========================
// LOGOUT
// ========================
function setupLogout() {
  $('#logout-btn').onclick = () => endSession();
}

// ========================
// RENDER: OVERVIEW
// ========================
function renderOverview() {
  const stats = analysisResult.stats;
  const health = healthResult;
  const remaining = issueKeys();
  const resolved = [...baselineIssues].filter(key => !remaining.has(key)).length;
  const progress = `<p class="resolution">${L('本次会话已消除的问题','Issues cleared this session')} ${resolved}/${baselineIssues.size}
    <progress max="${baselineIssues.size || 1}" value="${resolved}"></progress></p>`;
  const container = $('#view-overview');

  // Health ring
  const circumference = 2 * Math.PI * 52;
  const offset = circumference - (health.score / 100) * circumference;
  const color = health.score >= 80 ? 'var(--success)' : health.score >= 50 ? 'var(--warn)' : 'var(--danger)';

  const metrics = [
    ['overview.title', stats.totalItems, null],
    ['overview.logins', stats.loginItems, 'type-login'],
    ['overview.dup.groups', stats.exactDuplicateGroups + stats.sameSiteDuplicateGroups, 'duplicates'],
    ['item.no.folder', stats.noFolderItems || 0, 'nofolder'],
  ];
  container.innerHTML = `
    <h1 class="overview-title">${t('nav.overview')}</h1>
    <div class="overview-metrics">${metrics.map(([label, value, view]) => {
      const tag = view ? 'button' : 'div';
      return `<${tag} class="overview-metric" ${view ? `type="button" data-destination="${view}"` : ''}>
        <span>${t(label)}</span><strong>${value}</strong>${view ? '<i aria-hidden="true">↗</i>' : ''}
      </${tag}>`;
    }).join('')}</div>
    <section class="overview-audit" aria-labelledby="audit-title">
      <div class="audit-score">
        <h2 id="audit-title">${t('nav.health')}</h2>
        <div class="health-ring">
          <svg aria-hidden="true" width="120" height="120" viewBox="0 0 120 120">
            <circle class="health-ring-bg" cx="60" cy="60" r="52"/>
            <circle class="health-ring-fg" cx="60" cy="60" r="52" stroke="${color}" stroke-dasharray="${circumference}" stroke-dashoffset="${offset}"/>
          </svg>
          <div class="health-score-value"><strong class="health-score-num">${health.score}</strong><span class="health-score-label">/ 100</span></div>
        </div>
      </div>
      <div class="audit-list">${health.issues.map(i => `<button type="button" data-issue="${i.id}">
        <span class="issue-dot ${i.severity}"></span><span>${i.label}</span><strong>${i.count}</strong><span aria-hidden="true">›</span>
      </button>`).join('') || `<p>${t('health.empty')}</p>`}</div>
    </section>`;
  container.querySelectorAll('[data-destination]').forEach(button =>
    button.onclick = () => switchView(button.dataset.destination));
  container.querySelectorAll('[data-issue]').forEach(button => {
    button.onclick = () => {
      searchQuery = '';
      $('#global-search').value = '';
      switchView('health');
      const card = $('#view-health').querySelector(`[data-issue-id="${CSS.escape(button.dataset.issue)}"]`);
      card?.classList.add('expanded');
      card?.querySelector('button')?.setAttribute('aria-expanded', 'true');
      card?.querySelector('button')?.focus();
    };
  });
}




// ========================
// RENDER: DUPLICATES
// ========================
function renderDuplicatesView() {
  const container = $('#view-duplicates');
  const groups = analysisResult.duplicateGroups;

  if (groups.length === 0) {
    container.innerHTML = `<div class="empty-state">${t('dup.empty')}</div>`;
    return;
  }

  // Split into exact and same_site groups
  const exactGroups = groups.filter(g => g.type === 'exact');
  const sameGroups = groups.filter(g => g.type === 'same_site');

  // Filter groups by search query
  let filteredExactGroups = exactGroups;
  let filteredSameGroups = sameGroups;
  if (searchQuery.trim()) {
    filteredExactGroups = exactGroups.filter(g => g.items.some(matchesSearch));
    filteredSameGroups = sameGroups.filter(g => g.items.some(matchesSearch));
  }

  if (filteredExactGroups.length === 0 && filteredSameGroups.length === 0) {
    container.innerHTML = `<div class="empty-state">${t('review.no.matches')}</div>`;
    return;
  }

  const exactCountLabel = searchQuery.trim()
    ? `${filteredExactGroups.length}/${exactGroups.length}`
    : `${exactGroups.length}`;

  container.innerHTML = `
    <header class="entry-heading"><h1>${t('nav.duplicates')} <small>${filteredExactGroups.length + filteredSameGroups.length}</small></h1></header>
    ${filteredExactGroups.length > 0 ? `
      <div class="section-header">
        <span class="section-title">${t('dup.exact')} · ${exactCountLabel} ${t('dup.groups')}</span>
        <div class="section-header-actions">
          <button class="section-action-btn" id="dup-select-all">${t('dup.select.all')}</button>
          <button class="section-action-btn" id="dup-deselect-all">${t('dup.deselect.all')}</button>

        </div>
      </div>
      ${filteredExactGroups.map((group, gi) => {
        const globalIdx = groups.indexOf(group);
        return `
        <div class="dup-group" data-group-index="${globalIdx}">
          <div class="dup-group-header">
            <label class="group-checkbox">
              <input type="checkbox" class="group-select" data-gi="${globalIdx}" data-filtered="true" ${group.autoMergeable ? 'checked' : ''}>
              ${group.pureDelete
                ? `<span class="badge badge-pure-delete">${t('dup.candelete')}</span>`
                : `<span class="badge badge-needs-merge">${t('dup.needmerge')}</span>`}
              <span class="group-title">${escHtml(group.label.slice(group.label.indexOf(': ') + 2))}</span>
              <span class="group-count">${group.items.length} ${t('dup.items')}</span>
            </label>
            <button class="single-merge-btn" data-gi="${globalIdx}">${t('dup.merge.single')}</button>
            ${group.diffFields && group.diffFields.length > 0
              ? `<div class="diff-tags">${group.diffFields.map(d => `<span class="diff-tag">${escHtml(d)}</span>`).join('')}</div>`
              : ''}
          </div>
          <div class="dup-items">
            ${group.items.map((item, ii) => renderExactDupItem(item, globalIdx, ii, ii === (group.selectedKeepIndex ?? 0))).join('')}
          </div>
        </div>`;
      }).join('')}
    ` : ''}

    ${filteredSameGroups.length > 0 ? `
      <div class="section-header" style="margin-top:24px">
        <span class="section-title">${t('dup.samesite')} · ${searchQuery.trim() ? `${filteredSameGroups.length}/${sameGroups.length}` : filteredSameGroups.length} ${t('dup.groups')}</span>
        <span class="section-hint">${t('dup.samesite.hint')}</span>
      </div>
      ${filteredSameGroups.map((group) => {
        const globalIdx = groups.indexOf(group);
        // Group items by username for visual clarity
        const byUser = groupItemsByUsername(group.items);
        return `
        <div class="dup-group site-group" data-group-index="${globalIdx}">
          <div class="dup-group-header">
            ${group.diffFields && group.diffFields.length > 0
              ? group.diffFields.map(d => `<span class="diff-tag">${escHtml(d)}</span>`).join('')
              : ''}
            <span class="group-title">${escHtml(group.label.slice(group.label.indexOf(': ') + 2))}</span>
            <span class="group-count">${group.items.length} ${t('dup.items')} · ${byUser.length} ${t('dup.accounts')}</span>
            <button class="single-merge-btn site-merge-btn" data-gi="${globalIdx}">${t('dup.merge.single')}</button>
          </div>
          <div class="dup-items site-items">
            ${byUser.map((userGroup, ui) => `
              ${ui > 0 ? '<div class="username-divider"></div>' : ''}
              ${userGroup.items.length > 1 ? `<div class="username-section-label">${escHtml(userGroup.username || '—')} · ${userGroup.items.length} ${t('dup.entries')}</div>` : ''}
              ${userGroup.items.map(item => renderSiteDupItem(item, globalIdx)).join('')}
            `).join('')}
          </div>
        </div>`;
      }).join('')}
    ` : ''}

    <div class="merge-bar" id="merge-bar">
      <span id="merge-count"></span>
      <div class="merge-bar-actions">
        <button id="dup-batch-move-btn" class="merge-bar-btn" title="${t('folder.move')}">${t('folder.move')}</button>
        <button id="dup-batch-delete-btn" class="merge-bar-btn merge-bar-btn-danger" title="${t('batch.delete.title')}">${t('detail.btn.delete')}</button>
        <button id="merge-btn" class="merge-btn">${t('dup.merge.btn')}</button>
      </div>
    </div>
  `;

  // Exact groups: radio handlers
  container.querySelectorAll('.item-radio input[type="radio"]').forEach(radio => {
    radio.addEventListener('change', () => {
      const gi = parseInt(radio.dataset.gi);
      groups[gi].selectedKeepIndex = parseInt(radio.dataset.ii);
      radio.closest('.dup-items').querySelectorAll('.dup-item').forEach(row => {
        const kept = row.querySelector('input').checked;
        row.classList.toggle('keep-item', kept);
        row.classList.toggle('remove-item', !kept);
        row.querySelector('.radio-label').textContent = t(kept ? 'dup.keep' : 'dup.remove');
      });
    });
  });
  // Merge button
  $('#merge-btn').onclick = () => handleMerge(groups);
  updateMergeCount();

  container.querySelectorAll('.group-select').forEach(cb => {
    cb.addEventListener('change', updateMergeCount);
  });

  // Same-site checkbox listeners
  container.querySelectorAll('.site-group').forEach(group => {
    const boxes = group.querySelectorAll('.site-item-cb');
    const radios = group.querySelectorAll('.site-keep');
    function syncKeep() {
      const checked = [...boxes].filter(b => b.checked);
      const canMerge = checked.length >= 2;
      group.querySelector('.site-merge-btn').disabled = !canMerge;
      for (const radio of radios) {
        const row = radio.closest('.site-dup-item');
        const enabled = canMerge && row.querySelector('.site-item-cb').checked;
        radio.closest('label').hidden = !enabled;
        if (!enabled) radio.checked = false;
      }
      if (canMerge && ![...radios].some(r => r.checked)) {
        checked[0].closest('.site-dup-item').querySelector('.site-keep').checked = true;
      }
    }
    syncKeep();
    for (const radio of radios) radio.onchange = () => {
      radio.closest('.site-dup-item').querySelector('.site-item-cb').checked = true;
      updateMergeCount();
    };
    for (const cb of boxes) cb.onchange = () => {
      syncKeep();
      updateMergeCount();
    };
  });

  // Select All / Deselect All buttons
  // Select All — only targets filtered (visible) groups
  $('#dup-select-all')?.addEventListener('click', () => {
    container.querySelectorAll('.group-select[data-filtered="true"]').forEach(cb => { cb.checked = true; });
    updateMergeCount();
  });
  // Deselect all visible exact groups.
  $('#dup-deselect-all')?.addEventListener('click', () => {
    container.querySelectorAll('.group-select[data-filtered="true"]').forEach(cb => { cb.checked = false; });
    updateMergeCount();
  });

  // Single card merge buttons (both exact and same-site)
  container.querySelectorAll('.single-merge-btn').forEach(btn => {
    btn.addEventListener('click', (e) => {
      e.stopPropagation();
      const gi = parseInt(btn.dataset.gi);
      handleMerge(groups, gi);
    });
  });

  // A selected keeper must never be part of the separate trash action.
  $('#dup-batch-delete-btn').onclick = () => {
    const ids = getDupSelectedItemIds(true);
    if (!ids.length) return;
    const selected = new Set(ids);
    const names = allDecryptedCiphers.filter(item => selected.has(item.id))
      .map(item => item.decrypted.name || t('item.untitled'));
    showConfirm(t('batch.delete.title'), t('batch.delete.msg', ids.length) + '\n' + names.join(', '),
      () => runBatch('trash', ids));
  };

  // Batch move selected items in duplicates view
  $('#dup-batch-move-btn')?.addEventListener('click', () => {
    const ids = getDupSelectedItemIds();
    if (ids.length === 0) { showToast(t('dup.select.move.first'), 'warning'); return; }
    showMoveFolderModal(ids);
  });

  // Click-to-edit: delegate clicks on dup items to open detail drawer
  container.onclick = (e) => {
    // Skip if clicking on controls (radio, checkbox, label, button)
    if (e.target.closest('input, label, a, select, button:not(.entry-name)')) return;

    // Find the closest dup-item or site-dup-item
    const itemEl = e.target.closest('.dup-item, .site-dup-item');
    if (!itemEl) return;

    const itemId = itemEl.dataset?.id;
    if (!itemId) return;

    const cipher = allDecryptedCiphers.find(c => c.id === itemId);
    if (cipher) openDetailDrawer(cipher);
  };
}

/**
 * Group items by username for visual layout in same-site groups
 */
function groupItemsByUsername(items) {
  const map = new Map();
  for (const item of items) {
    const user = item.decrypted.reprompt ? '' : item.decrypted?.username || '';
    if (!map.has(user)) map.set(user, []);
    map.get(user).push(item);
  }
  // Sort: groups with most items first (most likely to have duplicates)
  return Array.from(map.entries())
    .sort((a, b) => b[1].length - a[1].length)
    .map(([username, items]) => ({ username, items }));
}

/**
 * Render item for exact duplicate group (radio keep/delete)
 */
function renderExactDupItem(item, gi, ii, isFirst) {
  const passkeys = item.raw?.Login?.Fido2Credentials?.length || 0;
  const uris = item.decrypted?.reprompt ? [] : (item.decrypted?.uris || []).filter(Boolean);

  return `
    <div class="dup-item ${isFirst ? 'keep-item' : 'remove-item'}" data-id="${escAttr(item.id)}">
      <label class="item-radio">
        <input type="radio" name="keep-${gi}" data-gi="${gi}" data-ii="${ii}" ${isFirst ? 'checked' : ''}>
        <span class="radio-label">${isFirst ? `${t('dup.keep')}` : `${t('dup.remove')}`}</span>
      </label>
      <div class="item-details">
        <button type="button" class="entry-name item-name">${escHtml(item.decrypted?.name || t('item.untitled'))}</button>
        <div class="item-meta">
          <span>${escHtml(item.decrypted.reprompt ? '—' : item.decrypted?.username || '—')}</span>
          <span>${uris.length > 0 ? linkUri(uris[0]) : '—'}</span>
          ${passkeys > 0 ? `<span class="has-passkey">${passkeys} ${t('detail.passkey')}</span>` : ''}
          ${item.decrypted?.totp ? '<span class="has-totp">TOTP</span>' : ''}
          <span>${escHtml(folderMap[item.raw?.FolderId] || t('item.no.folder'))}</span>
        </div>
      </div>
    </div>
  `;
}

/**
 * Render item for same-site group (multi-select checkbox)
 */
function renderSiteDupItem(item, gi) {
  const passkeys = item.raw?.Login?.Fido2Credentials?.length || 0;
  const uris = item.decrypted?.reprompt ? [] : (item.decrypted?.uris || []).filter(Boolean);
  const fields = item.decrypted?.fields?.length || 0;

  return `
    <div class="dup-item site-dup-item" data-id="${escAttr(item.id)}">
      <label class="item-checkbox-label">
        <input type="checkbox" aria-label="${escAttr(item.decrypted.name || t('item.untitled'))}" class="site-item-cb" data-gi="${gi}" data-id="${escAttr(item.id)}">
      </label>
      <label class="site-keep-label"><input type="radio" class="site-keep" name="site-${gi}" data-id="${escAttr(item.id)}">${t('dup.keep')}</label>
      <div class="item-details">
        <button type="button" class="entry-name item-name">${escHtml(item.decrypted?.name || t('item.untitled'))}</button>
        <div class="item-meta">
          <span>${escHtml(item.decrypted.reprompt ? '—' : item.decrypted?.username || '—')}</span>
          <span>${uris.length > 0 ? linkUri(uris[0]) : '—'}</span>
          ${passkeys > 0 ? `<span class="has-passkey">${passkeys} ${t('detail.passkey')}</span>` : ''}
          ${item.decrypted?.totp ? '<span class="has-totp">TOTP</span>' : ''}
          ${fields > 0 ? `<span class="has-fields">${fields} ${t('detail.section.fields')}</span>` : ''}
          <span>${escHtml(folderMap[item.raw?.FolderId] || t('item.no.folder'))}</span>
        </div>
      </div>
    </div>
  `;
}

function updateMergeCount() {
  const exactChecked = $$('.group-select:checked').length;
  const exactTotal = $$('.group-select').length;
  const siteChecked = $$('.site-item-cb:checked').length;
  const el = $('#merge-count');
  if (!el) return;
  const parts = [];
  if (exactTotal > 0) parts.push(`${t('dup.exact')} ${exactChecked}/${exactTotal} ${t('dup.groups')}`);
  if (siteChecked > 0) parts.push(`${t('dup.samesite.badge')} ${siteChecked} ${t('dup.entries')}`);
  el.textContent = parts.join(' · ') || t('dup.merge.select.hint');
  $('#dup-batch-move-btn').hidden = !siteChecked;
  const deletable = getDupSelectedItemIds(true).length;
  const trashButton = $('#dup-batch-delete-btn');
  trashButton.hidden = !deletable;
  trashButton.textContent = t('batch.delete') + ' (' + deletable + ')';
  const incomplete = [...$$('.site-group')].some(group => group.querySelectorAll('.site-item-cb:checked').length === 1);
  $('#merge-btn').disabled = incomplete || !(exactChecked || siteChecked);
}

function getDupSelectedItemIds(excludeKeep = false) {
  return [...$$('.site-item-cb:checked')]
    .filter(cb => !excludeKeep || !cb.closest('.site-dup-item').querySelector('.site-keep').checked)
    .map(cb => cb.dataset.id);
}

// ========================
// RENDER: CORRUPTED VIEW
// ========================
function renderCorruptedView() {
  const container = $('#view-corrupted');
  // Corrupted = decrypt error OR no title
  const corrupted = allDecryptedCiphers.filter(c => c.decrypted?.error || !c.decrypted?.name);

  if (corrupted.length === 0) {
    container.innerHTML = `<div class="empty-state">${t('corrupted.empty')}</div>`;
    return;
  }

  let filtered = corrupted;
  if (searchQuery.trim()) {
    filtered = corrupted.filter(matchesSearch);
  }

  if (filtered.length === 0) {
    container.innerHTML = `<div class="empty-state">${t('corrupted.search.empty')}</div>`;
    return;
  }

  const allSelected = filtered.length > 0 && filtered.every(c => selectedItems.has(c.id));

  container.innerHTML = `
    <header class="entry-heading"><h1>${t('corrupted.title')} <small>${filtered.length}</small></h1></header>
    <div class="review-tools">
      <label class="select-all-label">
        <input type="checkbox" id="corrupted-select-all-cb" ${allSelected ? 'checked' : ''} />
        ${t('select.all')}
      </label>
    </div>
    <div class="corrupted-hint" style="padding:4px 16px 12px;font-size:0.82rem;color:var(--text-secondary)">
      ${t('corrupted.hint')}
    </div>
    ${filtered.map(item => {
      const checked = selectedItems.has(item.id) ? 'checked' : '';
      const hasError = item.decrypted?.error;
      const noName = !item.decrypted?.name;
      const reasons = [];
      if (hasError) {
        const errCount = item.decrypted?.decryptErrors?.length || 0;
        reasons.push(`${t('corrupted.reason.decrypt')}${errCount > 0 ? ` (${errCount} ${t('log.fields.failed')})` : ''}`);
      }
      if (noName && !hasError) reasons.push(t('corrupted.reason.untitled'));
      const reasonHtml = reasons.map(r => `<span class="orphan-tag" style="color:#f87171">${r}</span>`).join('');
      const uri = item.decrypted.reprompt ? '' : item.decrypted?.uris?.filter(Boolean)?.[0] || '';
      return `
      <div class="orphan-item selectable" data-id="${escAttr(item.id)}">
        <input type="checkbox" class="item-cb" aria-label="${escAttr(item.decrypted?.name || t('item.untitled'))}" data-id="${escAttr(item.id)}" ${checked} />
        <div class="item-info">
          <button type="button" class="entry-name item-name">${escHtml(item.decrypted?.name || t('item.untitled'))}</button>
          <div class="item-meta">
            ${reasonHtml}
            <span>${escHtml(item.decrypted.reprompt ? '—' : item.decrypted?.username || '—')}</span>
            ${uri ? `<span>${linkUri(uri)}</span>` : ''}
            <span>${escHtml(folderMap[item.raw?.FolderId] || t('item.no.folder'))}</span>
          </div>
        </div>
      </div>`;
    }).join('')}
  `;

  // Checkbox events
  container.querySelectorAll('.item-cb').forEach(cb => {
    cb.addEventListener('change', (e) => {
      e.stopPropagation();
      if (cb.checked) selectedItems.add(cb.dataset.id);
      else selectedItems.delete(cb.dataset.id);
      updateBatchBar();
    });
  });

  // Select all
  $('#corrupted-select-all-cb')?.addEventListener('change', (e) => {
    filtered.forEach(c => {
      if (e.target.checked) selectedItems.add(c.id);
      else selectedItems.delete(c.id);
    });
    updateBatchBar();
    renderCorruptedView();
  });

  // Click row to open detail
  container.querySelectorAll('.orphan-item').forEach(el => {
    el.addEventListener('click', (e) => {
      if (e.target.closest('.item-cb, a')) return;
      const cipher = allDecryptedCiphers.find(c => c.id === el.dataset.id);
      if (cipher) openDetailDrawer(cipher);
    });
  });
}

// ========================
// URL LIVENESS CHECK
// ========================

let _deadUrlCheckRunning = false;
let exclusions = '', failedOrigins = new Map();

async function checkDeadUrls() {
  if (_deadUrlCheckRunning) return;
  const input = await promptDialog(t('deadurls.check.title'), `<p>${t('deadurls.check.desc')}</p>
    <label>${L('排除域名及其子域或完整来源','Exclude domains and subdomains or exact origins')}
    <textarea name="exclude" placeholder="example.org, https://host.example:8443">${escHtml(exclusions)}</textarea></label>`, t('deadurls.start'), null, true);
  if (!input) return;
  exclusions = input.get('exclude');
  const snapshot = allDecryptedCiphers;
  const targets = origins(snapshot, exclusions.toLowerCase().split(/[\s,，]+/).filter(Boolean).map(x => site(x)?.origin || x.replace(/^\*\./,'')));
  _deadUrlCheckRunning = true;
  deadUrlCheckDone = false;
  deadUrlItems = [];
  failedOrigins.clear();
  deadUrlCheckProgress = { checked: 0, total: targets.size };
  renderDeadUrlsView();
  const queue = [...targets.keys()];
  const worker = async () => {
    while (queue.length && snapshot === allDecryptedCiphers) {
      const origin = queue.pop();
      try {
        if (isDemoMode) {
          if (new URL(origin).hostname.endsWith('.invalid')) throw new Error('Demo');
        } else {
          await fetch(origin + '/', { method: 'HEAD', mode: 'no-cors', signal: AbortSignal.timeout(4500),
            credentials: 'omit', referrerPolicy: 'no-referrer', redirect: 'manual', cache: 'no-store' });
        }
      } catch {
        for (const id of targets.get(origin)) {
          if (!failedOrigins.has(id)) failedOrigins.set(id, []);
          failedOrigins.get(id).push(origin);
        }
      }
      deadUrlCheckProgress.checked++;
      if ($('#dead-url-progress-fill')) $('#dead-url-progress-fill').value = deadUrlCheckProgress.checked;
      if ($('#dead-url-progress-label')) $('#dead-url-progress-label').textContent = `${deadUrlCheckProgress.checked} / ${targets.size}`;
    }
  };
  await Promise.all(Array.from({ length: 6 }, worker));
  _deadUrlCheckRunning = false;
  if (snapshot === allDecryptedCiphers) {
    deadUrlItems = snapshot.filter(c => failedOrigins.has(c.id));
    deadUrlCheckDone = true;
  }
  updateSidebarBadges();
  if (currentView === 'dead-urls') switchView('dead-urls');
}

function renderDeadUrlsView() {
  const container = $('#view-dead-urls');
  const recheck = `<button class="btn-outline" id="recheck">${L('重新检测','Recheck')}</button>`;
  container.onclick = event => { if (event.target.closest('#recheck')) checkDeadUrls(); };

  // ── Not started yet: show start button ──
  if (!deadUrlCheckDone && !_deadUrlCheckRunning) {
    container.innerHTML = `
      <div class="empty-state">
        <h1>${t('deadurls.check.title')}</h1>
        <p>${t('deadurls.check.desc')}</p>
        <button id="start-dead-url-check-btn" class="btn-primary">${t('deadurls.start')}</button>
      </div>`;
    container.querySelector('#start-dead-url-check-btn')?.addEventListener('click', checkDeadUrls);
    return;
  }

  // ── Running: show progress bar ──
  if (!deadUrlCheckDone && _deadUrlCheckRunning) {
    container.innerHTML = `
      <div class="empty-state">
        <div>${t('deadurls.running')}</div>
        <progress id="dead-url-progress-fill" aria-label="${t('deadurls.running')}" max="${Math.max(1, deadUrlCheckProgress.total)}" value="${deadUrlCheckProgress.checked}"></progress>
        <div id="dead-url-progress-label" style="font-size:0.82rem;color:var(--text-secondary)">
          ${deadUrlCheckProgress.checked} / ${deadUrlCheckProgress.total} ${t('deadurls.progress.domains')}
        </div>
      </div>`;
    return;
  }

  if (deadUrlItems.length === 0) {
    container.innerHTML = `<div class="empty-state">${deadUrlCheckProgress.total ? t('deadurls.all.ok') : L('没有可检测的来源','No eligible origins')} ${recheck}</div>`;
    return;
  }

  let filtered = deadUrlItems;
  if (searchQuery.trim()) {
    filtered = deadUrlItems.filter(matchesSearch);
  }

  if (filtered.length === 0) {
    container.innerHTML = `<div class="empty-state">${t('deadurls.search.empty')} ${recheck}</div>`;
    return;
  }

  const allSelected = filtered.length > 0 && filtered.every(c => selectedItems.has(c.id));

  container.innerHTML = `
    <header class="entry-heading"><h1>${t('deadurls.title')} <small>${filtered.length}</small></h1>${recheck}</header>
    <div class="review-tools">
      <label class="select-all-label">
        <input type="checkbox" id="deadurl-select-all-cb" ${allSelected ? 'checked' : ''} />
        ${t('select.all')}
      </label>
    </div>
    ${filtered.map(item => {
      const checked = selectedItems.has(item.id) ? 'checked' : '';
      const uri = failedOrigins.get(item.id)?.join(', ');
      return `
      <div class="orphan-item selectable" data-id="${escAttr(item.id)}">
        <input type="checkbox" class="item-cb" aria-label="${escAttr(item.decrypted?.name || t('item.untitled'))}" data-id="${escAttr(item.id)}" ${checked} />
        <div class="item-info">
          <button type="button" class="entry-name item-name">${escHtml(item.decrypted?.name || t('item.untitled'))}</button>
          <div class="item-meta">
            <span class="orphan-tag" style="color:var(--danger)">${t('deadurls.unreachable')}</span>
            <span>${escHtml(item.decrypted.reprompt ? '—' : item.decrypted?.username || '—')}</span>
            ${uri ? `<span>${escHtml(uri)}</span>` : ''}
            <span>${escHtml(folderMap[item.raw?.FolderId] || t('item.no.folder'))}</span>
          </div>
        </div>
      </div>`;
    }).join('')}
  `;

  // Checkbox events
  container.querySelectorAll('.item-cb').forEach(cb => {
    cb.addEventListener('change', (e) => {
      e.stopPropagation();
      if (cb.checked) selectedItems.add(cb.dataset.id);
      else selectedItems.delete(cb.dataset.id);
      updateBatchBar();
    });
  });

  // Select all
  $('#deadurl-select-all-cb')?.addEventListener('change', (e) => {
    filtered.forEach(c => {
      if (e.target.checked) selectedItems.add(c.id);
      else selectedItems.delete(c.id);
    });
    updateBatchBar();
    renderDeadUrlsView();
  });

  // Click row to open detail
  container.querySelectorAll('.orphan-item').forEach(el => {
    el.addEventListener('click', (e) => {
      if (e.target.closest('.item-cb, a')) return;
      if (e.target.closest('.uri-link')) return; // Don't open detail when clicking URI link
      const cipher = allDecryptedCiphers.find(c => c.id === el.dataset.id);
      if (cipher) openDetailDrawer(cipher);
    });
  });
}

// ========================
// RENDER: TYPE-FILTERED VIEW (Card, Identity, Note, SSH Key)
// ========================
function renderTypeFilteredView(view, type) {
  renderInventory(view, allDecryptedCiphers.filter(c => c.type === type), typeName(type), type);
}

function renderFavoritesView() {
  renderInventory('favorites', allDecryptedCiphers.filter(c => c.raw.Favorite || c.decrypted.favorite), t('nav.favorites'));
}

function renderNoFolderView() {
  renderInventory('nofolder', allDecryptedCiphers.filter(c => !c.raw.FolderId), t('item.no.folder'));
}

function renderInventory(viewName, items, title, createType) {
  listScroll?.abort();
  const container = $('#view-' + viewName);
  container.classList.add('inventory');
  const filtered = searchQuery.trim() ? items.filter(matchesSearch) : [...items];
  const index = new Map(filtered.map(item => [item.id,item]));
  // Type-specific subtitle helper
  const getSubtitle = (item) => {
    const dec = item.decrypted;
    if (dec.reprompt) return t('detail.reprompt.enabled');
    switch (item.type) {
      case 1: { // Login
        const user = dec?.username || '';
        const uri = dec?.uris?.filter(Boolean)?.[0] || '';
        const parts = [];
        if (user) parts.push(`${escHtml(user)}`);
        if (uri) parts.push(`${linkUri(uri)}`);
        return parts.join(' · ') || '—';
      }
      case 3: { // Card
        const brand = dec?.card?.brand || '';
        const last4 = dec?.card?.number?.slice(-4) || '';
        return brand ? `${brand} ****${last4}` : (last4 ? `****${last4}` : '—');
      }
      case 4: { // Identity
        const id = dec?.identity || {};
        const parts = [id.firstName, id.lastName].filter(Boolean);
        return parts.join(' ') || id.username || id.email || '—';
      }
      case 2: // Secure Note
        return dec?.notes ? dec.notes.substring(0, 60) + (dec.notes.length > 60 ? '…' : '') : '—';
      case 5: { // SSH Key
        const ssh = dec?.sshKey || {};
        return ssh.keyFingerprint || (ssh.publicKey ? ssh.publicKey.substring(0, 40) + '…' : '—');
      }
      default:
        return '—';
    }
  };

  const grouped = viewName !== 'folder' || sortId === 'name-asc';
  const initials = new Map();
  if (grouped) {
    for (const item of filtered) initials.set(item, getFirstLetter(item.decrypted.name || ''));
    filtered.sort((a,b) => initials.get(a).localeCompare(initials.get(b)) ||
      (a.decrypted.name || '').localeCompare(b.decrypted.name || ''));
  }
  const renderItem = (item) => {
    const checked = selectedItems.has(item.id) ? 'checked' : '';
    const name = escHtml(item.decrypted?.name || t('item.untitled'));
    const typeId = item.type;
    const subtitle = getSubtitle(item);
    const folder = escHtml(folderMap[item.raw?.FolderId] || t('item.no.folder'));
    const hasPasskey = typeId === 1 && (item.raw?.Login?.Fido2Credentials?.length || 0) > 0;
    const hasTotp = typeId === 1 && item.decrypted?.totp;
    const tags = (hasPasskey ? '<span class="mini-tag passkey">Passkey</span>' : '') +
                 (hasTotp ? '<span class="mini-tag totp">TOTP</span>' : '');
    return `
    <div class="orphan-item selectable" data-id="${escAttr(item.id)}">
      <input type="checkbox" class="item-cb" aria-label="${escAttr(item.decrypted?.name || t('item.untitled'))}" data-id="${escAttr(item.id)}" ${checked} />
      ${siteIcon(item)}
      <div class="item-info">
        <button type="button" class="entry-name item-name">${name}</button>
        <div class="item-meta">
          <span>${typeId === 1 ? subtitle : escHtml(subtitle)}</span>
          <span class="entry-folder">${folder}</span>
        </div>
      </div>
      ${typeId === 1 ? quickActions(item) : ''}
      ${tags ? `<div class="item-tags">${tags}</div>` : ''}
    </div>`;
  };

  const letters = new Map();
  if (grouped) filtered.forEach((item,i) => {
    const letter = initials.get(item);
    if (!letters.has(letter)) letters.set(letter,i);
  });
  container.innerHTML = `<header class="entry-heading"><h1>${escHtml(title)} <small>${filtered.length}</small></h1>
    ${createType ? `<button class="btn-primary create-item-btn">${t('type.new.short')}</button>` : ''}</header>
    ${!filtered.length ? `<div class="empty-state">${t('review.no.matches')}</div>` : `
    <label class="entry-select select-all-label"><input type="checkbox" id="${viewName}-select-all-cb"> ${t('select.all')}</label>
    <div class="all-items-body"><div class="az-index-strip">
    ${[...letters].map(([l,i]) => `<button class="az-index-letter" data-go="${i}">${escHtml(l)}</button>`).join('')}</div>
    <div class="all-items-list"></div></div>`}`;
  container.querySelector('.create-item-btn')?.addEventListener('click', () => openCreateDrawer(createType));
  container.onclick = container.onchange = null;
  if (!filtered.length) return;
  const list = container.querySelector('.all-items-list');
  const parent = $('#main-content');
  const toggle = container.querySelector('.select-all-label input');
  const height = compact ? 52 : 78;
  const virtual = filtered.length > 150;
  const rows = document.createElement('div');
  rows.className = 'letter-section rows';
  rows.style.setProperty('--row-h', height + 'px');
  list.append(rows);
  const bar = $('.top-bar');
  const jumpButtons = [...container.querySelectorAll('[data-go]')];
  let first = 0, last = 0, current;
  // Keep overlapping rows mounted so scrolling preserves focus, selection and icons.
  function paint() {
    const offset = bar.getBoundingClientRect().bottom - list.getBoundingClientRect().top;
    const visible = Math.max(0, Math.min(filtered.length-1, Math.floor((offset+8)/height)));
    const active = jumpButtons.findLast(button => Number(button.dataset.go) <= visible);
    if (current !== active) {
      current?.classList.remove('active');
      current?.removeAttribute('aria-current');
      active?.classList.add('active');
      active?.setAttribute('aria-current','location');
      current = active;
    }
    const start = virtual ? Math.max(0, visible-8) : 0;
    const end = virtual ? Math.min(filtered.length, start + Math.ceil(parent.clientHeight/height)+18) : filtered.length;
    if (start === first && end === last) return;
    if (start >= last || end <= first) {
      rows.innerHTML = filtered.slice(start,end).map(renderItem).join('');
    } else {
      for (let i = first; i < start; i++) rows.firstElementChild.remove();
      for (let i = last; i > end; i--) rows.lastElementChild.remove();
      if (start < first) rows.insertAdjacentHTML('afterbegin', filtered.slice(start,first).map(renderItem).join(''));
      if (end > last) rows.insertAdjacentHTML('beforeend', filtered.slice(last,end).map(renderItem).join(''));
    }
    rows.style.paddingBlock = `${start*height}px ${(filtered.length-end)*height}px`;
    first = start;
    last = end;
  }
  function update() {
    toggle.checked = selectedItems.size === filtered.length;
    toggle.indeterminate = selectedItems.size > 0 && !toggle.checked;
    updateBatchBar();
  }
  function go(i, focus = false) {
    const target = filtered[i];
    if (!target) return;
    const top = list.getBoundingClientRect().top + i*height;
    const min = bar.getBoundingClientRect().bottom + 8;
    const max = parent.getBoundingClientRect().bottom - height - 8;
    if (!focus || top < min) parent.scrollTop += top - min;
    else if (top > max) parent.scrollTop += top - max;
    paint();
    if (focus) list.querySelectorAll('.entry-name')[i-first]?.focus({ preventScroll: true });
  }
  listScroll = new AbortController();
  const signal = listScroll.signal;
  parent.addEventListener('scroll', () => paint(), { passive:true, signal });
  window.addEventListener('resize', () => paint(), { signal });
  container.onchange = e => {
    if (e.target === toggle) {
      selectedItems = new Set(toggle.checked ? index.keys() : []);
      for (const cb of rows.querySelectorAll('.item-cb')) cb.checked = toggle.checked;
    } else if (e.target.matches('.item-cb')) {
      if (e.target.checked) selectedItems.add(e.target.dataset.id);
      else selectedItems.delete(e.target.dataset.id);
    }
    update();
  };
  container.onclick = async e => {
    const letter = e.target.closest('[data-go]');
    if (letter) return go(Number(letter.dataset.go));
    const row = e.target.closest('.orphan-item');
    if (!row || e.target.closest('input')) return;
    if (e.target.closest('a')) { recordUse(row.dataset.id); return; }
    const item = index.get(row.dataset.id);
    const quick = e.target.closest('[data-copy]');
    if (!quick) return openDetailDrawer(item);
    if (!await requireAccess([item])) return;
    await copyValue(item.decrypted[quick.dataset.copy], item.id);
  };
  list.onkeydown = event => {
    if (!['ArrowUp','ArrowDown'].includes(event.key)) return;
    const row = event.target.closest('.orphan-item');
    if (!row) return;
    event.preventDefault();
    go(filtered.indexOf(index.get(row.dataset.id)) + (event.key === 'ArrowUp' ? -1 : 1), true);
  };
  paint();
  update();
}

function renderHealthView() {
  const container = $('#view-health');
  const health = healthResult;
  const remaining = issueKeys();
  const resolved = [...baselineIssues].filter(key => !remaining.has(key)).length;
  const progress = `<p class="resolution">${L('本次会话已消除的问题','Issues cleared this session')} ${resolved}/${baselineIssues.size}
    <progress max="${baselineIssues.size || 1}" value="${resolved}"></progress></p>`;

  if (health.issues.length === 0) {
    container.innerHTML = `${progress}<div class="empty-state">${t('health.empty')}</div>`;
    return;
  }

  // Filter health issues' sub-items by search query
  let filteredIssues = health.issues.map(issue => ({ ...issue, items: issue.items ?? issue.groups?.flat() ?? [] }));
  if (searchQuery.trim()) {
    filteredIssues = filteredIssues.map(issue => {
      const filtered = (issue.items || []).filter(matchesSearch);
      return filtered.length > 0 ? { ...issue, items: filtered, count: filtered.length } : null;
    }).filter(Boolean);
  }

  if (filteredIssues.length === 0) {
    container.innerHTML = `<div class="empty-state">${t('review.no.matches')}</div>`;
    return;
  }

  container.innerHTML = `
    <header class="entry-heading"><h1>${t('nav.health')}</h1>
      <span class="review-score">${t('health.score.label')} <strong>${health.score}</strong>/100</span>
    </header>
    ${progress}
    ${filteredIssues.map((issue, i) => `
      <div class="health-issue-card" data-issue-id="${issue.id}" data-index="${i}">
        <button type="button" class="health-card-header" aria-expanded="false">
          <div class="severity-indicator ${issue.severity}"></div>
          <div class="health-card-info">
            <div class="health-card-label">${issue.label}</div>
            <div class="health-card-count">${issue.count} ${t('dup.items')}</div>
          </div>
          <span class="health-card-arrow">›</span>
        </button>
        <div class="health-card-items">
          ${(issue.items || []).slice(0, 50).map(c => `
            <button type="button" class="health-sub-item" data-id="${escAttr(c.id)}">
              <span style="flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${escHtml(c.decrypted?.name || t('item.untitled'))}</span>
              <span style="color:var(--text-muted);flex-shrink:0">${escHtml(c.decrypted.reprompt ? '' : c.decrypted?.username || '')}</span>
            </button>
          `).join('')}
          ${issue.items.length > 50 ? `<button type="button" class="health-sub-item" data-more>${t('health.more')} (${issue.items.length})</button>` : ''}
        </div>
      </div>
    `).join('')}
  `;

  // Toggle expand
  container.querySelectorAll('.health-issue-card').forEach(card => {
    card.querySelector('.health-card-header').addEventListener('click', () => {
      card.querySelector('.health-card-header').setAttribute('aria-expanded', String(card.classList.toggle('expanded')));
    });

    card.querySelector('[data-more]')?.addEventListener('click', () => {
      searchQuery = `health:${card.dataset.issueId} ${searchQuery}`.trim();
      $('#global-search').value = searchQuery;
      switchView('search');
    });

    // Click sub-item to open detail
    card.querySelectorAll('.health-sub-item[data-id]').forEach(sub => {
      sub.addEventListener('click', (e) => {
        e.stopPropagation();
        const cipher = allDecryptedCiphers.find(c => c.id === sub.dataset.id);
        if (cipher) openDetailDrawer(cipher);
      });
    });
  });
}

// ========================
// RENDER: TRASH VIEW
// ========================
function renderTrashView() {
  const container = $('#view-trash');
  const trashItems = allDecryptedTrash;

  if (trashItems.length === 0) {
    container.innerHTML = `<div class="empty-state">${t('trash.empty')}</div>`;
    return;
  }

  // Filter trash by search
  let filteredTrash = trashItems;
  if (searchQuery.trim()) {
    filteredTrash = trashItems.filter(matchesSearch);
  }

  if (filteredTrash.length === 0) {
    container.innerHTML = `<div class="empty-state">${t('nofolder.search.empty')}</div>`;
    return;
  }

  const allSelected = filteredTrash.every(c => selectedItems.has(c.id));

  container.innerHTML = `
    <header class="entry-heading"><h1>${t('trash.title')} <small>${filteredTrash.length}</small></h1></header>
    <div class="review-tools">
      <label class="select-all-label">
        <input type="checkbox" id="trash-select-all-cb" ${allSelected ? 'checked' : ''} />
        ${t('select.all')}
      </label>
      <span class="section-hint">${t('trash.hint')}</span>
    </div>
    <div class="trash-batch-bar" id="trash-batch-bar" style="display:none">
      <span id="trash-batch-count"></span>
      <div class="batch-actions">
        <button class="batch-btn move" id="trash-restore-btn">${t('trash.restore')}</button>
        <button class="batch-btn danger" id="trash-perm-delete-btn">${t('trash.permdelete')}</button>
        <button class="batch-btn" id="trash-cancel-btn">${t('trash.cancel')}</button>
      </div>
    </div>
    ${filteredTrash.map(item => {
      const uri = item.decrypted.reprompt ? '' : item.decrypted?.uris?.filter(Boolean)?.[0] || '';
      const checked = selectedItems.has(item.id) ? 'checked' : '';
      const deletedAt = item.raw?.DeletedDate ? new Date(item.raw.DeletedDate).toLocaleDateString(getLocale() === 'zh' ? 'zh-CN' : 'en-US') : '';
      return `
        <div class="orphan-item selectable" data-id="${escAttr(item.id)}">
          <input type="checkbox" class="item-cb" aria-label="${escAttr(item.decrypted?.name || t('item.untitled'))}" data-id="${escAttr(item.id)}" ${checked} />
          <div class="item-info">
            <button type="button" class="entry-name item-name">${escHtml(item.decrypted?.name || t('item.untitled'))}</button>
            <div class="item-meta">
              <span>${escHtml(item.decrypted.reprompt ? '—' : item.decrypted?.username || '—')}</span>
              ${uri ? `<span>${linkUri(uri)}</span>` : `<span class="orphan-tag">${t('health.nourl')}</span>`}
              ${deletedAt ? `<span class="trash-date">${t('trash.deletedon')} ${deletedAt}</span>` : ''}
            </div>
          </div>
        </div>`;
    }).join('')}
  `;

  // Checkbox events
  container.querySelectorAll('.item-cb').forEach(cb => {
    cb.addEventListener('change', (e) => {
      e.stopPropagation();
      if (cb.checked) selectedItems.add(cb.dataset.id);
      else selectedItems.delete(cb.dataset.id);
      updateTrashBatchBar();
    });
  });

  // Select all — operate on filtered set
  $('#trash-select-all-cb')?.addEventListener('change', (e) => {
    filteredTrash.forEach(c => {
      if (e.target.checked) selectedItems.add(c.id);
      else selectedItems.delete(c.id);
    });
    renderTrashView();
  });

  // Click row to open detail
  container.querySelectorAll('.orphan-item').forEach(el => {
    el.addEventListener('click', (e) => {
      if (e.target.closest('.item-cb, a')) return;
      const cipher = allDecryptedTrash.find(c => c.id === el.dataset.id);
      if (cipher) openDetailDrawer(cipher);
    });
  });

  // Trash-specific batch buttons
  setupTrashBatchButtons();
  updateTrashBatchBar();
}

function updateTrashBatchBar() {
  const bar = $('#trash-batch-bar');
  if (!bar) return;
  updateSelectAll($('#view-trash'));
  if (selectedItems.size > 0) {
    bar.style.display = 'flex';
    $('#trash-batch-count').textContent = t('trash.selected.count', selectedItems.size);
  } else {
    bar.style.display = 'none';
  }
}

function setupTrashBatchButtons() {
  // Cancel
  $('#trash-cancel-btn')?.addEventListener('click', () => {
    selectedItems.clear();
    updateTrashBatchBar();
    renderTrashView();
  });

  // Restore to folder
  $('#trash-restore-btn')?.addEventListener('click', () => {
    if (selectedItems.size === 0) return;
    showTrashRestoreModal();
  });

  // Permanent delete — 悲观模式：不可逆操作先 API 成功再更新 UI
  $('#trash-perm-delete-btn')?.addEventListener('click', () => {
    if (selectedItems.size === 0) return;
    const ids = Array.from(selectedItems);
    showConfirm(
      t('trash.perma.confirm.title'),
      t('trash.perma.confirm.msg', ids.length),
      async () => {
        await runBatch('erase', ids);
      }
    );
  });
}

function showTrashRestoreModal() {
  $('#move-title').textContent = t('trash.restore');
  const modal = $('#move-folder-modal');
  const list = $('#move-folder-list');

  const ids = Array.from(selectedItems);
  list.innerHTML = `
    <button class="move-folder-option" data-folder-id="__none__">
      <span>${t('trash.restore.none')}</span>
    </button>
    ${folderList.map(f => `
      <button class="move-folder-option" data-folder-id="${escAttr(f.id)}">
        <span>${escHtml(f.name)}</span>
      </button>
    `).join('')}
  `;

  modal.showModal();

  list.querySelectorAll('.move-folder-option').forEach(btn => {
    btn.addEventListener('click', () => {
      const targetFolderId = btn.dataset.folderId;
      const realFolderId = targetFolderId === '__none__' ? null : targetFolderId;
      const folderName = realFolderId ? folderMap[realFolderId] : t('item.no.folder');

      modal.close();
      showConfirm(t('trash.restore'), t('trash.restore.confirm', ids.length, folderName), async () => {
        await runBatch('restore', ids, { folderId: realFolderId, folderName });
      });
    });
  });
}

// ========================
// MERGE
// ========================
const historyEntries = [];
function remember(kind, count, failed, retry) {
  historyEntries.unshift({ kind, count, failed, retry, time: new Date().toLocaleTimeString() });
  historyEntries.length = Math.min(historyEntries.length, 30);
}

function operationName(kind) {
  return { trash: t('batch.delete.title'), erase: t('trash.perma.confirm.title'), move: t('folder.move'),
    restore: t('trash.restore'), merge: t('dup.merge.btn'), urls: L('修改网址','Edit URLs') }[kind];
}

async function showHistory() {
  const html = historyEntries.map((entry, i) => `<section><strong>${escHtml(entry.time)} · ${operationName(entry.kind)}</strong>
    <p>${L('成功','Succeeded')} ${entry.count} · ${L('失败','Failed')} ${entry.failed.length}</p>
    ${entry.failed.map(f => `<p>${escHtml(f.label)} · ${escHtml(f.reason)}</p>`).join('')}
    ${entry.retry ? `<button type="button" class="btn-outline" data-retry="${i}">${L('重试失败项','Retry failed items')}</button>` : ''}</section>`).join('');
  await promptDialog(L('本次会话记录','Session history'), html || L('暂无记录','No operations'), t('modal.confirm'), (form, dialog) => {
    for (const btn of form.querySelectorAll('[data-retry]')) btn.onclick = () => {
      const entry = historyEntries[btn.dataset.retry];
      dialog.close();
      entry.retry?.();
    };
  });
}

async function submitBatch(kind, ids, opts) {
  const set = new Set(ids);
  if (kind === 'urls') {
    const item = allDecryptedCiphers.find(i => i.id === ids[0]);
    const draft = changedUrls(item, opts.from, opts.to, opts.match);
    if (!draft) throw new Error(L('网址已改变','URL changed'));
    await writeItem(item, draft);
    return;
  }
  if (kind === 'trash') {
    await client.softDeleteBulk(ids);
    if (isDemoMode) moveItemsToTrash(set);
  } else if (kind === 'erase') {
    await client.permanentDeleteBulk(ids);
    if (isDemoMode) allDecryptedTrash = allDecryptedTrash.filter(item => !set.has(item.id));
  } else {
    if (kind === 'restore') {
      await client.restoreBulk(ids);
      if (isDemoMode) {
        const restored = allDecryptedTrash.filter(item => set.has(item.id));
        allDecryptedTrash = allDecryptedTrash.filter(item => !set.has(item.id));
        for (const item of restored) item.raw.DeletedDate = null;
        allDecryptedCiphers.push(...restored);
      }
    }
    try { await client.bulkMoveCiphersToFolder(ids, opts.folderId); }
    catch (error) {
      if (kind === 'restore') {
        throw Object.assign(new Error(L('已恢复，但移动失败','Restored but move failed')), { stage:'move' });
      }
      throw error;
    }
    if (isDemoMode) for (const item of allDecryptedCiphers) if (set.has(item.id)) item.raw.FolderId = opts.folderId;
  }
}

async function runBatch(kind, ids, opts = {}) {
  if (isMergeLocked || saving || !ids.length) return false;
  const pool = ['erase','restore'].includes(kind) ? allDecryptedTrash : allDecryptedCiphers;
  const index = new Map(pool.map(i => [i.id, i]));
  const items = [...new Set(ids)].map(id => index.get(id)).filter(Boolean);
  if (items.length !== ids.length) {
    showToast(t('batch.changed'),'warning');
    return false;
  }
  if (!await requireAccess(items)) return false;
  if ((ids.length > 1 || kind === 'erase' || kind === 'urls') && !await offerBackup()) return false;
  isMergeLocked = true;
  showMergeProgress(operationName(kind));
  try {
    if (!isDemoMode && kind !== 'urls') {
      try {
        checkBatchSnapshot(items, await client.sync(), ['erase','restore'].includes(kind));
      } catch (error) {
        remember(kind, 0, [{ label:operationName(kind), reason:error.message }], null);
        showToast(error.message,'error');
        return false;
      }
    }
    const result = await runChunks(ids, chunk => submitBatch(kind, chunk, opts),
      (done,total) => updateMergeProgress(Math.round(100*done/total), operationName(kind)), kind === 'urls' ? 1 : 100);
    const failed = result.failed.flatMap(f => f.ids.map(id => ({
      id, label: index.get(id).decrypted.name || id, reason: f.reason, stage: f.stage, revision: index.get(id).raw.RevisionDate,
    })));
    await resyncVault();
    const nextStep = failed.filter(f => f.stage === 'move');
    const retry = async () => {
      if (!await resyncVault()) return;
      let offered = false;
      const steps = [kind, ...(nextStep.length ? ['move'] : [])];
      for (const step of steps) {
        const current = ['erase','restore'].includes(step) ? allDecryptedTrash : allDecryptedCiphers;
        const pending = failed.filter(f => (f.stage || kind) === step &&
          current.some(c => c.id === f.id && c.raw.RevisionDate === f.revision));
        if (!pending.length) continue;
        offered = true;
        const warning = step === 'erase' ? t('trash.perma.confirm.msg', pending.length) : opts.folderName || '';
        const ok = await promptDialog(operationName(step), `<p>${escHtml(warning)}</p><p>${pending.map(f => escHtml(f.label)).join(', ')}</p>`,
          t('modal.confirm'),null,true);
        if (ok) await runBatch(step, pending.map(f => f.id), opts);
      }
      if (!offered) showToast(t('batch.changed'),'warning');
    };
    for (const failure of nextStep) failure.revision = allDecryptedCiphers.find(i => i.id === failure.id)?.raw.RevisionDate;
    remember(kind, result.done.length, failed, failed.length ? retry : null);
    const summary = `${operationName(kind)} · ${result.done.length}/${ids.length}`;
    showToast(failed.length ? summary + ' · ' + failed[0].reason : summary, failed.length ? 'error' : 'success');
    return !failed.length;
  } finally { isMergeLocked = false; hideMergeProgress(); }
}

async function handleMerge(groups, single) {
  if (isMergeLocked || saving) return;
  const selection = [];
  groups.forEach((group, index) => {
    if (Number.isInteger(single) && index !== single) return;
    if (group.type === 'exact') {
      if (single !== undefined || $(`.group-select[data-gi="${index}"]:checked`)) selection.push(group);
    } else {
      const ids = new Set([...$$(`.site-item-cb[data-gi="${index}"]:checked`)].map(cb => cb.dataset.id));
      const items = group.items.filter(i => ids.has(i.id));
      const keepId = $(`.site-keep[name="site-${index}"]:checked`)?.dataset.id;
      if (items.length) selection.push({ ...group, items, selectedKeepIndex: items.findIndex(i=>i.id===keepId) });
    }
  });
  if (!selection.length || selection.some(g => g.items.length < 2)) {
    return showToast(L('每组至少选择两条记录','Select at least two items in each group'), 'warning');
  }
  if (!await requireAccess(selection.flatMap(g => g.items))) return;
  const { plans, errors } = planMerge(selection);
  if (errors.length) return showMergeReport(0, 0, errors);
  const total = plans.reduce((n,p) => n + p.remove.length, 0);
  const fields = { name: t('edit.label.name'), notes: t('detail.notes'), folderId: t('edit.label.folder'), uris: 'URI', fields: t('detail.section.fields') };
  const label = item => escHtml((item.decrypted.name || '—') + ' · ' + item.id);
  const html = plans.map((plan,i) => `<section><strong>${t('dup.keep')} · ${label(plan.keep)}</strong>
    ${plan.remove.map(item => `<p>${t('dup.remove')} · ${label(item)}</p>`).join('')}
    ${!plan.draft ? '' : `<p>${escHtml(plan.differences.join(' · '))}</p>
    ${Object.entries(fields).map(([key,title]) => `<label>${title}<select name="${i}-${key}">
    <option value="">${['name','folderId'].includes(key) ? t('dup.keep') : L('合并全部','Combine all')}</option>
    ${plan.items.map((item,j) => `<option value="${j}">${label(item)} · ${escHtml(fieldPreview(item,key))}</option>`).join('')}</select></label>`).join('')}`}
    </section>`).join('');
  const decision = await promptDialog(L('确认合并','Review merge'),
    `<p>${L('原地更新','Update in place')} ${plans.filter(p => p.draft).length} · ${L('移入回收站','Move to trash')} ${total}</p>${html}`, t('modal.confirm'), null, true);
  if (!decision || !await offerBackup()) return;
  isMergeLocked = true;
  showMergeProgress();
  try {
    for (const [i,plan] of plans.entries()) {
      if (!plan.draft) continue;
      const choices = Object.fromEntries(Object.keys(fields).map(key => [key, decision.get(`${i}-${key}`)]));
      plan.draft = selectFields(plan, choices);
    }
    const { succeeded, deleted, failures } = await executeMerges(plans, {
      check:item => isDemoMode ? null : client.assertCurrent(item),
      write:(item,draft) => writeItem(item, draft, true),
      trash:ids => submitBatch('trash', ids, {}),
      progress:(done,total) => updateMergeProgress(Math.round(done*100/total), t('dup.merge.btn')),
    });
    remember('merge', succeeded, failures, failures.length ? async () => {
      if (!await resyncVault()) return;
      const retryGroups = resumeMerges(failures, allDecryptedCiphers);
      if (!retryGroups.length) return showToast(L('条目已变化，请重新核对','Items changed. Review duplicates again.'),'warning');
      await handleMerge(retryGroups, 'retry');
    } : null);
    await resyncVault();
    showMergeReport(succeeded, deleted, failures);
  } finally { isMergeLocked = false; hideMergeProgress(); }
}

function fieldPreview(item, field) {
  const d = item.decrypted;
  if (field === 'fields') return (d.fields || []).map(f => f.name).join(', ');
  if (field === 'uris') return (d.uris || []).join(', ');
  if (field === 'folderId') return folderMap[item.raw.FolderId] || t('item.no.folder');
  return d[field] || '—';
}

function escHtml(str) {
  if (!str) return '';
  const div = document.createElement('div');
  div.textContent = str;
  return div.innerHTML;
}

/**
 * Wrap a URI string as a clickable link (opens in new tab).
 * Non-web URIs (androidapp://, iosapp://) are displayed as plain text.
 */
function linkUri(uri) {
  if (!uri) return '';
  const escaped = escHtml(uri);
  // Only linkify http/https URLs
  if (site(uri)) {
    return `<a href="${escAttr(uri)}" target="_blank" rel="noopener noreferrer" class="uri-link">${escaped}</a>`;
  }
  return escaped;
}

function escAttr(str) {
  if (!str) return '';
  return String(str).replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/'/g, '&#39;');
}

// ========================
// CREDENTIAL FILE SYSTEM
// ========================
function setupCredFileImport() {
  const dropZone = $('#cred-drop-zone');
  const fileInput = $('#cred-file-input');
  const browseBtn = $('#cred-browse-btn');

  if (!dropZone || !fileInput) return;

  browseBtn.addEventListener('click', (e) => {
    e.preventDefault();
    fileInput.click();
  });

  fileInput.addEventListener('change', (e) => {
    if (e.target.files.length > 0) handleCredFile(e.target.files[0]);
  });

  ['dragenter', 'dragover'].forEach(evt =>
    dropZone.addEventListener(evt, (e) => {
      e.preventDefault();
      e.stopPropagation();
      dropZone.classList.add('drag-active');
    })
  );

  ['dragleave', 'drop'].forEach(evt =>
    dropZone.addEventListener(evt, (e) => {
      e.preventDefault();
      e.stopPropagation();
      dropZone.classList.remove('drag-active');
    })
  );

  dropZone.addEventListener('drop', (e) => {
    const file = e.dataTransfer?.files?.[0];
    if (file) handleCredFile(file);
  });
}

async function handleCredFile(file) {
  if (loginInProgress || currentAuthMode !== 'credfile') return;
  loginInProgress = true;
  setLoginState('loading', t('credfile.login.decrypting'));

  try {
    const buffer = await file.arrayBuffer();
    const creds = await decryptCredentials(buffer, $('#cred-import-password').value);

    if (creds.kind || ![creds.clientId, creds.clientSecret, creds.email, creds.password].every(v => typeof v === 'string' && !!v) ||
        (creds.serverUrl != null && typeof creds.serverUrl !== 'string')) throw new Error('Invalid credentials');
    await signIn({ ...creds, serverUrl: normalizeServerUrl(creds.serverUrl || '') });
  } catch (err) {
    setLoginState('error', t(err.message === 'legacy_credential_file' ? 'credfile.legacy' : 'credfile.login.invalid'));
  } finally {
    loginInProgress = false;
    $('#cred-import-password').value = '';
    $('#cred-file-input').value = '';
  }
}

function renderCredFileView() {
  const container = $('#view-credfile');
  container.innerHTML = `
    <div class="credfile-view">
      <header class="entry-heading"><h1>${t('credfile.view.title')}</h1></header>
      <p class="credfile-desc">
        ${t('credfile.view.desc')}
      </p>
      <div class="credfile-form">
        <div class="form-group">
          <label for="cred-server">${t('login.server')}</label>
          <select id="cred-server">
            <option value="">${t('login.server.official')}</option>
            <option value="https://vault.bitwarden.eu">${t('login.server.eu')}</option>
            <option value="${SELF_HOST_OPTION_VALUE}">${t('login.server.selfhost')}</option>
          </select>
          <input type="text" inputmode="url" spellcheck="false" id="cred-selfhost-url" class="selfhost-url-input" placeholder="${t('login.server.selfhost.placeholder')}" autocomplete="off" hidden />
          <p class="field-hint">${t('login.server.selfhost.hint')}</p>
        </div>
        <div class="form-group">
          <label for="cred-client-id">client_id</label>
          <input type="text" id="cred-client-id" placeholder="user.xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" />
        </div>
        <div class="form-group">
          <label for="cred-client-secret">client_secret</label>
          <input type="password" id="cred-client-secret" placeholder="API secret" />
        </div>
        <div class="form-group">
          <label for="cred-email">${t('detail.id.email')}</label>
          <input type="email" id="cred-email" placeholder="${t('login.email.placeholder')}" />
        </div>
        <div class="form-group">
          <label for="cred-password">${t('login.password.label')}</label>
          <input type="password" id="cred-password" placeholder="${t('login.password.placeholder')}" />
        </div>
        <div class="form-group">
          <label for="cred-export-password">${t('credfile.password')}</label>
          <input type="password" id="cred-export-password" autocomplete="new-password" />
          <p class="field-hint">${t('credfile.password.hint')}</p>
        </div>
        <div class="form-group">
          <label for="cred-export-confirm">${t('credfile.password.confirm')}</label>
          <input type="password" id="cred-export-confirm" autocomplete="new-password" />
        </div>
        <button type="button" class="btn-primary" id="generate-credfile-btn">${t('credfile.generate.full')}</button>
      </div>
      <div class="credfile-security">
        <p>${t('credfile.view.security')}</p>
      </div>
    </div>
  `;

  setupServerSelector('cred-server', 'cred-selfhost-url');
  $('#cred-email').value = authentication?.email || '';
  setServerSelection(client?.serverUrl || '', 'cred-server', 'cred-selfhost-url');

  // Generate button
  $('#generate-credfile-btn').addEventListener('click', async () => {
    let serverUrl = '';
    try {
      serverUrl = getSelectedServerUrl('cred-server', 'cred-selfhost-url');
    } catch (err) {
      showToast(err.message, 'error');
      return;
    }

    const data = {
      clientId: $('#cred-client-id').value.trim(),
      clientSecret: $('#cred-client-secret').value.trim(),
      email: $('#cred-email').value.trim(),
      password: $('#cred-password').value,
      serverUrl,
      createdAt: new Date().toISOString()
    };

    if (!data.clientId || !data.clientSecret || !data.email || !data.password) {
      showToast(t('status.fill.all'), 'error');
      return;
    }

    try {
      const filePassword = $('#cred-export-password').value;
      if (filePassword.length < 12 || filePassword !== $('#cred-export-confirm').value) {
        showToast(t('credfile.password.invalid'), 'error');
        return;
      }
      const encrypted = await encryptCredentials(data, filePassword);
      $('#cred-client-secret').value = $('#cred-password').value = '';
      $('#cred-export-password').value = '';
      $('#cred-export-confirm').value = '';
      const blob = new Blob([encrypted], { type: 'text/plain;charset=utf-8' });
      saveAs(blob, `vault-manager-${new Date().toISOString().slice(0, 10)}.bwcred`);
      showToast(t('credfile.ok'), 'success');
    } catch (err) {
      showToast(`${t('credfile.encrypt.fail')}: ${err.message}`, 'error');
    }
  });
}

function recordUse(id) {
  activity?.record(id).catch(() => showToast(L('未能保存使用时间','Could not save activity'),'warning'));
}

async function copyValue(value, id) {
  try {
    if (!value) throw new Error();
    await navigator.clipboard.writeText(value);
    if (id) recordUse(id);
    showToast(t('drawer.copied'), 'success');
  } catch { showToast(t('drawer.copy.fail'), 'error'); }
}

function startOtp(secret, id) {
  const output = $('#otp-code'), remaining = $('#otp-time'), button = $('#otp-copy');
  let timer;
  const tick = async () => {
    try {
      const result = await totp(secret);
      if (!output.isConnected) return;
      output.textContent = result.code;
      remaining.textContent = result.remaining + 's';
      button.disabled = false;
      timer = setTimeout(tick, 1010 - Date.now()%1000);
    } catch {
      output.textContent = L('不支持的密钥格式','Unsupported OTP format');
      button.disabled = true;
    }
  };
  button.onclick = async () => copyValue((await totp(secret)).code, id);
  stopClock = () => { clearTimeout(timer); stopClock = () => {}; };
  tick();
}

async function passwordGenerator(target) {
  const data = await promptDialog(L('密码生成器','Password generator'), `
    <label>${L('模式','Mode')}<select name="mode"><option value="random">${L('随机字符','Random')}</option>
    <option value="words">${L('易记短语','Passphrase')}</option></select></label>
    <label><span id="length-label">${L('字符数','Length')}</span><input type="number" min="8" max="128" value="24" name="size" required></label>
    <div class="generator-options">${['a–z','A–Z','0–9','!@#'].map((s,i) => `<label><input type="checkbox" name="sets" value="${i}" checked>${s}</label>`).join('')}</div>
    <input readonly name="generated" aria-label="${t('detail.password')}">
    <button type="button" class="btn-outline" id="regenerate">${L('重新生成','Regenerate')}</button>`,
    target ? L('填入密码','Use password') : t('drawer.copy'), form => {
      const { mode, size, generated } = form.elements;
      const refresh = () => {
        try {
          generated.value = generatePassword(Number(size.value), new FormData(form).getAll('sets').map(Number), mode.value === 'words');
        } catch { generated.value = ''; }
        form.querySelector('[value="ok"]').disabled = !generated.value;
      };
      mode.onchange = () => {
        const words = mode.value === 'words';
        form.querySelector('.generator-options').hidden = words;
        form.querySelector('#length-label').textContent = words ? L('单词数','Words') : L('字符数','Length');
        size.max = words ? 24 : 128;
        size.value = words ? 12 : 24;
        refresh();
      };
      form.oninput = refresh;
      form.querySelector('#regenerate').onclick = refresh;
      refresh();
    });
  if (!data) return;
  if (!target) return copyValue(data.get('generated'));
  target.value = data.get('generated');
  target.dispatchEvent(new Event('input',{ bubbles:true }));
}

function quickActions(item) {
  const d = item.decrypted;
  if (d.error) return '';
  const button = (key,label,path) => `<button type="button" class="row-action" data-copy="${key}" title="${label}" aria-label="${label}"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><path d="${path}"/></svg></button>`;
  return `<div class="row-tools">
    ${d.username ? button('username',L('复制用户名','Copy username'),'M4 21v-2a7 7 0 0 1 14 0v2 M15 7a4 4 0 1 1-8 0 4 4 0 0 1 8 0Z') : ''}
    ${d.password ? button('password',L('复制密码','Copy password'),'M13 10a5 5 0 1 0-2-2L3 16v5h5v-3h3v-3Z') : ''}
  </div>`;
}

function siteIcon(item) {
  if (!icons || isDemoMode || item.decrypted.reprompt || item.decrypted.error) return '';
  const url = site(item.decrypted.uris?.[0],true);
  if (url?.protocol !== 'https:') return '';
  return `<img width="20" height="20" loading="lazy" alt="" crossorigin="anonymous" referrerpolicy="no-referrer" src="${escAttr(url.origin)}/favicon.ico">`;
}

async function offerBackup(optional = true) {
  if (isDemoMode) return true;
  const choice = await promptDialog(L('加密备份','Encrypted backup'), `
    <p>${L('备份所有个人条目和回收站，不含附件文件。使用独立口令，至少 12 位。','Personal items and trash, excluding attachment files. Use a separate password of at least 12 characters.')}</p>
    <input type="password" name="key" minlength="12" required autocomplete="new-password" aria-label="${t('credfile.password')}" placeholder="${t('credfile.password')}">
    <input type="password" name="again" required autocomplete="new-password" aria-label="${t('credfile.password.confirm')}" placeholder="${t('credfile.password.confirm')}">
    ${optional ? `<label><input type="checkbox" name="skip">${L('本次跳过备份','Skip this backup')}</label>` : ''}`,
    optional ? L('继续','Continue') : L('下载','Download'), form => {
      const { key, again, skip } = form.elements;
      form.oninput = () => {
        key.disabled = again.disabled = !!skip?.checked;
        again.setCustomValidity(key.value === again.value ? '' : t('credfile.password.invalid'));
      };
    }, true);
  if (!choice) return false;
  if (choice.has('skip')) return true;
  if (!await requireAccess([], true)) return false;
  try {
    const entries = [...allDecryptedCiphers,...allDecryptedTrash].filter(i => !i.raw.OrganizationId);
    if (entries.some(i => i.decrypted.error)) {
      const ok = await promptDialog(L('部分条目无法解密','Some items cannot be decrypted'),
        L('这些条目只保留原始密文。','Only original ciphertext is available for these items.'), t('modal.confirm'), null, true);
      if (!ok) return false;
    }
    const file = await encryptBackup(entries, folderMap, choice.get('key'));
    saveAs(new Blob([file], {type:'application/json'}), `vault-backup-${Date.now()}.json`);
    return !optional || !!await promptDialog(L('检查备份','Check backup'), L('请确认下载完成后继续。','Confirm your download completed before continuing.'), t('modal.confirm'), null, true);
  } catch (err) { showToast(err.message,'error'); return false; }
}

// Read-only inspection never modifies the current vault or sends file contents.
async function inspectBackup() {
  const input = await promptDialog(t('backup.review'), `<p>${L('仅在本机查看，不会修改密码库。','Read-only. File contents stay on this device.')}</p>
    <input type="file" name="file" aria-label="${t('backup.review')}" accept=".json" required>
    <input type="password" name="key" placeholder="${t('credfile.password')}" aria-label="${t('credfile.password')}" required autocomplete="off">`);
  if (!input) return;
  let backup;
  try {
    backup = await readBackup(await input.get('file').arrayBuffer(),input.get('key'));
  } catch {
    showToast(L('无法读取备份，请检查文件和口令。','Cannot open backup. Check the file and password.'),'error');
    return;
  }
  const names = backup.items.map(item => (item.deletedDate ? '[' + t('nav.trash') + '] ' : '') +
    (item.data?.name || t('item.decrypt.fail')) + ' · ' + item.id);
  await promptDialog(`${t('backup.review')} · ${names.length}`,
    `<input type="search" name="query" aria-label="${L('搜索','Search')}" placeholder="${L('搜索','Search')}" autofocus>
    <select name="record" size="6" aria-label="${L('备份条目','Backup items')}"></select>
    <button type="button" class="btn-outline" id="reveal-backup">${t('drawer.show')}</button>
    <pre class="backup-detail" hidden></pre>`, t('modal.confirm'), (form,dialog) => {
      const { query, record } = form.elements;
      const button = form.querySelector('#reveal-backup');
      const details = form.querySelector('.backup-detail');
      const hide = () => {
        details.textContent = '';
        details.hidden = true;
        button.textContent = t('drawer.show');
      };
      query.oninput = () => {
        hide();
        const rows = [];
        names.forEach((name,i) => {
          if (name.toLowerCase().includes(query.value.toLowerCase())) rows.push(new Option(name,String(i)));
        });
        record.replaceChildren(...rows);
        record.selectedIndex = 0;
        button.disabled = !rows.length;
      };
      record.onchange = hide;
      button.onclick = () => {
        if (!details.hidden) return hide();
        const data = backup.items[record.value]?.data;
        details.textContent = data ? JSON.stringify(data,null,2) : L('此条目只保留原始密文。','Only the original ciphertext is available.');
        details.hidden = false;
        button.textContent = t('drawer.hide');
      };
      query.oninput();
      const timeout = setTimeout(() => dialog.close(),idleTimeout);
      dialog.addEventListener('close', () => clearTimeout(timeout), { once:true });
    });
}

async function editUrls() {
  const ids = [...selectedItems];
  const form = await promptDialog(L('批量修改网址','Bulk edit URLs'), `
    <label>${L('原网址，留空只改匹配方式','Exact URL, leave blank for match rules only')}<input name="from"></label>
    <label>${L('新网址','Replacement URL')}<input name="to" type="url"></label>
    <label>${L('匹配方式','Match rule')}<select name="match"> <option value="keep">${L('不变','Keep')}</option>${matchOptions(-2)}</select></label>`);
  if (!form) return;
  const opts = Object.fromEntries(form);
  if (opts.to && (!opts.from || !site(opts.to))) return showToast(L('请输入原网址和有效的新网址','Enter the original and a valid web URL'),'error');
  const set = new Set(ids);
  const changed = allDecryptedCiphers.filter(i => set.has(i.id) && changedUrls(i,opts.from,opts.to,opts.match));
  if (!changed.length) return showToast(L('没有匹配的更改','No matching changes'));
  showConfirm(operationName('urls'), `${changed.length}/${ids.length}\n${opts.from || '*'} → ${opts.to || '='}\n${changed.map(i=>i.decrypted.name).join(', ')}`,
    () => runBatch('urls', changed.map(i=>i.id), opts));
}

async function advancedSearch() {
  const options = healthResult.issues.map(i => `<option value="${i.id}">${escHtml(i.label)}</option>`).join('');
  const values = await promptDialog(L('高级搜索','Advanced search'), `
    <label>${L('域名','Domain')}<input name="domain" autofocus></label>
    <label>${L('账号','Account')}<input name="account"></label>
    <label>${t('edit.label.folder')}<select name="folder"><option></option><option value="none">${t('item.no.folder')}</option>
      ${folderList.map(f=>`<option>${escHtml(f.name)}</option>`).join('')}</select></label>
    <label>${t('detail.type')}<select name="type"><option></option>${[1,2,3,4,5].map(i=>`<option value="${i}">${typeName(i)}</option>`).join('')}</select></label>
    <label>${t('nav.health')}<select name="health"><option></option>${options}</select></label>
    ${activity?.enabled ? `<label>${L('本机未使用天数（仅已知记录）','Days since use here (known dates only)')}<input type="number" min="1" name="unused"></label>` : ''}
    <label>${L('未修改天数','Days since last edit')}<input type="number" min="1" name="older"></label>`);
  if (!values) return;
  searchQuery = [...values].filter(([,v])=>v.trim()).map(([k,v])=>k+':"'+v.trim().replaceAll('"','')+'"').join(' ');
  $('#global-search').value = searchQuery;
  switchView('search');
}

async function categorize() {
  const groups = new Map();
  for (const item of allDecryptedCiphers) {
    if (item.type !== 1 || item.decrypted.error || item.decrypted.reprompt) continue;
    const url = site(item.decrypted.uris?.[0]);
    for (const key of [url?.hostname, item.decrypted.username]) {
      if (!key) continue;
      const label = (key === url?.hostname ? L('域名','Domain') : L('账号','Account')) + ' · ' + key;
      if (!groups.has(label)) groups.set(label, new Set());
      groups.get(label).add(item.id);
    }
  }
  const options = [...groups].filter(([,ids])=>ids.size>1).sort((a,b)=>b[1].size-a[1].size);
  if (!options.length) return showToast(t('review.no.matches'));
  const data = await promptDialog(L('按域名或账号归类','Group by domain or account'),
    `<select name="group" aria-label="${t('folder.move')}">${options.map(([name, ids],i)=>`<option value="${i}">${escHtml(name)} (${ids.size})</option>`).join('')}</select>`,t('folder.move'));
  if (data) showMoveFolderModal([...options[Number(data.get('group'))][1]]);
}

async function commands() {
  if ($('dialog[open]')) return;
  const actions = [
    [L('高级搜索','Advanced search'),advancedSearch],
    [L('密码生成器','Password generator'),() => passwordGenerator()],
    [L('按域名或账号归类','Group by domain or account'),categorize],
    [L('操作记录与重试','History and retry'),showHistory],
    [compact ? L('标准列表','Standard list') : L('紧凑表格','Compact table'), () => { compact = !compact; document.body.classList.toggle('compact',compact); switchView(currentView); }],
    ...(!isDemoMode ? [
      [L('加密备份','Encrypted backup'),()=>offerBackup(false)],
      [icons ? L('关闭站点图标','Disable site icons') : L('启用站点图标','Enable site icons'), async () => {
        if (!icons && !await promptDialog(L('启用站点图标','Enable site icons'),L('浏览器会直接访问站点并使用本地缓存。','Your browser will contact sites directly and cache icons locally.'),t('modal.confirm'),null,true)) return;
        icons = !icons;
        switchView(currentView);
      }],
      [L('锁定密码库','Lock vault'),()=>endSession(true)],
      [L('切换账号','Switch account'),()=>endSession()],
      [t('backup.review'),inspectBackup],
      ...(activity ? [[activity.enabled ? L('关闭并清除使用记录','Clear and disable activity') : L('记录本机使用时间','Track local use'), async () => {
        if (!await promptDialog(L('本机使用记录','Local activity'),
          activity.enabled ? L('清除此账号在当前浏览器的使用记录？','Clear this account’s activity in this browser?') :
          L('仅在本机加密记录复制登录信息和打开网址的时间。','Store encrypted timestamps in this browser when you copy login data or open a site.'),
          t('modal.confirm'),null,true)) return;
        try { await activity.toggle(); switchView(currentView); }
        catch { showToast(L('本地存储不可用','Local storage unavailable'),'error'); }
      }]] : []),
    ] : []),
    ...[...$$('.nav-item[data-view]')].map(btn=>[btn.querySelector('.nav-label')?.textContent || btn.dataset.view,()=>btn.click()]),
  ];
  await promptDialog(L('工具与导航','Tools and navigation'), `<input type="search" placeholder="Ctrl / ⌘ K" aria-label="${L('查找命令','Find command')}" autofocus>
    <div class="command-list">${actions.map(([title],i)=>`<button type="button" data-action="${i}">${escHtml(title)}</button>`).join('')}</div>`, t('modal.confirm'), (form, dialog) => {
    const input = form.querySelector('input');
    const buttons = [...form.querySelectorAll('[data-action]')];
    for (const button of buttons) button.onclick = () => { dialog.close(); actions[button.dataset.action][1](); };
    input.oninput = () => { for (const btn of buttons) btn.hidden = !btn.textContent.toLowerCase().includes(input.value.toLowerCase()); };
    form.onsubmit = e => { e.preventDefault(); buttons.find(btn=>!btn.hidden)?.click(); };
    form.onkeydown = e => {
      if (!['ArrowDown','ArrowUp'].includes(e.key)) return;
      e.preventDefault();
      const shown = buttons.filter(btn => !btn.hidden);
      const current = shown.indexOf(document.activeElement);
      if (!shown.length) return;
      const step = e.key === 'ArrowDown' ? 1 : -1;
      const next = current < 0 ? (step > 0 ? 0 : shown.length - 1) : (current + step + shown.length) % shown.length;
      shown[next].focus();
    };
  });
}

function resizer(container, property, min, max, sign) {
  const handle = document.createElement('button');
  handle.className = 'resize-handle';
  handle.setAttribute('aria-label', L('调整宽度','Resize panel'));
  const apply = width => document.documentElement.style.setProperty(property,Math.min(max,Math.max(min,width))+'px');
  handle.onpointerdown = event => {
    handle.setPointerCapture(event.pointerId);
    const start = container.offsetWidth;
    handle.onpointermove = e => apply(start + sign*(e.clientX-event.clientX));
    handle.onlostpointercapture = () => { handle.onpointermove = null; };
  };
  handle.onkeydown = event => {
    if (['ArrowLeft','ArrowRight'].includes(event.key)) {
      event.preventDefault();
      apply(container.offsetWidth + sign*(event.key==='ArrowLeft' ? -16 : 16));
    }
  };
  container.append(handle);
}

function setupTools() {
  $('#tools').onclick = commands;
  $('#batch-urls').onclick = editUrls;
  document.addEventListener('keydown', e => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
      e.preventDefault();
      commands();
    }
  });
  resizer($('#sidebar'),'--sidebar-w',190,380,1);
  resizer($('#detail-drawer'),'--drawer-w',380,860,-1);
}

function setupProfiles() {
  const select = $('#profiles');
  const storage = 'vault-profiles';
  let profiles = [];
  try {
    const saved = JSON.parse(localStorage.getItem(storage) || '[]');
    if (Array.isArray(saved)) profiles = saved.filter(p => typeof p?.email === 'string' && typeof p?.server === 'string');
  } catch { /* no saved profiles */ }
  const render = () => {
    select.replaceChildren(new Option(L('选择账号','Choose profile'), ''));
    profiles.forEach(({ server, email }, i) => select.add(new Option(`${email} · ${server || 'bitwarden.com'}`, String(i))));
    select.hidden = !profiles.length;
    $('#forget-profile').hidden = !profiles.length;
  };
  const persist = () => {
    try { localStorage.setItem(storage, JSON.stringify(profiles)); render(); }
    catch { showToast(L('无法保存配置','Profile storage unavailable'),'error'); }
  };
  render();
  select.onchange = () => {
    const p = profiles[select.value];
    if (!p) return;
    $('#client-secret').value = $('#client-id').value = $('#api-password').value = '';
    $('#api-email').value = p.email;
    setServerSelection(p.server);
  };
  $('#save-profile').onclick = () => {
    try {
      const server = getSelectedServerUrl(), email = $('#api-email').value.trim();
      if (!email || !$('#api-email').reportValidity()) return showToast(t('login.email.label'),'warning');
      profiles = [{server,email}, ...profiles.filter(p=>p.server!==server || p.email!==email)];
      persist();
      select.value = '0';
    } catch (error) { showToast(error.message,'error'); }
  };
  $('#forget-profile').onclick = () => {
    if (select.value === '') return;
    profiles.splice(Number(select.value),1);
    persist();
  };
  $('#diagnose').onclick = async event => {
    const button = event.currentTarget;
    button.disabled = true;
    try {
      const candidate = new BitwardenClient(getSelectedServerUrl());
      if (!crypto.subtle) throw new Error(L('需要 HTTPS 或 localhost','Use HTTPS or localhost'));
      const response = await fetch(candidate.apiUrl + '/config', { credentials:'omit', redirect:'error', signal:AbortSignal.timeout(8000) });
      if (!response.ok) throw new Error(`HTTP ${response.status} · ${L('检查地址、证书和代理白名单','Check URL, TLS and proxy allowlist')}`);
      const config = await response.json();
      if (!config || typeof config !== 'object') throw new Error('Invalid config');
      showToast(`${L('API 可达','API reachable')} · ${config.version || config.Version || 'OK'}`,'success');
    } catch (err) { showToast(err.message,'error'); }
    finally { button.disabled = false; }
  };
}
