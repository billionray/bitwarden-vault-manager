/**
 * Theme — Light/Dark mode module
 * Auto-detects OS preference, persists user choice
 */

let currentTheme = 'dark';
let hasPreference = false;

export function getTheme() {
  return currentTheme;
}

export function setTheme(mode) {
  if (mode !== 'light' && mode !== 'dark') return;
  currentTheme = mode;
  hasPreference = true;
  try { localStorage.setItem('bw-theme', mode); } catch { /* Optional preference */ }
  document.documentElement.setAttribute('data-theme', mode);
  window.dispatchEvent(new CustomEvent('themeChanged', { detail: { theme: mode } }));
}

export function toggleTheme() {
  setTheme(currentTheme === 'dark' ? 'light' : 'dark');
}

export function initTheme() {
  let saved;
  try { saved = localStorage.getItem('bw-theme'); } catch { /* Optional preference */ }
  if (saved && (saved === 'light' || saved === 'dark')) {
    currentTheme = saved;
    hasPreference = true;
  } else {
    currentTheme = window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
  }
  document.documentElement.setAttribute('data-theme', currentTheme);

  // Listen for OS theme changes (only if user hasn't manually set a preference)
  window.matchMedia('(prefers-color-scheme: light)').addEventListener('change', (e) => {
    if (!hasPreference) {
      currentTheme = e.matches ? 'light' : 'dark';
      document.documentElement.setAttribute('data-theme', currentTheme);
      window.dispatchEvent(new CustomEvent('themeChanged', { detail: { theme: currentTheme } }));
    }
  });
}
