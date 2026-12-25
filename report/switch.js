// The light and dark button, on every page.
document.documentElement.classList.add('js');
// Light or dark. Only a choice that differs from the device setting is saved, in this browser alone.
const theme = document.getElementById('theme'), deviceDark = matchMedia('(prefers-color-scheme: dark)');
const isDark = () => (document.documentElement.dataset.theme || (deviceDark.matches ? 'dark' : 'light')) === 'dark';
const labelTheme = () => {
  theme.textContent = isDark() ? '\u2600\uFE0E Light' : '\u263E\uFE0E Dark';
  theme.setAttribute('aria-label', `Switch to ${isDark() ? 'light' : 'dark'} mode`);
};
theme.addEventListener('click', () => {
  const next = isDark() ? 'light' : 'dark', save = (next === 'dark') !== deviceDark.matches;
  if (save) document.documentElement.dataset.theme = next;
  else delete document.documentElement.dataset.theme;
  try { save ? localStorage.setItem('theme', next) : localStorage.removeItem('theme') } catch {}
  labelTheme();
});
deviceDark.addEventListener('change', labelTheme);
labelTheme();
