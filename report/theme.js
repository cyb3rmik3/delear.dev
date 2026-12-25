
// Runs in the head, before anything is drawn. Without a saved choice, the page follows the device.
try {
  const saved = localStorage.getItem('theme');
  if (saved === 'light' || saved === 'dark') document.documentElement.dataset.theme = saved;
} catch {}
