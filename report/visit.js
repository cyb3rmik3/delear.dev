// Counts a visit without cookies. Sent: the page, and the site that linked here.
// Added only when config.json sets "stats".
if (location.hostname === SITE && !navigator.webdriver && !navigator.globalPrivacyControl) {
  let from = '';
  try { from = new URL(document.referrer).origin } catch {}
  const visit = new URLSearchParams({ p: location.pathname, t: document.title });
  if (from && from !== location.origin) visit.set('r', from);
  navigator.sendBeacon(`${STATS_URL}?${visit}`);
}
