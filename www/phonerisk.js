// BlackSwan remote-control trojan pattern for Android apps. Pure function: used by the phone check-up (app.js) and the tests.
//
// Based on ESET's TZRat analysis (The Hacker News, 2 Dec 2026): a sideloaded app abuses Accessibility to read the screen and the
// lock-screen code, grants itself device-administrator rights, draws fake update / black screens over other apps, and turns on
// (wireless) USB debugging so it keeps control over ADB port 5555. Overlay banking trojans and stalkerware share the same shape.
// Any one of these alone is common in legitimate apps; the combination on an app installed from a file is not.

/**
 * @param {object} a    app: { accessibility, deviceAdmin, permissions[], system }
 * @param {boolean} side installed from a file rather than an app store
 * @param {object} sec  phone security reading: { usbDebugging, adbWifi }
 * @returns {{ level: number, why: string[] }} level 3 = remote-control trojan pattern, 0 = nothing extra
 */
export function remoteControlRisk(a, side, sec = {}) {
  if (!a || a.system || !side || !a.accessibility) return { level: 0, why: [] };
  const overlay = (a.permissions || []).includes('SYSTEM_ALERT_WINDOW');
  const admin = !!a.deviceAdmin;
  const debug = !!(sec && (sec.usbDebugging || sec.adbWifi));
  if (!admin && !overlay && !debug) return { level: 0, why: [] };
  const parts = ['installed from a file', 'controls the screen (accessibility)'];
  if (admin) parts.push('is a device administrator, which blocks uninstalling');
  if (overlay) parts.push('can draw fake screens over other apps');
  if (debug) parts.push('USB or wireless debugging is on, which lets it keep remote control');
  return {
    level: 3,
    why: [`remote-control trojan pattern (like TZRat): ${parts.join(', ')}. If you didn’t knowingly install it, turn on Airplane mode, remove its Accessibility and device-admin rights, uninstall it (or factory-reset if it fights back) and change your passwords from another device`],
  };
}
