'use strict';

function setAutoLaunch(options) {
  try {
    const { enabled, app, execPath = process.execPath, appPath } = options ?? {};
    const openAtLogin = Boolean(enabled);
    const portable = process.env.PORTABLE_EXECUTABLE_FILE;
    const args = ['--minimized'];
    if (!portable && appPath && (process.defaultApp || app.isPackaged === false)) args.unshift(appPath);
    app.setLoginItemSettings({ openAtLogin, path: portable || execPath, args });
    return { ok: true, enabled: openAtLogin };
  } catch {
    return { ok: false, enabled: false };
  }
}

function createResumeMonitor({ powerMonitor, isRunning, checkHealth, onReconnect, cooldownMs = 8000 }) {
  const events = ['resume', 'unlock-screen'];
  let disposed = false;
  let timer = null;
  let busy = false;
  let lastReconnect = -Infinity;

  async function recoverIfNeeded() {
    timer = null;
    if (disposed) return;
    busy = true;
    try {
      if (!isRunning()) return;
      let healthy = false;
      try {
        healthy = await checkHealth();
      } catch {
        // A failed request also indicates that the tunnel needs checking.
      }
      if (healthy || disposed || !isRunning() || Date.now() - lastReconnect < cooldownMs) return;
      lastReconnect = Date.now();
      await onReconnect();
    } catch {
      // Recovery is best effort. A later power event can retry it.
    } finally {
      busy = false;
    }
  }

  function schedule() {
    if (!disposed && timer === null && !busy) timer = setTimeout(recoverIfNeeded, 1500);
  }

  for (const event of events) powerMonitor.on(event, schedule);
  return {
    dispose() {
      if (disposed) return;
      disposed = true;
      clearTimeout(timer);
      for (const event of events) powerMonitor.removeListener(event, schedule);
    },
  };
}

module.exports = { setAutoLaunch, createResumeMonitor };
