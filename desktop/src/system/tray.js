'use strict';

const { Menu, Tray, nativeImage } = require('electron');

function createIcon() {
  const size = 32;
  const pixels = Buffer.alloc(size * size * 4);
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      const outer = Math.hypot(x - 15.5, y - 15.5);
      if (outer >= 15.5) continue;
      const moon = Math.hypot(x - 14, y - 16) <= 10 && Math.hypot(x - 19, y - 12) >= 9;
      const star = Math.abs(x - 22) + Math.abs(y - 9) <= 3;
      const p = (y * size + x) * 4;
      pixels[p] = moon || star ? 255 : 75 + y;
      pixels[p + 1] = moon || star ? 245 : 49 + y;
      pixels[p + 2] = moon || star ? 218 : 38 + y;
      pixels[p + 3] = Math.round(Math.min(1, 15.5 - outer) * 255);
    }
  }
  return nativeImage.createFromBitmap(pixels, { width: size, height: size, scaleFactor: 2 });
}

function createTray({ showWindow, toggleConnection, setMode, setTakeoverMode, quit, onError }) {
  const tray = new Tray(createIcon());
  const action = (handler) => () => Promise.resolve().then(handler).catch(onError);
  tray.setToolTip('Lunelle Route');
  tray.on('click', action(showWindow));

  function update({ connected = false, busy = false, mode, takeoverMode = 'system-proxy' } = {}) {
    tray.setContextMenu(Menu.buildFromTemplate([
      { label: '显示主窗口', click: action(showWindow) },
      { label: connected ? '断开' : '连接', enabled: !busy, click: action(toggleConnection) },
      {
        label: '接管模式', enabled: !busy, submenu: [
          ['system-proxy', '系统代理模式'], ['tun', '虚拟网卡模式 (TUN)'],
        ].map(([name, label]) => ({
          label, type: 'radio', checked: takeoverMode === name, click: action(() => setTakeoverMode?.(name)),
        })),
      },
      {
        label: '代理模式', enabled: !busy, submenu: [
          ['rule', '规则'], ['global', '全局'], ['direct', '直连'],
        ].map(([name, label]) => ({
          label, type: 'radio', checked: mode === name, click: action(() => setMode(name)),
        })),
      },
      { type: 'separator' },
      { label: '彻底退出', click: action(quit) },
    ]));
  }

  return { update, destroy: () => tray.destroy() };
}

module.exports = { createTray };
