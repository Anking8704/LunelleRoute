(() => {
  'use strict';
  const root = document.documentElement;
  const homepage = root.hasAttribute('data-homepage');

  // URLs shared before the catalogue was introduced must keep their query and fragment.
  if (homepage) {
    const legacy = new Set(['#download','#features','#platforms','#quickstart','#tab-pc','#tab-android']);
    const redirect = () => {
      if (!legacy.has(location.hash)) return false;
      location.replace('lunelle-route/index.html' + location.search + location.hash);
      return true;
    };
    if (redirect()) return;
    window.addEventListener('hashchange', redirect);
  }

  // Resolve before the first paint. Storage may be disabled, including on file: URLs.
  const key = 'lunelle-site-theme';
  const system = window.matchMedia('(prefers-color-scheme: dark)');
  let selected;
  function loadPreference() {
    try {
      const stored = localStorage.getItem(key);
      selected = ['dark','light'].includes(stored) ? stored : null;
    } catch { /* this page can still switch themes */ }
  }
  function applyTheme() {
    const dark = selected ? selected === 'dark' : system.matches;
    root.dataset.theme = dark ? 'dark' : 'light';
    const label = dark ? '切换浅色模式' : '切换深色模式';
    const button = document.querySelector('.theme');
    if (button) {
      button.setAttribute('aria-label', label);
      button.title = label;
    }
    const tint = document.querySelector('meta[name="theme-color"]');
    if (tint) tint.content = dark ? '#091422' : '#ffffff';
  }
  loadPreference();
  applyTheme();
  system.addEventListener?.('change', applyTheme);
  window.addEventListener('pageshow', event => {
    if (event.persisted) { loadPreference(); applyTheme(); }
  });
  window.addEventListener('storage', event => {
    if (event.key === null || event.key === key) { loadPreference(); applyTheme(); }
  });

  document.addEventListener('DOMContentLoaded', () => {
    const header = document.querySelector('.site-head');
    if (!header) return;
    const theme = header.querySelector('.theme');
    const menu = header.querySelector('.menu');
    const nav = header.querySelector('#navigation');
    const guides = header.querySelector('.guide-menu');
    theme.hidden = menu.hidden = false;
    applyTheme();
    theme.addEventListener('click', () => {
      selected = root.dataset.theme === 'dark' ? 'light' : 'dark';
      try { localStorage.setItem(key, selected); } catch { /* private browsing */ }
      applyTheme();
    });

    function toggleMenu(open) {
      if (!open) guides.open = false;
      header.classList.toggle('open', open);
      menu.setAttribute('aria-expanded', String(open));
      menu.setAttribute('aria-label', open ? '关闭导航菜单' : '打开导航菜单');
      if (open) nav.querySelector('a').focus({preventScroll:true});
    }
    menu.addEventListener('click', () => toggleMenu(!header.classList.contains('open')));
    document.addEventListener('click', event => {
      if (!guides.contains(event.target)) guides.open = false;
      if (!header.contains(event.target) || event.target.closest('a')) toggleMenu(false);
    });
    document.addEventListener('focusin', event => {
      if (!guides.contains(event.target)) guides.open = false;
      if (!header.contains(event.target)) toggleMenu(false);
    });
    window.addEventListener('keydown', event => {
      if (event.key !== 'Escape' || event.defaultPrevented) return;
      if (guides.open) {
        guides.open = false;
        guides.querySelector('summary').focus({preventScroll:true});
      } else if (header.classList.contains('open')) {
        toggleMenu(false);
        menu.focus({preventScroll:true});
      }
    });
    const narrow = matchMedia('(max-width:760px)');
    narrow.addEventListener?.('change', () => toggleMenu(false));
    window.addEventListener('pagehide', () => toggleMenu(false));
  });
})();
