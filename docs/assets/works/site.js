(() => {
  const root = document.documentElement;
  // Links shared before the catalogue existed used fragments at the site root.
  const legacy = new Set(['#download', '#features', '#platforms', '#quickstart', '#tab-pc', '#tab-android']);
  function redirectOldLink() {
    if (document.documentElement.hasAttribute('data-homepage') && legacy.has(location.hash)) {
      location.replace('lunelle-route/index.html' + location.search + location.hash);
      return true;
    }
    return false;
  }
  if (redirectOldLink()) return;
  window.addEventListener('hashchange', redirectOldLink);

  const themeKey = 'lunelle-site-theme';
  const system = matchMedia('(prefers-color-scheme: dark)');
  let override;
  try { override = localStorage.getItem(themeKey); } catch {}
  function applyTheme() {
    const dark = override ? override === 'dark' : system.matches;
    root.dataset.theme = dark ? 'dark' : 'light';
    const button = document.querySelector('.theme');
    if (button) button.setAttribute('aria-label', dark ? '切换浅色模式' : '切换深色模式');
    document.querySelector('meta[name="theme-color"]').content = dark ? '#0b1424' : '#ffffff';
  }
  applyTheme();
  system.addEventListener('change', applyTheme);
  window.addEventListener('pageshow', () => {
    try { override = localStorage.getItem(themeKey); } catch {}
    applyTheme();
  });

  document.addEventListener('DOMContentLoaded', () => {
    const header = document.querySelector('.site-head');
    const theme = header.querySelector('.theme');
    const menu = header.querySelector('.menu');
    theme.hidden = menu.hidden = false;
    applyTheme();
    theme.addEventListener('click', () => {
      override = root.dataset.theme === 'dark' ? 'light' : 'dark';
      try { localStorage.setItem(themeKey, override); } catch {}
      applyTheme();
    });

    function toggle(open) {
      header.classList.toggle('open', open);
      menu.setAttribute('aria-expanded', String(open));
    }
    menu.addEventListener('click', () => {
      toggle(!header.classList.contains('open'));
      if (header.classList.contains('open')) header.querySelector('nav a').focus({preventScroll:true});
    });
    document.addEventListener('click', event => {
      if (!header.contains(event.target) || event.target.closest('a')) toggle(false);
    });
    header.addEventListener('focusout', event => {
      if (!header.contains(event.relatedTarget)) toggle(false);
    });
    window.addEventListener('keydown', event => {
      if (event.key === 'Escape' && header.classList.contains('open')) {
        menu.focus();
        toggle(false);
      }
    });

    if (root.hasAttribute('data-homepage')) {
      const filters = document.querySelector('.filters');
      const cards = [...document.querySelectorAll('[data-os]')];
      const result = document.querySelector('#result');
      filters.hidden = false;
      filters.addEventListener('click', event => {
        const target = event.target.closest('button');
        if (!target) return;
        const platform = target.dataset.filter;
        for (const btn of filters.querySelectorAll('button')) {
          btn.setAttribute('aria-pressed', String(btn === target));
        }
        const visible = [];
        for (const card of cards) {
          card.hidden = platform !== 'all' && !card.dataset.os.split(' ').includes(platform);
          if (!card.hidden) visible.push(card.querySelector('h3').textContent);
        }
        result.textContent = visible.length + ' 款软件，' + visible.join('、');
      });

      const sections = [...header.querySelectorAll('nav a')];
      let active;
      function highlight() {
        const bottom = window.scrollY + innerHeight >= root.scrollHeight - 3;
        const catalogue = document.querySelector('#software').getBoundingClientRect();
        const updates = document.querySelector('#updates').getBoundingClientRect();
        const index = window.scrollY < 24 ? 0 :
          updates.top < innerHeight * .35 || (bottom && (location.hash === '#updates' || catalogue.top < 0)) ? 2 :
          catalogue.top < innerHeight * .45 || bottom ? 1 : 0;
        if (index === active) return;
        active = index;
        for (const [i, link] of sections.entries()) {
          if (i === index) link.setAttribute('aria-current', 'location');
          else link.removeAttribute('aria-current');
        }
      }
      window.addEventListener('scroll', highlight, {passive:true});
      window.addEventListener('hashchange', highlight);
      window.addEventListener('resize', highlight);
      highlight();
    }

    const copy = document.querySelector('.copy');
    if (!copy) return;
    copy.hidden = false;
    copy.addEventListener('click', async () => {
      const hash = document.querySelector('#digest');
      const status = document.querySelector('#copy-status');
      try {
        await navigator.clipboard.writeText(hash.textContent);
        status.textContent = '校验值已复制';
      } catch {
        const selection = window.getSelection();
        selection.selectAllChildren(hash);
        status.textContent = '已选中校验值，请手动复制';
      }
    });
  });
})();
