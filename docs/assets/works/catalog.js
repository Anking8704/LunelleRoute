(() => {
  'use strict';
  const filters = document.querySelector('.filters');
  const buttons = [...filters.querySelectorAll('button')];
  const cards = [...document.querySelectorAll('.software[data-os]')];
  const result = document.querySelector('#result');
  const supported = ['windows','android'];
  const label = {windows:'Windows',android:'Android',all:'全部平台'};

  // Do not duplicate installer URLs. A package leads to the verified section on its product page.
  function select(platform, announce = false) {
    const all = platform === 'all';
    let count = 0;
    for (const button of buttons) {
      button.setAttribute('aria-pressed', String(button.dataset.filter === platform));
    }
    for (const card of cards) {
      card.hidden = !all && !card.dataset.os.split(' ').includes(platform);
      if (card.hidden) continue;
      count++;
      card.toggleAttribute('data-platform', !all);
      let destination = 'download';
      for (const entry of card.querySelectorAll('[data-package]')) {
        entry.hidden = !all && entry.dataset.package !== platform;
        entry.querySelector('.version').hidden = all;
        if (!entry.hidden && !all) destination = entry.dataset.hash;
      }
      const link = card.querySelector('.card-action');
      link.hash = destination;
      const name = card.querySelector('h3').textContent;
      link.setAttribute('aria-label', '前往 ' + name + (all ? '' : ' ' + label[platform] + ' 版') + ' 下载');
    }
    if (announce) result.textContent = '正在显示' + label[platform] + '的 ' + count + ' 款软件' + (all ? '' : '，已更新版本、大小和下载位置');
  }
  function restore() {
    const fromLink = new URLSearchParams(location.search).get('platform');
    select(supported.includes(fromLink) ? fromLink : 'all');
  }
  filters.hidden = false;
  filters.addEventListener('click', event => {
    const button = event.target.closest('[data-filter]');
    if (!button || button.getAttribute('aria-pressed') === 'true') return;
    const platform = button.dataset.filter;
    select(platform, true);
    const url = new URL(location.href);
    if (supported.includes(platform)) url.searchParams.set('platform',platform);
    else url.searchParams.delete('platform');
    // Some file: contexts restrict the History API. Switching remains usable there.
    try { history.replaceState(history.state, '', url.href); } catch {}
  });
  filters.addEventListener('keydown', event => {
    if (!['Home','End','ArrowLeft','ArrowRight'].includes(event.key)) return;
    event.preventDefault();
    const index = buttons.indexOf(event.target);
    const next = event.key === 'Home' ? 0 : event.key === 'End' ? buttons.length - 1 :
      (index + (event.key === 'ArrowLeft' ? -1 : 1) + buttons.length) % buttons.length;
    buttons[next].focus({preventScroll:true});
    buttons[next].click();
  });
  restore();
  window.addEventListener('popstate', restore);
  window.addEventListener('pageshow', event => { if (event.persisted) restore(); });

  const archive = document.querySelector('.archive');
  for (const name of ['click','focusin']) {
    document.addEventListener(name, event => {
      if (!archive.contains(event.target) || (name === 'click' && event.target.closest('a'))) archive.open = false;
    });
  }
  archive.addEventListener('keydown', event => {
    if (event.key === 'Escape' && archive.open) {
      event.preventDefault();
      archive.open = false;
      archive.querySelector('summary').focus({preventScroll:true});
    }
  });

  const header = document.querySelector('.site-head');
  const nav = [...header.querySelectorAll('#navigation > a')];
  const catalog = document.getElementById('software');
  const updates = document.getElementById('updates');
  let active = -1, frame;
  function highlight() {
    frame = 0;
    const top = window.scrollY;
    const bottom = top + innerHeight >= document.documentElement.scrollHeight - 3;
    const atLog = updates.getBoundingClientRect().top < innerHeight * .36;
    const atSoftware = catalog.getBoundingClientRect().top < innerHeight * .45;
    const pinnedToCatalog = location.hash === '#software' && catalog.getBoundingClientRect().top >= header.offsetHeight-3;
    const index = top < 12 ? 0 : atLog || (bottom && !pinnedToCatalog) ? 2 :
      atSoftware || bottom ? 1 : 0;
    header.classList.toggle('scrolled', top > 12);
    if (active === index) return;
    active = index;
    nav.forEach((link, n) => {
      if (n === index) link.setAttribute('aria-current', 'location');
      else link.removeAttribute('aria-current');
    });
  }
  const schedule = () => { if (!frame) frame = requestAnimationFrame(highlight); };
  for (const event of ['scroll','hashchange','resize','pageshow']) window.addEventListener(event, schedule, {passive:true});
  highlight();
})();
