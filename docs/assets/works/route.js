(() => {
  'use strict';
  const hint = document.getElementById('osHint');
  const android = /Android/i.test(navigator.userAgent);
  if (android) {
    document.getElementById('ctaWin').classList.replace('primary','secondary');
    document.getElementById('ctaAndroid').classList.replace('secondary','primary');
    hint.textContent = 'Android 手机通常选 arm64，拿不准可选通用版。';
  } else if (/Windows/i.test(navigator.userAgent)) {
    hint.textContent = 'Windows 便携版适用于 x64 电脑，下载后可以直接运行。';
  }

  const tabs = document.querySelector('.tabs');
  const choices = [...tabs.querySelectorAll('[role="tab"]')];
  const panels = choices.map(b => document.getElementById(b.getAttribute('aria-controls')));
  function select(index, updateAddress = false) {
    choices.forEach((button,n) => {
      button.classList.toggle('active', n === index);
      button.setAttribute('aria-selected', String(n === index));
      button.tabIndex = n === index ? 0 : -1;
      panels[n].hidden = n !== index;
    });
    if (updateAddress) {
      try { history.replaceState(history.state, '', '#' + panels[index].id); } catch {}
    }
  }
  choices.forEach((button, index) => {
    button.addEventListener('click', () => select(index, true));
    button.addEventListener('keydown', event => {
      if (!['ArrowLeft','ArrowRight','Home','End'].includes(event.key)) return;
      event.preventDefault();
      const next = event.key === 'Home' ? 0 : event.key === 'End' ? choices.length - 1 :
        (index + (event.key === 'ArrowRight' ? 1 : -1) + choices.length) % choices.length;
      choices[next].focus();
      select(next, true);
    });
  });
  const followLink = () => {
    const index = panels.findIndex(panel => '#' + panel.id === location.hash);
    if (index < 0) return;
    select(index);
    document.getElementById('quickstart').scrollIntoView({behavior:'instant'});
  };
  tabs.hidden = false;
  select(android ? 1 : 0);
  followLink();
  window.addEventListener('hashchange', followLink);

  const toast = document.getElementById('toast');
  let timer;
  function notify(message) {
    clearTimeout(timer);
    toast.textContent = message;
    toast.classList.add('show');
    timer = setTimeout(() => { toast.classList.remove('show'); }, 2600);
  }
  for (const button of document.querySelectorAll('[data-copy]')) {
    button.hidden = false;
    button.addEventListener('click', async () => {
      const value = button.dataset.copy;
      try {
        await navigator.clipboard.writeText(value);
        notify('已复制到剪贴板');
      } catch {
        let fallback = button.parentElement.querySelector('.copy-fallback');
        if (!fallback) {
          fallback = document.createElement('textarea');
          fallback.className = 'copy-fallback';
          fallback.readOnly = true;
          fallback.setAttribute('aria-label', '手动复制内容');
          button.parentElement.after(fallback);
          fallback.addEventListener('blur', () => fallback.remove());
        }
        fallback.value = value;
        fallback.focus();
        fallback.select();
        notify('已选中内容，请手动复制');
      }
    });
  }
})();
