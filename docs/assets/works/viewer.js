// Keep the original image links usable offline, in a new tab and with JavaScript off.
(() => {
  'use strict';
  const links = Array.from(document.querySelectorAll('main a[href*="/assets/"]'))
    .filter(a => /\.(?:png|jpe?g|webp)$/i.test(a.pathname));
  if (!links.length || !window.HTMLDialogElement?.prototype.showModal) return;
  const dialog = document.createElement('dialog');
  dialog.className = 'viewer';
  dialog.setAttribute('aria-label','软件截图预览');
  dialog.innerHTML = [
    '<div class="viewer-shell">',
    '<div class="viewer-bar"><span role="status" aria-live="polite"></span>',
    '<button type="button" data-zoom>原始大小</button>',
    '<a target="_blank" rel="noopener" class="original">打开原图</a>',
    '<button type="button" autofocus data-close aria-label="关闭预览"><svg width="23" height="23" viewBox="0 0 24 24" aria-hidden="true"><path d="M6 6l12 12M6 18 18 6"/></svg></button></div>',
    '<div class="viewer-stage" tabindex="0" role="region" aria-label="图片区域">',
    '<img alt=""><p hidden>图片未能加载，请尝试打开原图。</p></div>',
    '<div class="viewer-nav"><button type="button" data-prev aria-label="上一张截图"><svg width="21" height="21" viewBox="0 0 24 24" aria-hidden="true"><path d="m15 5-7 7 7 7"/></svg></button>',
    '<span></span><button type="button" data-next aria-label="下一张截图"><svg width="21" height="21" viewBox="0 0 24 24" aria-hidden="true"><path d="m9 5 7 7-7 7"/></svg></button></div>',
    '</div>'
  ].join('');
  document.body.append(dialog);
  const get = selector => dialog.querySelector(selector);
  const stage = get('.viewer-stage');
  const picture = get('img');
  const error = get('.viewer-stage p');
  const zoom = get('[data-zoom]');
  const current = get('.viewer-bar span');
  const count = get('.viewer-nav span');
  const linksInGroup = link => {
    const group = link.closest('[data-gallery],.devices');
    return group ? links.filter(a=>group.contains(a)) : [link];
  };
  let sequence, n, trigger;
  function setScale(large) {
    dialog.classList.toggle('original-size', large);
    zoom.setAttribute('aria-pressed', String(large));
    zoom.textContent = large ? '适应屏幕' : '原始大小';
    if (large) {
      stage.scrollLeft = Math.max(0,(stage.scrollWidth-stage.clientWidth)/2);
      stage.scrollTop = 0;
    }
  }
  function show(index) {
    n = (index + sequence.length) % sequence.length;
    const a = sequence[n];
    const title = a.querySelector('img')?.alt || a.textContent.trim();
    error.hidden = true;
    picture.hidden = false;
    picture.alt = title.replace(/[，。]?(点击查看原图|可放大查看|可点击查看原图)[。]?$/,'');
    picture.src = a.href;
    get('.original').href = a.href;
    current.textContent = picture.alt;
    count.textContent = (n+1) + ' / ' + sequence.length;
    get('.viewer-nav').hidden = sequence.length < 2;
    zoom.hidden = false;
    setScale(false);
  }
  picture.addEventListener('error', () => {
    if (!dialog.open) return;
    picture.hidden = zoom.hidden = true;
    error.hidden = false;
  });
  for (const link of links) {
    const label = link.getAttribute('aria-label');
    if (label) link.setAttribute('aria-label', label.replace('（新窗口）','').replace(/^新窗口/,''));
    link.setAttribute('aria-haspopup','dialog');
    link.addEventListener('click', event => {
      if (event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
      event.preventDefault();
      sequence = linksInGroup(link);
      trigger = link;
      show(sequence.indexOf(link));
      dialog.showModal();
    });
  }
  get('[data-next]').addEventListener('click', () => show(n+1));
  get('[data-prev]').addEventListener('click', () => show(n-1));
  get('[data-close]').addEventListener('click', () => dialog.close());
  const toggle = () => setScale(!dialog.classList.contains('original-size'));
  zoom.addEventListener('click', toggle);
  picture.addEventListener('click', toggle);
  let touch, swiped = false;
  stage.addEventListener('pointerdown', event => {
    swiped = false;
    touch = event.isPrimary && event.pointerType === 'touch' && sequence.length > 1 &&
      !dialog.classList.contains('original-size') ? event : null;
  });
  stage.addEventListener('pointercancel', () => { touch = null; });
  stage.addEventListener('pointerup', event => {
    if (!touch || touch.pointerId !== event.pointerId) return;
    const dx = event.clientX - touch.clientX;
    const dy = event.clientY - touch.clientY;
    touch = null;
    if (Math.abs(dx) < 52 || Math.abs(dx) < Math.abs(dy) * 1.5) return;
    swiped = true;
    show(n + (dx < 0 ? 1 : -1));
  });
  stage.addEventListener('click', event => {
    if (swiped) { event.stopImmediatePropagation(); swiped = false; }
  },true);
  dialog.addEventListener('keydown', event => {
    if (dialog.classList.contains('original-size') || sequence.length < 2) return;
    if (!['ArrowLeft', 'ArrowRight'].includes(event.key)) return;
    event.preventDefault();
    show(n + (event.key === 'ArrowRight' ? 1 : -1));
  });
  dialog.addEventListener('click', event => {
    if (event.target === dialog || event.target === stage) dialog.close();
  });
  dialog.addEventListener('close', () => {
    if (trigger?.isConnected) trigger.focus({preventScroll:true});
    picture.removeAttribute('src');
  });
})();
