(() => {
  for (const group of document.querySelectorAll('[data-gallery]')) {
    const controls = group.querySelector('.shot-buttons');
    const buttons = [...controls.querySelectorAll('button')];
    const views = buttons.map(button => document.getElementById(button.getAttribute('aria-controls')));
    if (views.some(view => !view || !group.contains(view))) continue;
    function select(index) {
      buttons.forEach((button, n) => {
        button.setAttribute('aria-pressed', String(n === index));
        views[n].hidden = n !== index;
      });
    }
    buttons.forEach((button, index) => {
      button.addEventListener('click', () => select(index));
      button.addEventListener('keydown', event => {
        if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return;
        event.preventDefault();
        const next = event.key === 'Home' ? 0 : event.key === 'End' ? buttons.length - 1 :
          (index + (event.key === 'ArrowRight' ? 1 : -1) + buttons.length) % buttons.length;
        select(next);
        buttons[next].focus();
      });
    });
    controls.hidden = false;
  }
  for (const sample of document.querySelectorAll('.sample')) {
    const button = sample.querySelector('button');
    const text = sample.querySelector('p');
    const status = sample.querySelector('[role=status]');
    button.hidden = false;
    button.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(text.textContent.trim());
        status.textContent = '已复制';
      } catch {
        window.getSelection()?.selectAllChildren(text);
        status.textContent = '请手动复制选中的文字';
      }
    });
  }
  const contents = document.querySelector('.doc-nav');
  if (!contents) return;
  const links = [...contents.querySelectorAll('a[href^="#"]')];
  const sections = links.map(link => document.getElementById(link.hash.slice(1)));
  for (const section of sections) {
    const jump = document.createElement('a');
    jump.className = 'jump-index';
    jump.href = '#contents';
    jump.textContent = '返回目录 ↑';
    section.append(jump);
  }
  const header = document.querySelector('.site-head');
  let active = -1, scheduled = false;
  function highlight() {
    scheduled = false;
    const top = header.offsetHeight + 54;
    let next = 0;
    sections.forEach((section, index) => {
      if (section.getBoundingClientRect().top <= top) next = index;
    });
    if (window.scrollY + innerHeight >= document.documentElement.scrollHeight - 2) next = sections.length - 1;
    if (active !== next) {
      links[active]?.removeAttribute('aria-current');
      links[next]?.setAttribute('aria-current', 'location');
      active = next;
    }
  }
  function onChange() {
    if (!scheduled) {
      scheduled = true;
      requestAnimationFrame(highlight);
    }
  }
  window.addEventListener('scroll', onChange, {passive:true});
  window.addEventListener('resize', onChange);
  window.addEventListener('pageshow', onChange);
  contents.addEventListener('click', event => {
    if (event.target.matches('a[href^="#"]')) requestAnimationFrame(onChange);
  });
  highlight();
})();
