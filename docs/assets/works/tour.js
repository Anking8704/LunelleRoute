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
})();
