(() => {
  'use strict';
  const contents = document.getElementById('contents');
  const field = document.getElementById('guide-search');
  const status = contents.querySelector('.search-note');
  const mobile = document.querySelector('.mobile-contents');
  const button = mobile.querySelector('button');
  const menu = matchMedia('(max-width:760px)');
  const links = [...contents.querySelectorAll('a[href^="#"]')];
  const chapters = links.map(link=>document.getElementById(link.hash.slice(1)));
  const searchable = chapters.map(chapter => [...chapter.querySelectorAll('h2,h3,p,li,dt,dd,summary')]);
  const download = contents.querySelector('.doc-download');
  const hits = new Map();
  const normalize = string => string.normalize('NFKC').toLowerCase().replace(/\s+/g,'');
  let active = -1;
  let frame = 0;

  function setOpen(open, focus = false) {
    button.setAttribute('aria-expanded', String(open));
    contents.hidden = menu.matches && !open;
    if (focus) (open ? field : button).focus({preventScroll:true});
  }
  function layout() {
    const wasFocused = contents.contains(document.activeElement);
    mobile.hidden = !menu.matches;
    if (menu.matches) mobile.append(contents);
    else mobile.after(contents);
    setOpen(false, menu.matches && wasFocused);
    highlight();
  }
  function search() {
    const term = normalize(field.value);
    hits.clear();
    const results = links.map((link,index) => {
      const title = !term || normalize(link.textContent).includes(term);
      const target = title ? chapters[index] : searchable[index].find(el => normalize(el.textContent).includes(term));
      const rank = title ? 0 : target?.matches('h2,h3,summary') ? 1 : 2;
      return {link,target,rank};
    });
    // Searching for a chapter title should take precedence over a passing mention elsewhere.
    results.sort((a,b) => a.rank - b.rank);
    results.forEach(({link,target}) => {
      contents.insertBefore(link,download);
      if (target) hits.set(link,target);
      link.hidden = !target;
    });
    contents.scrollTop = 0;
    status.textContent = !term ? '' : hits.size ? '找到 ' + hits.size + ' 个章节' : '没有匹配的章节，试试其他关键词。';
  }
  function clear() { field.value=''; search(); }
  function openChapter(link,event) {
    if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
    const target = hits.get(link);
    if (!target) return;
    if (menu.matches) setOpen(false);
    const section = chapters[links.indexOf(link)];
    if (target === section) {
      section.setAttribute('tabindex','-1');
      section.focus({preventScroll:true});
      return;
    }
    event.preventDefault();
    const panel = target.closest('details');
    if (panel) panel.open = true;
    const node = panel?.querySelector('summary') || target;
    if (!node.hasAttribute('tabindex') && node.tagName !== 'SUMMARY') node.tabIndex = -1;
    if (location.hash !== link.hash) {
      try { history.pushState(null,'',link.hash); }
      catch { location.hash = link.hash; }
    }
    node.scrollIntoView({block:'start'});
    node.focus({preventScroll:true});
  }
  function highlight() {
    frame = 0;
    const top = document.querySelector('.site-head').offsetHeight + mobile.offsetHeight + 52;
    let next = 0;
    chapters.forEach((section, index) => {
      if (section.getBoundingClientRect().top <= top) next=index;
    });
    if (scrollY+innerHeight >= document.documentElement.scrollHeight-2) next = chapters.length - 1;
    if (active === next) return;
    links[active]?.removeAttribute('aria-current');
    links[next].setAttribute('aria-current','location');
    button.querySelector('span').textContent = links[next].textContent;
    active = next;
  }
  const update = () => { if (!frame) frame=requestAnimationFrame(highlight); };
  field.closest('.doc-search').hidden = false;
  field.addEventListener('input',search);
  field.addEventListener('keydown', event => {
    if (event.isComposing || !['Enter','ArrowDown'].includes(event.key)) return;
    event.preventDefault();
    const first = hits.keys().next().value;
    if (event.key === 'Enter') first?.click();
    else first?.focus();
  });
  button.addEventListener('click', () => setOpen(contents.hidden));
  for (const link of links) link.addEventListener('click', event=>openChapter(link,event));
  document.addEventListener('keydown',event=>{
    if (event.key !== 'Escape' || event.defaultPrevented) return;
    if (contents.contains(event.target) && field.value) {
      event.preventDefault();
      clear(); field.focus();
    } else if (menu.matches && !contents.hidden) {
      event.preventDefault();
      setOpen(false,true);
    }
  });
  for (const name of ['click','focusin']) {
    document.addEventListener(name, event => {
      if (menu.matches && !contents.hidden && !mobile.contains(event.target)) setOpen(false);
    });
  }
  menu.addEventListener('change',layout);
  window.addEventListener('scroll',update,{passive:true});
  window.addEventListener('resize',update);
  window.addEventListener('pageshow',()=>{search();update()});
  search();
  layout();
})();
