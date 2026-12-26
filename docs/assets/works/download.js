// Only the visitor's explicit choice starts a request to the third-party relay.
// Keep every ordinary href pointed at GitHub, including when JS is unavailable.
(() => {
  const relay = 'https://hk.gh-proxy.org/';
  const switcher = document.querySelector('[data-dl-source="cn"]');
  const route = document.querySelector('.dl-source-bar');
  const canRelay = window.NiefeiSHA && window.TransformStream && window.AbortController &&
    window.fetch && window.Response && 'body' in Response.prototype;

  const files = new Map();
  function register(link, hash) {
    const bytes = Number(link.dataset.bytes);
    const url = new URL(link.href);
    const name = url.pathname.split('/').pop();
    if (url.origin !== 'https://github.com' || url.username || url.password || url.search || url.hash ||
        (link.download && link.download !== name) ||
        !/^\/Anking8704\/(?:LumiCode|LunelleRoute)\/releases\/download\/v[\d.]+\/[\w.-]+\.(?:exe|apk)$/.test(url.pathname) ||
        !Number.isSafeInteger(bytes) || bytes <= 0 || !/^[a-f0-9]{64}$/.test(hash)) return;
    files.set(link.href, { name, hash, bytes });
    return true;
  }

  // Copying a published digest also works offline and without streaming support.
  for (const link of document.querySelectorAll('a[data-installer]')) {
    const group = document.getElementById(link.dataset.info);
    const digest = document.getElementById(link.dataset.digest);
    if (!digest || !group?.contains(digest)) continue;
    const hash = digest.textContent.trim();
    if (!/^[a-f0-9]{64}$/.test(hash)) continue;
    const copy = group.querySelector('.copy-digest');
    const status = group.querySelector('[role="status"]');
    copy.hidden = false;
    let clearStatus;
    copy.addEventListener('click', async () => {
      clearTimeout(clearStatus);
      try {
        await navigator.clipboard.writeText(hash);
        status.textContent = '校验值已复制';
        clearStatus = setTimeout(() => { status.textContent = ''; }, 2500);
      } catch {
        window.getSelection()?.selectAllChildren(digest);
        status.textContent = '已选中校验值，请手动复制';
      }
    });

    const backup = group.querySelector('[data-backup]');
    if (canRelay && backup && register(link, hash)) {
      backup.hidden = false;
      document.querySelector('[data-alt]').hidden = false;
      document.querySelector('[data-relay-note]').hidden = false;
      backup.addEventListener('click', () => download(link, backup));
    }
  }
  if (!canRelay) return;
  document.querySelectorAll('[data-asset][data-bytes]').forEach(link => {
    const card = link.closest('.dl-card, .dl-mini');
    register(link, card.querySelector('[data-copy]').dataset.copy);
  });

  let current;
  let previous;
  let saveUrl;
  const box = document.createElement('aside');
  box.className = 'transfer';
  box.hidden = true;
  box.setAttribute('aria-label', '备用下载');
  box.innerHTML = '<div class="transfer-body"><strong role="status"></strong><span></span>' +
    '<progress aria-label="下载进度"></progress></div><a hidden>保存安装包</a><button type="button">取消</button>';
  document.body.append(box);
  const msg = box.querySelector('strong');
  const info = box.querySelector('span');
  const progress = box.querySelector('progress');
  const button = box.querySelector('button');
  const save = box.querySelector('a');

  function resetSave() {
    if (saveUrl) URL.revokeObjectURL(saveUrl);
    saveUrl = null;
    save.hidden = true;
    save.removeAttribute('href');
  }
  button.addEventListener('click', () => {
    if (current) current.abort();
    else {
      resetSave();
      box.hidden = true;
      previous?.focus({ preventScroll: true });
    }
  });
  window.addEventListener('pagehide', () => {
    current?.abort();
    resetSave();
    box.hidden = true;
  });

  async function download(link, trigger) {
    const file = files.get(link.href);
    if (!file) return;
    if (current) {
      button.focus({ preventScroll: true });
      return;
    }
    resetSave();
    previous = trigger;
    const controller = current = new AbortController();
    const hash = NiefeiSHA.sha256.create();
    let received = 0, timeout, stalled = false, badFile = false;
    const touch = () => {
      clearTimeout(timeout);
      timeout = setTimeout(() => { stalled = true; controller.abort(); }, 60000);
    };
    const rejectFile = () => {
      badFile = true;
      throw new Error('Unexpected release content');
    };
    box.hidden = false;
    msg.textContent = '正在连接备用线路';
    info.textContent = file.name;
    button.textContent = '取消';
    progress.hidden = false;
    progress.max = file.bytes;
    progress.removeAttribute('value');
    try {
      touch();
      const response = await fetch(relay + link.href, {
        mode: 'cors', credentials: 'omit', referrerPolicy: 'no-referrer',
        cache: 'no-store', redirect: 'error', signal: controller.signal
      });
      if (response.status !== 200 || !response.body) throw new Error('Download unavailable');
      const length = response.headers.get('content-length');
      if (length !== null && Number(length) !== file.bytes) rejectFile();
      msg.textContent = '正在下载并校验';
      let last = -Infinity;
      // Hash each chunk as it arrives. Let the browser manage Blob storage.
      const checked = response.body.pipeThrough(new TransformStream({
        transform(chunk, sink) {
          received += chunk.byteLength;
          if (received > file.bytes) rejectFile();
          hash.update(chunk);
          sink.enqueue(chunk);
          const now = performance.now();
          if (now - last >= 200 || received === file.bytes) {
            touch();
            last = now;
            progress.value = received;
            info.textContent = Math.floor(received * 100 / file.bytes) + '% · ' +
              (received / 1048576).toFixed(1) + ' / ' + (file.bytes / 1048576).toFixed(1) + ' MiB';
          }
        }
      }));
      const blob = await new Response(checked, { headers:{'Content-Type':'application/octet-stream'} }).blob();
      if (controller.signal.aborted) throw new Error('Cancelled');
      const actual = Array.from(hash.digest(), b => b.toString(16).padStart(2, '0')).join('');
      if (actual !== file.hash || blob.size !== file.bytes) rejectFile();
      saveUrl = URL.createObjectURL(blob);
      save.href = saveUrl;
      save.download = file.name;
      save.hidden = false;
      msg.textContent = 'SHA-256 校验通过，请点击保存安装包';
      info.textContent = file.name;
    } catch {
      const cancelled = controller.signal.aborted && !stalled;
      controller.abort();
      msg.textContent = badFile ? '文件校验失败，已丢弃' :
        cancelled ? '已取消下载' : stalled ? '备用线路响应超时' : '备用线路连接失败';
      info.textContent = cancelled ? file.name : '请重试，或改用 GitHub 直连。';
    } finally {
      clearTimeout(timeout);
      hash.destroy();
      progress.hidden = true;
      button.textContent = '关闭';
      current = null;
    }
  }

  if (!switcher || !route) return;
  const links = [...document.querySelectorAll('a[data-asset]')];
  if (!links.length || !links.every(a => files.has(a.href))) return;
  route.hidden = false;
  const shortcut = document.querySelector('[data-choose-route]');
  shortcut.hidden = false;
  const controls = route.querySelectorAll('[data-dl-source]');
  let useRelay = false;
  function select(relayOn) {
    useRelay = relayOn;
    controls.forEach(control => {
      const pressed = (control.dataset.dlSource === 'cn') === useRelay;
      control.setAttribute('aria-pressed', String(pressed));
      control.classList.toggle('active', pressed);
    });
    document.getElementById('dlSourceTitle').textContent = useRelay ? '国内备用下载' : 'GitHub 直连';
    document.getElementById('dlSourceDesc').textContent = useRelay ?
      '由 hk.gh-proxy.org 转发。选好版本，等 SHA-256 校验通过后再点「保存安装包」。' :
      '直接下载正式版。连接较慢时，可以切换到国内备用线路。';
    try { localStorage.setItem('lunelle-dl-source', useRelay ? 'cn' : 'github'); } catch {}
  }
  controls.forEach(b => b.addEventListener('click', () => select(b === switcher)));
  shortcut.addEventListener('click', () => {
    select(true);
    switcher.focus({ preventScroll: true });
  });
  try { if (localStorage.getItem('lunelle-dl-source') === 'cn') select(true); } catch {}
  links.forEach(link => link.addEventListener('click', event => {
    if (!useRelay || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    download(link, link);
  }));
})();
