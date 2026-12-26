(() => {
  "use strict";
  const one = selector => document.querySelector(selector);
  const examples = {
    cn: ["中文", "jtwswmyqqchgb", "今天晚上我们一起去吃火锅吧。", "zh-CN"],
    en: ["英文直输", "直接输入英文字母", "Hot pot tonight?", "en"],
    ze: ["中译英", "今天晚上我们一起去吃火锅吧。", "Let's go out for hot pot together tonight.", "en"],
    zj: ["中译日", "今天晚上我们一起去吃火锅吧。", "今夜、一緒に鍋を食べに行こう。", "ja"]
  };
  const demo = one("#demo"), flower = one("#flowerArt");
  const petals = one("#petals"), fold = one("#fold"), hint = one("#modeHint");
  const keys = Array.from(petals.querySelectorAll("button"));
  const images = new Map();
  let selected = "zj", expanded = true, seq = 0;
  function imageFor(key) {
    if (!images.has(key)) {
      const img = new Image();
      img.src = key === "fold" ? "../assets/sakura/sakura.png" : "../assets/works/shots/mode-" + key + ".webp";
      images.set(key, img);
    }
    return images.get(key);
  }
  function present() {
    const [label, source, output, lang] = examples[selected];
    const img = imageFor(expanded ? selected : "fold");
    const stamp = ++seq;
    function swap() {
      if (seq !== stamp) return;
      flower.src = img.src;
      flower.alt = expanded ? "樱花菜单，当前模式为" + label : "收起的樱花球";
      demo.classList.toggle("folded", !expanded);
      hint.textContent = expanded ? "点击花瓣切换输入示例" : "点击樱花展开四种输入模式";
      fold.setAttribute("aria-expanded", String(expanded));
      fold.setAttribute("aria-label", expanded ? "收起花瓣" : "展开花瓣");
      petals.hidden = !expanded;
      for (const b of keys) b.setAttribute("aria-pressed", String(b.dataset.petal === selected));
      one("#exampleInput").textContent = source;
      one("#exampleOutput").lang = lang;
      one("#exampleOutput").textContent = output;
      if (flower.animate && !matchMedia("(prefers-reduced-motion: reduce)").matches) {
        flower.animate([{scale:"0.975"},{scale:"1"}],{duration:245,easing:"cubic-bezier(.15,.8,.2,1)"});
      }
    }
    if (img.complete && img.naturalWidth) swap();
    else {
      img.onload = swap;
      img.onerror = () => {
        if (seq !== stamp) return;
        images.delete(expanded ? selected : "fold");
        expanded = !petals.hidden;
        hint.textContent = "图片未加载，点花瓣重试";
      };
      if (img.complete) img.onerror();
    }
  }
  for (const b of keys) {
    b.addEventListener("click", () => { selected = b.dataset.petal; present(); });
    b.addEventListener("focus", () => imageFor(b.dataset.petal));
    b.addEventListener("pointerenter", () => imageFor(b.dataset.petal));
  }
  fold.hidden = petals.hidden = hint.hidden = false;
  fold.addEventListener("click", () => { expanded = !expanded; present(); });
  demo.addEventListener("keydown", e => {
    const byKey = { ArrowUp:"cn", ArrowRight:"en", ArrowDown:"zj", ArrowLeft:"ze" };
    if (expanded && byKey[e.key]) {
      e.preventDefault();
      const next = keys.find(k => k.dataset.petal === byKey[e.key]);
      next.focus(); next.click();
    } else if (expanded && e.key === "Escape") {
      fold.focus(); fold.click();
    }
  });
  const checks = one("#checks");
  const sync = () => {
    if (location.hash === "#checks") checks.open = true;
    if (location.hash === "#editions") one("#editions").open = true;
    if (["#android","#android-standard","#windows","#windows-standard"].includes(location.hash)) {
      one(location.hash).focus({preventScroll:true});
    }
  };
  sync();
  window.addEventListener("hashchange",sync);
  one('[href="#checks"]').addEventListener("click", () => checks.open = true);
  one('[href="#editions"]').addEventListener("click", () => one("#editions").open = true);
  const state = one("#copyState");
  for (const btn of document.querySelectorAll("[data-hash]")) {
    btn.hidden = false;
    btn.addEventListener("click",async () => {
      const node = document.getElementById(btn.dataset.hash);
      const platform = (btn.dataset.hash.split("-")[1] === "windows" ? "Windows" : "Android") +
        (btn.dataset.hash.endsWith("-standard") ? " 标准版" : " 离线完整版");
      try {
        await navigator.clipboard.writeText(node.textContent.trim());
        state.textContent = platform + " 校验值已复制";
        btn.textContent = "已复制";
        clearTimeout(btn.resetCopy);
        btn.resetCopy = setTimeout(() => {btn.textContent = "复制校验值";}, 2100);
      } catch {
        const sel = getSelection();
        if (sel) {sel.removeAllRanges(); sel.selectAllChildren(node);}
        state.textContent = "请手动复制 " + platform + " 校验值";
      }
    });
  }
  const codes = [...document.querySelectorAll(".qr")];
  for (const qr of codes) {
    qr.addEventListener("toggle", () => {
      if (qr.open) for (const other of codes) if (other !== qr) other.open = false;
    });
  }
  document.addEventListener("keydown",e => {
    const opened = codes.find(qr => qr.open);
    if (e.key === "Escape" && opened) {
      opened.open = false;
      opened.querySelector("summary").focus();
    }
  });
  document.addEventListener("click",e => {
    for (const qr of codes) if (!qr.contains(e.target)) qr.open = false;
  });
})();
