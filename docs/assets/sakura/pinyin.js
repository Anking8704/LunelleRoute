(() => {
  "use strict";
  const one = selector => document.querySelector(selector);

  const compare = one("#photoCompare");
  if (compare) {
    const original = compare.querySelector("[data-original]");
    const translated = compare.querySelector("[data-translation]");
    const action = compare.querySelector("[data-action]");
    compare.disabled = false;
    compare.addEventListener("click", () => {
      const showOriginal = original.hidden;
      original.hidden = !showOriginal;
      translated.hidden = showOriginal;
      action.textContent = showOriginal ? "看中文译图" : "看日文原图";
      compare.setAttribute("aria-pressed", String(showOriginal));
    });
  }
  const examples = {
    cn: ["中文", "jtwswmyqqchgb", "今天晚上我们一起去吃火锅吧。", "zh-CN"],
    en: ["英文直输", "直接输入英文字母", "Hot pot tonight?", "en"],
    ze: ["中译英", "今天晚上我们一起去吃火锅吧。", "Let's go out for hot pot together tonight.", "en"],
    zj: ["中译日", "今天晚上我们一起去吃火锅吧。", "今夜、一緒に鍋を食べに行こう。", "ja"],
    ja: ["日语", "nihongo + 空格 + 回车", "日本語", "ja"],
    hira: ["平假名", "sakura + 空格", "さくら", "ja"],
    kata: ["片假名", "ko-hi- + 空格", "コーヒー", "ja"]
  };
  const demo = one("#demo"), flower = one("#flowerArt");
  const petals = one("#petals"), fold = one("#fold"), hint = one("#modeHint");
  const keys = Array.from(petals.querySelectorAll("button"));
  // Four fixed hit areas, in the same order as the real desktop petals.
  const main = ["cn", "en", "ze", "zj"], kana = ["ja", "kata", "hira", "back"];
  const images = new Map();
  let selected = "cn", lastMain = "cn", lastKana = "ja", expanded = true, seq = 0;
  function imageFor(key) {
    if (!images.has(key)) {
      const img = new Image();
      img.src = key === "fold" ? "../assets/sakura/sakura.png" : "../assets/sakura/win15-" + key + ".png";
      images.set(key, img);
    }
    return images.get(key);
  }
  function present(next, open = true) {
    if (next === "back") next = lastMain;
    const japanese = kana.includes(next);
    const [label, source, output, lang] = examples[next];
    const img = imageFor(open ? next : "fold");
    const stamp = ++seq;
    function swap() {
      if (seq !== stamp) return;
      selected = next;
      expanded = open;
      if (japanese) lastKana = selected; else lastMain = selected;
      flower.src = img.src;
      flower.alt = open ? "樱花菜单，当前模式为" + label : "收起的樱花球";
      demo.classList.toggle("folded", !open);
      hint.textContent = !open ? "点樱花展开输入示例" : japanese ? "点花瓣试日语，点下方返回" : "点花瓣切换示例，点花心试日语";
      fold.setAttribute("aria-expanded", String(open));
      fold.setAttribute("aria-label", !open ? "展开花瓣" : japanese ? "收起花瓣" : "查看日语输入示例");
      petals.hidden = !open;
      keys.forEach((button, index) => {
        const mode = (japanese ? kana : main)[index];
        button.dataset.petal = mode;
        button.setAttribute("aria-label", mode === "back" ? "返回中文、英文和翻译示例" : examples[mode][0] + "示例");
        if (mode === "back") button.removeAttribute("aria-pressed");
        else button.setAttribute("aria-pressed", String(mode === selected));
      });
      one("#exampleInput").textContent = source;
      one("#exampleOutput").lang = lang;
      one("#exampleOutput").textContent = output;
      if (flower.animate && !matchMedia("(prefers-reduced-motion: reduce)").matches) {
        flower.animate([{scale:"0.975"},{scale:"1"}],{duration:220,easing:"cubic-bezier(.15,.8,.2,1)"});
      }
    }
    if (img.complete && img.naturalWidth) swap();
    else {
      img.onload = swap;
      img.onerror = () => {
        if (seq !== stamp) return;
        images.delete(open ? next : "fold");
        hint.textContent = "图片未加载，点花瓣重试";
      };
      if (img.complete) img.onerror();
    }
  }
  for (const b of keys) {
    b.addEventListener("click", () => present(b.dataset.petal));
    const preload = () => imageFor(b.dataset.petal === "back" ? lastMain : b.dataset.petal);
    b.addEventListener("focus", preload);
    b.addEventListener("pointerenter", preload);
  }
  fold.hidden = petals.hidden = hint.hidden = false;
  fold.addEventListener("click", () => {
    if (!expanded) present(lastMain);
    else if (main.includes(selected)) present(lastKana);
    else present(selected, false);
  });
  demo.addEventListener("keydown", e => {
    const i = ["ArrowUp","ArrowRight","ArrowLeft","ArrowDown"].indexOf(e.key);
    if (expanded && i >= 0) {
      e.preventDefault();
      keys[i].focus(); keys[i].click();
    } else if (expanded && e.key === "Escape") {
      e.preventDefault();fold.focus();
      if (kana.includes(selected)) present(lastMain);
      else present(selected,false);
    }
  });
  const checks = one("#checks");
  const sync = () => {
    if (location.hash === "#checks") checks.open = true;
    if (location.hash === "#japanese") one("#japanese").open = true;
    if (location.hash === "#editions") one("#editions").open = true;
    if (["#update","#previous"].includes(location.hash)) one(location.hash).open = true;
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
