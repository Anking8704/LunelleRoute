/* ==========================================================================
   Lunelle Route PC — Desktop Renderer Controller (Aurora Fjord 2.0)
   Wired strictly to window.lunelle IPC contract (ARCHITECTURE.md §3)
   ========================================================================== */

(() => {
  'use strict';

  const DEFAULT_DNS_YAML_FALLBACK = [
    'enable: true',
    'ipv6: false',
    'enhanced-mode: fake-ip',
    'fake-ip-range: 198.18.0.1/16',
    'default-nameserver:',
    '  - 223.5.5.5',
    '  - 119.29.29.29',
    'nameserver:',
    '  - https://223.5.5.5/dns-query',
    '  - https://doh.pub/dns-query',
  ].join('\n');

  const api = window.lunelle;

  const store = {
    version: '1.3.1',
    platform: 'win32',
    arch: 'x64',
    coreAvailable: true,
    elevated: false,
    state: {
      activeId: null,
      profiles: [],
      residentialNodes: [],
      settings: {
        mode: 'rule',
        takeoverMode: 'system-proxy',
        systemProxy: true,
        tunMode: false,
        tunStack: 'mixed',
        tcpConcurrent: true,
        unifiedDelay: true,
        ipv6: false,
        antigravityPreset: true,
        blockQuic: true,
        residentialGuard: true,
        strictRoute: true,
        dnsHijack: true,
        privacyDns: false,
        privacyProvider: 'auto',
        customDns: false,
        customDnsYaml: DEFAULT_DNS_YAML_FALLBACK,
        themeMode: 'system',
        autoLaunch: false,
      },
      selections: {},
      geminiTargets: {},
      dnsTargets: {},
      chainConfigs: {},
      lastTestSummary: '',
    },
    status: {
      state: 'stopped', // 'stopped' | 'starting' | 'running' | 'stopping' | 'error'
      activeProfileId: '',
      mixedPort: 7890,
      systemProxyActive: false,
      tunActive: false,
      appliedSettings: null,
      dohState: null,
      lastError: '',
      errorCode: '',
    },
    groups: [],
    selectedGroupName: '',
    nodeFilter: 'all', // 'all' | 'available' | 'latency'
    nodeSearch: '',
    connFilter: 'all', // 'all' | 'chained' | 'ai' | 'direct'
    connSearch: '',
    connSnapshot: { downloadTotal: 0, uploadTotal: 0, connections: [] },
    connTimer: null,
    sessionBytes: 0,
    pendingReconnect: false,
    testingAllDelays: false,
    testingChain: false,
    optimizingChain: false,
    chainTestResult: null,
    chainOptimizeResults: [],
    checkingGoogle: false,
    activeLineTest: null, // { group, node }
    lineTestSeq: 0,
    googleCheckSeq: 0,
    lastFocusEl: null,
    activePickerMode: null, // 'gemini' | 'dns' | 'chain-entry' | 'chain-exit'
    pendingDeleteProfileId: null,
    pendingRenameProfileId: null,
    googleCheck: null,
    checkingResExit: false,
    resExitSeq: 0,
    resExitResult: null,
    resExitRevealIp: false,
    editingResId: null,
  };

  let speedChart = null;
  let mediaDarkQuery = null;

  // ==================== HELPERS ====================
  const $ = (id) => document.getElementById(id);

  function escapeHtml(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function formatBytes(bytes) {
    const v = Math.max(0, Number(bytes) || 0);
    if (v < 1024) return `${Math.round(v)} B`;
    if (v < 1024 ** 2) return `${(v / 1024).toFixed(1)} KB`;
    if (v < 1024 ** 3) return `${(v / 1024 ** 2).toFixed(2)} MB`;
    return `${(v / 1024 ** 3).toFixed(2)} GB`;
  }

  function formatSpeed(bps) {
    return `${formatBytes(bps)}/s`;
  }

  function getActiveProfile() {
    const profiles = store.state?.profiles || [];
    if (!profiles.length) return null;
    return profiles.find((p) => p.id === store.state.activeId) || profiles[0];
  }

  function getSettings() {
    return store.state?.settings || {};
  }

  function getTakeoverMode(settings = getSettings()) {
    if (settings.takeoverMode === 'tun' || settings.takeoverMode === 'system-proxy') {
      return settings.takeoverMode;
    }
    return settings.tunMode ? 'tun' : 'system-proxy';
  }

  function getGeminiTarget() {
    const active = getActiveProfile();
    if (!active) return '';
    return (store.state?.geminiTargets || {})[active.id] || '';
  }

  function getDnsTarget() {
    const active = getActiveProfile();
    if (!active) return '';
    return (store.state?.dnsTargets || {})[active.id] || '';
  }

  function getChainConfig() {
    const active = getActiveProfile();
    const saved = active ? (store.state?.chainConfigs || {})[active.id] : null;
    const rawPresets = Array.isArray(saved?.aiPresets) && saved.aiPresets.length ? saved.aiPresets : ['gemini', 'antigravity'];
    const rawDomains = Array.isArray(saved?.customDomains) ? saved.customDomains : [];
    return {
      enabled: Boolean(saved?.enabled),
      entry: saved?.entry || '',
      exit: saved?.exit || '',
      exitProfileId: saved?.exitProfileId || '',
      exitProxyName: saved?.exitProxyName || '',
      exitResidentialId: saved?.exitResidentialId || '',
      missingExit: Boolean(saved?.missingExit),
      scope: saved?.scope || 'gemini',
      optimizeMux: saved?.optimizeMux !== false,
      failover: saved?.failover !== false,
      strictNoFallback: Boolean(saved?.strictNoFallback),
      aiPresets: rawPresets,
      customDomains: rawDomains,
    };
  }

  function sourceRef(item) {
    return item?.exitProfileId ? { exitProfileId: item.exitProfileId, exitProxyName: item.exitProxyName } : {};
  }

  function exitPatch(item) {
    return {
      exit: item.name,
      ...sourceRef(item),
      exitResidentialId: item.exitProfileId ? '' : (item.residentialId || ''),
      ...(item.isResidential ? { strictNoFallback: true } : {}),
    };
  }

  function sameSource(a, b) {
    return (a?.exitProfileId || '') === (b?.exitProfileId || '') &&
      (!a?.exitProfileId || a.exitProxyName === b.exitProxyName);
  }

  function formatDelayMeta(delay) {
    if (typeof delay !== 'number' || Number.isNaN(delay)) {
      return { text: '未测', tone: 'neutral' };
    }
    if (delay <= 0) {
      return { text: '超时', tone: 'bad' };
    }
    if (delay < 180) {
      return { text: `${delay} ms · 极速`, tone: 'good' };
    }
    if (delay < 450) {
      return { text: `${delay} ms · 良好`, tone: 'warning' };
    }
    return { text: `${delay} ms · 偏高`, tone: 'bad' };
  }

  function formatDnsModeLabel(settings, dohState) {
    if (settings.privacyDns) {
      const prov = (dohState && dohState.provider) || settings.privacyProvider || 'auto';
      const provLabel = prov === 'ali' ? '阿里 DoH' : prov === 'cf' ? 'Cloudflare DoH' : '自动 DoH';
      if (dohState && dohState.ok === false) return `隐私 DNS 异常 (${provLabel})`;
      return `隐私 DNS · ${provLabel}`;
    }
    if (settings.customDns) return 'DNS 覆写';
    return '系统 / 订阅 DNS';
  }

  function cleanErrorMessage(msg) {
    return String(msg ?? '')
      .replace(/^Error invoking remote method '[^']+':\s*(?:Error:\s*)*/i, '')
      .trim();
  }

  function showToast(message, tone = 'neutral') {
    const stack = $('toastStack');
    if (!stack) return;
    const clean = cleanErrorMessage(message);
    const el = document.createElement('div');
    el.className = `toast tone-${tone}`;
    el.innerHTML = `<span class="toast-dot"></span><span>${escapeHtml(clean)}</span>`;
    stack.appendChild(el);
    setTimeout(() => {
      el.style.opacity = '0';
      el.style.transform = 'translateY(8px)';
      el.style.transition = 'opacity 180ms ease, transform 180ms ease';
      setTimeout(() => el.remove(), 200);
    }, 3200);
  }

  function resolveTheme(mode) {
    if (mode === 'dark') return 'dark';
    if (mode === 'light') return 'light';
    return mediaDarkQuery && mediaDarkQuery.matches ? 'dark' : 'light';
  }

  let lastAppliedThemeMode = '';
  let lastAppliedResolvedTheme = '';

  function applyTheme(mode) {
    const targetMode = mode || 'system';
    const resolved = resolveTheme(targetMode);
    const themeChanged = resolved !== lastAppliedResolvedTheme;
    if (themeChanged) {
      lastAppliedResolvedTheme = resolved;
      document.documentElement.setAttribute('data-theme', resolved);
    }
    if (targetMode !== lastAppliedThemeMode || themeChanged) {
      lastAppliedThemeMode = targetMode;
      document.querySelectorAll('#themeModeCards .theme-option').forEach((btn) => {
        btn.classList.toggle('active', btn.dataset.themeMode === targetMode);
      });
    }
    if (themeChanged && speedChart) {
      speedChart.refreshTheme?.();
      speedChart.scheduleDraw();
    }
  }

  // ==================== MODAL MANAGEMENT ====================
  const MODAL_IDS = [
    'modalImportSub',
    'modalLineTest',
    'modalTargetPicker',
    'modalDnsYaml',
    'modalTextViewer',
    'modalRename',
    'modalConfirmDelete',
    'modalImportResidential',
    'modalEditResidential',
  ];

  function openModal(modalId) {
    const backdrop = $('modalBackdrop');
    if (!backdrop) return;
    if (backdrop.hidden) {
      store.lastFocusEl = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    }
    MODAL_IDS.forEach((id) => {
      const el = $(id);
      if (el) el.hidden = id !== modalId;
    });
    backdrop.hidden = false;
    const modal = $(modalId);
    const focusable = modal?.querySelector('input, textarea, button:not([disabled])');
    if (focusable instanceof HTMLElement) {
      setTimeout(() => focusable.focus(), 20);
    }
  }

  function clearSensitiveModalInputs() {
    ['resImportTextarea', 'resEditServer', 'resEditPort', 'resEditUser', 'resEditPass', 'resEditNote'].forEach((id) => {
      const el = $(id);
      if (el) el.value = '';
    });
    const clearPass = $('resEditClearPass');
    if (clearPass) clearPass.checked = false;
    store.editingResId = null;
  }

  function closeAllModals() {
    const backdrop = $('modalBackdrop');
    if (backdrop) backdrop.hidden = true;
    MODAL_IDS.forEach((id) => {
      const el = $(id);
      if (el) el.hidden = true;
    });
    clearSensitiveModalInputs();
    if (store.lastFocusEl && document.contains(store.lastFocusEl)) {
      store.lastFocusEl.focus();
    }
    store.lastFocusEl = null;
  }

  // ==================== NAVIGATION & LAZY VIEW SCHEDULER ====================
  const ALL_VIEWS = ['dashboard', 'nodes', 'chain', 'connections', 'profiles', 'settings'];
  let activeViewName = 'dashboard';
  const dirtyViews = new Set(ALL_VIEWS);
  const nodeDelayPillMap = new Map();
  let delayResortTimer = null;
  let nodesRenderLimit = 120;
  let pickerRenderLimit = 150;
  let pickerOptionsCache = { key: '', catalogRef: null, options: [] };
  let nodeSearchTimer = null;
  let pickerSearchTimer = null;

  function renderViewByName(viewName) {
    dirtyViews.delete(viewName);
    if (viewName === 'dashboard') renderDashboard();
    else if (viewName === 'nodes') renderNodesView();
    else if (viewName === 'chain') renderChainView();
    else if (viewName === 'connections') renderConnectionsView();
    else if (viewName === 'profiles') renderProfilesView();
    else if (viewName === 'settings') renderSettingsView();
  }

  function switchView(viewName) {
    activeViewName = viewName;
    document.querySelectorAll('.nav-item').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.view === viewName);
    });
    document.querySelectorAll('.view').forEach((sec) => {
      sec.classList.toggle('active', sec.id === `view-${viewName}`);
    });
    if (dirtyViews.has(viewName)) {
      renderViewByName(viewName);
    }
    if (viewName === 'nodes' && store.status.state === 'running') {
      loadGroups({ silent: true });
    }
    if (viewName === 'connections') {
      startConnPolling();
    } else {
      stopConnPolling();
    }
    if (viewName === 'dashboard') {
      $('sessionTotalText').textContent = `本次 ${formatBytes(store.sessionBytes)}`;
      if (speedChart) speedChart.scheduleDraw();
    }
  }

  // ==================== RENDERING ====================
  function renderAll() {
    pickerOptionsCache = { key: '', catalogRef: null, options: [] };
    renderChromeAndSidebar();
    applyTheme(getSettings().themeMode || 'system');
    for (const view of ALL_VIEWS) {
      if (view !== activeViewName) dirtyViews.add(view);
    }
    renderViewByName(activeViewName);
  }

  function renderChromeAndSidebar() {
    const s = store.status;
    const settings = getSettings();
    const active = getActiveProfile();

    $('appVersionBadge').textContent = `v${store.version || '1.3.1'}`;

    const chip = $('titleStatusChip');
    let statusText = '未连接';
    let statusTone = 'neutral';
    if (s.state === 'running') {
      statusText = '已连接';
      statusTone = 'good';
    } else if (s.state === 'starting') {
      statusText = '连接中...';
      statusTone = 'warning';
    } else if (s.state === 'stopping') {
      statusText = '断开中...';
      statusTone = 'warning';
    } else if (s.state === 'error') {
      statusText = '连接异常';
      statusTone = 'bad';
    }
    chip.className = `title-status-chip tone-${statusTone}`;
    chip.querySelector('.label').textContent = statusText;

    // Sidebar active profile
    $('sidebarProfileName').textContent = active ? active.name : '未导入订阅';
    if (active && active.quota && active.quota.hasQuota && active.quota.display) {
      $('sidebarProfileQuota').textContent = active.quota.display;
    } else if (active) {
      $('sidebarProfileQuota').textContent = active.url ? 'HTTPS 订阅 · 额度未提供' : '本地 YAML 配置';
    } else {
      $('sidebarProfileQuota').textContent = '点击导入 HTTPS 订阅或 YAML';
    }

    $('navProfilesCount').textContent = String((store.state.profiles || []).length);
    const totalNodes = store.groups.reduce((acc, g) => acc + (g.count || (g.proxies || []).length), 0);
    const nodesBadge = $('navNodesCount');
    if (store.groups.length > 0) {
      nodesBadge.hidden = false;
      nodesBadge.textContent = String(store.groups.length);
    } else {
      nodesBadge.hidden = true;
    }

    const chainCfg = getChainConfig();
    const chainBadge = $('navChainBadge');
    if (chainBadge) {
      chainBadge.hidden = !chainCfg.enabled;
    }

    // Sidebar environment card
    const coreBadge = $('envCoreBadge');
    if (store.coreAvailable) {
      coreBadge.className = 'env-pill tone-good';
      coreBadge.textContent = 'Mihomo 就绪';
    } else {
      coreBadge.className = 'env-pill tone-bad';
      coreBadge.textContent = '内核缺失';
    }

    const takeoverMode = getTakeoverMode(settings);
    $('envTakeoverValue').textContent = takeoverMode === 'tun' ? '虚拟网卡 (TUN)' : '系统代理模式';
    $('envElevationValue').textContent = store.elevated ? '管理员权限' : '标准权限';

    // Core missing alert
    $('coreMissingBanner').hidden = Boolean(store.coreAvailable);
    // Keep unused var tidy
    void totalNodes;
  }

  function getRunningProfile() {
    const profiles = store.state?.profiles || [];
    if (store.status.state === 'running' && store.status.activeProfileId) {
      return profiles.find((p) => p.id === store.status.activeProfileId) || getActiveProfile();
    }
    return getActiveProfile();
  }

  function renderDashboard() {
    const s = store.status;
    const settings = getSettings();
    const applied = s.state === 'running' && s.appliedSettings ? s.appliedSettings : settings;
    const selectedProfile = getActiveProfile();
    const runningProfile = getRunningProfile();
    const profileMismatch = Boolean(
      s.state === 'running' && s.activeProfileId && selectedProfile && s.activeProfileId !== selectedProfile.id
    );

    const hero = $('heroCard');
    hero.setAttribute('data-state', s.state || 'stopped');

    // Hero chips
    const desiredTakeover = getTakeoverMode(settings);
    const takeoverLabel = (() => {
      if (s.state !== 'running') {
        return desiredTakeover === 'tun' ? '虚拟网卡模式 (TUN) · 未接管' : '系统代理模式 · 未接管';
      }
      if (s.tunActive) return '虚拟网卡模式 (TUN)';
      if (s.systemProxyActive) return `系统代理模式 · :${s.mixedPort || 7890}`;
      return `本地端口 · :${s.mixedPort || 7890}`;
    })();
    $('heroTakeoverChipText').textContent = takeoverLabel;
    $('heroDnsChip').textContent = formatDnsModeLabel(applied, s.dohState);
    $('heroQuicChip').hidden = !applied.blockQuic;
    const heroChainChip = $('heroChainChip');
    if (heroChainChip) {
      const appliedChain = s.state === 'running' ? applied?.chain : null;
      const desiredChain = getChainConfig();
      const showChain = appliedChain?.enabled ? appliedChain : (s.state !== 'running' && desiredChain.enabled && desiredChain.entry && desiredChain.exit ? desiredChain : null);
      if (showChain) {
        heroChainChip.hidden = false;
        heroChainChip.textContent = `链式: ${showChain.entry} → ${showChain.exit}`;
      } else {
        heroChainChip.hidden = true;
      }
    }

    // Reconnect button if settings or active profile modified while running
    $('heroReconnectBtn').hidden = !(s.state === 'running' && (store.pendingReconnect || profileMismatch));

    // Hero title & orb caption
    if (s.state === 'running') {
      $('heroTitle').textContent = '代理已启动';
      $('powerCaption').textContent = '点击断开';
    } else if (s.state === 'starting') {
      $('heroTitle').textContent = '正在启动内核...';
      $('powerCaption').textContent = '启动中';
    } else if (s.state === 'stopping') {
      $('heroTitle').textContent = '正在断开连接...';
      $('powerCaption').textContent = '断开中';
    } else if (s.state === 'error') {
      $('heroTitle').textContent = '连接失败';
      $('powerCaption').textContent = '重新连接';
    } else {
      $('heroTitle').textContent = '代理未启动';
      $('powerCaption').textContent = '点击连接';
    }

    // Active profile & quota (always reflects actually running session when connected)
    const displayProfile = runningProfile;
    $('heroProfileName').textContent = displayProfile
      ? profileMismatch
        ? `${displayProfile.name}（运行中 · 待切至 ${selectedProfile.name}）`
        : displayProfile.name
      : '尚未导入订阅配置';
    if (displayProfile && displayProfile.quota && displayProfile.quota.hasQuota && displayProfile.quota.display) {
      $('heroQuotaSep').hidden = false;
      $('heroQuotaText').textContent = displayProfile.quota.display;
    } else {
      $('heroQuotaSep').hidden = true;
      $('heroQuotaText').textContent = '';
    }

    // Inline error & Cloudflare/Privacy DoH one-tap recovery
    const errBanner = $('heroErrorBanner');
    const errMsg = $('heroErrorMsg');
    const errActions = $('heroErrorActions');
    const hasErr = Boolean(s.lastError) || (s.dohState && s.dohState.ok === false);
    if (hasErr) {
      errBanner.hidden = false;
      errMsg.textContent = cleanErrorMessage(
        s.lastError || s.dohState?.errorMessage || '隐私 DNS 引导失败，请检查网络或切换 DoH 服务商。'
      );
      errActions.innerHTML = '';

      const isDohRelated =
        settings.privacyDns &&
        (s.dohState?.ok === false ||
          s.errorCode === 'DOH_BOOTSTRAP_FAILED' ||
          s.errorCode === 'UNREACHABLE');

      if (s.errorCode === 'TUN_REQUIRES_ADMIN') {
        const btnAdmin = document.createElement('button');
        btnAdmin.className = 'hero-btn-primary';
        btnAdmin.textContent = '以管理员身份重启';
        btnAdmin.onclick = handleRelaunchAsAdmin;
        errActions.appendChild(btnAdmin);

        const btnSys = document.createElement('button');
        btnSys.className = 'hero-btn-secondary';
        btnSys.textContent = '改用系统代理并连接';
        btnSys.onclick = async () => {
          await patchSettings({ takeoverMode: 'system-proxy' }, { autoReconnect: true });
        };
        errActions.appendChild(btnSys);
      }

      if (isDohRelated) {
        if (settings.privacyProvider !== 'ali') {
          const btnAli = document.createElement('button');
          btnAli.className = 'hero-btn-primary';
          btnAli.textContent = '改用阿里 DoH 并重连';
          btnAli.onclick = async () => {
            await patchSettings({ privacyDns: true, privacyProvider: 'ali' }, { autoReconnect: true });
          };
          errActions.appendChild(btnAli);
        }
        const btnOff = document.createElement('button');
        btnOff.className = 'hero-btn-secondary';
        btnOff.textContent = '暂关隐私 DNS 并重连';
        btnOff.onclick = async () => {
          await patchSettings({ privacyDns: false }, { autoReconnect: true });
        };
        errActions.appendChild(btnOff);
      }
    } else {
      errBanner.hidden = true;
    }

    // Google web check area
    const gBadge = $('googleStatusBadge');
    const gSum = $('googleSummary');
    const gDet = $('googleDetail');
    if (store.checkingGoogle) {
      gBadge.className = 'status-pill tone-warning';
      gBadge.textContent = '检测中';
      gSum.textContent = '正在经代理访问 Google HTTPS...';
      gDet.textContent = '验证 DNS 解析、代理建连与 TLS 握手';
    } else if (store.googleCheck) {
      const g = store.googleCheck;
      const tone = g.tone || (g.ok ? 'good' : 'bad');
      gBadge.className = `status-pill tone-${tone}`;
      gBadge.textContent = g.ok ? (g.latencyMs ? `${g.latencyMs} ms` : '连通') : '异常';
      gSum.textContent = g.summary || (g.ok ? 'Google 网页连通正常' : 'Google 连通异常');
      gDet.textContent = g.detail || (g.ok ? 'HTTPS 握手正常' : '请查看谷歌日志或切换节点重试');
    } else {
      gBadge.className = 'status-pill tone-neutral';
      gBadge.textContent = '待检测';
      gSum.textContent = '网页连通性待检测';
      gDet.textContent = s.state === 'running' ? '点击右侧「检测网页」快速校验当前出口' : '启动代理后即可校验 Google HTTPS 连通性';
    }
    $('checkGoogleBtn').disabled = store.checkingGoogle || s.state !== 'running';

    // Takeover mode cards on Dashboard
    const tMode = getTakeoverMode(settings);
    document.querySelectorAll('#dashboardTakeoverGrid .takeover-card').forEach((btn) => {
      const isActive = btn.dataset.takeover === tMode;
      btn.classList.toggle('active', isActive);
      btn.setAttribute('aria-checked', String(isActive));
    });
    const tBadge = $('takeoverHintBadge');
    if (tMode === 'tun') {
      tBadge.className = `status-pill ${store.elevated ? 'tone-good' : 'tone-warning'}`;
      tBadge.textContent = store.elevated ? '虚拟网卡 (TUN)' : '虚拟网卡 · 需提权';
    } else {
      tBadge.className = 'status-pill tone-good';
      tBadge.textContent = '系统代理模式';
    }
    $('dashTunElevTag').hidden = Boolean(store.elevated);
    $('dashTunReadyTag').hidden = !store.elevated;
    $('dashTunAdminPrompt').hidden = !(tMode === 'tun' && !store.elevated);

    // Mode segment
    const mode = settings.mode || 'rule';
    document.querySelectorAll('#dashboardTakeoverGrid .takeover-card, #settingsTakeoverGrid .takeover-card').forEach((btn) => {
      btn.onclick = () => handleTakeoverSwitch(btn.dataset.takeover);
    });
    $('dashRelaunchAdminBtn').onclick = handleRelaunchAsAdmin;
    $('settingsRelaunchAdminBtn').onclick = handleRelaunchAsAdmin;

    document.querySelectorAll('#modeSegment .seg-btn').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.mode === mode);
    });
    const modeNames = { rule: '规则分流', global: '全局代理', direct: '全部直连' };
    $('modeHintBadge').textContent = modeNames[mode] || '规则分流';

    // Primary strategy group summary
    const primaryGroup = store.groups[0];
    if (primaryGroup) {
      const chain = store.groups.slice(0, 3).map((g) => g.name).join(' · ');
      $('quickGroupSummary').textContent = `${primaryGroup.name} → ${primaryGroup.now || '自动'}（${chain}）`;
      $('speedNodeSubtitle').textContent = `当前主出口：${primaryGroup.now || primaryGroup.name}`;
    } else {
      $('quickGroupSummary').textContent = s.state === 'running' ? '正在读取策略组...' : '连接后可查看并切换策略组节点';
      $('speedNodeSubtitle').textContent = s.state === 'running' ? '内核运行中' : '尚未连接节点';
    }

    if (store.state.lastTestSummary) {
      $('lastTestSummaryText').textContent = store.state.lastTestSummary;
    }

    // Gemini card (reflects chain override + actual applied QUIC status when connected)
    const geminiTarget = getGeminiTarget();
    const chainCfg = getChainConfig();
    if (chainCfg.enabled && chainCfg.scope === 'gemini' && chainCfg.entry && chainCfg.exit) {
      $('geminiTargetValue').textContent = `链式落地（${chainCfg.entry} → ${chainCfg.exit}）`;
    } else {
      $('geminiTargetValue').textContent = geminiTarget?.exitProxyName || geminiTarget || '跟随主规则';
    }
    const envDesc = $('antigravityEnvDesc');
    if (envDesc) {
      const port = s.state === 'running' ? (s.mixedPort || 7890) : 7890;
      const isTun = getTakeoverMode(settings) === 'tun';
      envDesc.textContent = isTun
        ? `当前已开虚拟网卡 (TUN)，可自动接管反重力 / language_server；点此也可复制终端变量 (127.0.0.1:${port})`
        : `系统代理模式下 Go 进程会绕过系统代理，建议切 TUN 或点此复制 PowerShell 代理变量 (127.0.0.1:${port})`;
    }
    const gqBadge = $('geminiQuicBadge');
    const quicEffective = s.state === 'running' ? Boolean(applied.blockQuic) : Boolean(settings.blockQuic && (settings.mode || 'rule') === 'rule');
    if (quicEffective) {
      gqBadge.className = 'status-pill tone-good';
      gqBadge.textContent = 'QUIC 阻断已开';
    } else if (settings.blockQuic && (applied.mode || settings.mode) !== 'rule') {
      gqBadge.className = 'status-pill tone-neutral';
      gqBadge.textContent = '仅规则模式生效';
    } else {
      gqBadge.className = 'status-pill tone-warning';
      gqBadge.textContent = 'QUIC 阻断已关';
    }
  }

  function renderNodesView() {
    const cfg = getChainConfig();
    const localCount = store.state.residentialNodes?.length || 0;
    const sharedCount = (getActiveProfile()?.chainCatalog?.exits || []).filter(e => e.exitProfileId && e.isResidential).length;
    $('nodesLanding').hidden = !(localCount || sharedCount || cfg.missingExit || cfg.exitProfileId);
    $('nodesLandingCount').textContent = `住宅落地 · 独立库 ${localCount} 个，其他配置 ${sharedCount} 个`;
    $('nodesChainStatus').textContent = cfg.missingExit ? '落地已失效，请重新选择' :
      `${cfg.enabled ? (store.pendingReconnect ? '待重连' : '链式已启用') : '链式未启用'} · ${cfg.entry || '待选中转'} → ${cfg.exit || '待选落地'}`;
    const strip = $('groupStrip');
    const grid = $('nodesGrid');
    const empty = $('nodesEmptyState');
    const toolbar = document.querySelector('.nodes-toolbar');

    $('testAllDelaysBtn').disabled = store.status.state !== 'running' || store.testingAllDelays || !store.groups.length;
    $('testAllDelaysBtn').textContent = store.testingAllDelays ? '测速中...' : '测全部延迟';

    if (store.status.state !== 'running' || !store.groups.length) {
      strip.innerHTML = '';
      grid.innerHTML = '';
      toolbar.hidden = true;
      empty.hidden = false;
      $('nodesEmptyTitle').textContent = store.status.state === 'running' ? '暂无可选策略组' : '尚未连接到代理内核';
      $('nodesEmptyDesc').textContent =
        store.status.state === 'running'
          ? '当前配置未定义策略组，或内核仍在初始化，请点击「刷新列表」。'
          : '请先在「概览」页启动代理，启动后即可在此切换策略组节点并批量测速。';
      return;
    }

    toolbar.hidden = false;
    empty.hidden = true;

    if (!store.groups.some((g) => g.name === store.selectedGroupName)) {
      store.selectedGroupName = store.groups[0].name;
    }

    // Render group strip in a single fragment commit
    const stripFrag = document.createDocumentFragment();
    store.groups.forEach((g) => {
      const btn = document.createElement('button');
      btn.className = `group-tab${g.name === store.selectedGroupName ? ' active' : ''}`;
      btn.innerHTML = `
        <div class="group-tab-top">
          <span class="group-tab-name">${escapeHtml(g.name)}</span>
          <span class="group-tab-count tabular-nums">${g.count ?? (g.proxies || []).length}</span>
        </div>
        <div class="group-tab-now">当前：${escapeHtml(g.now || '-')}</div>
      `;
      btn.onclick = () => {
        store.selectedGroupName = g.name;
        nodesRenderLimit = 120;
        renderNodesView();
      };
      stripFrag.appendChild(btn);
    });
    strip.replaceChildren(stripFrag);

    const activeGroup = store.groups.find((g) => g.name === store.selectedGroupName) || store.groups[0];
    let items = [...(activeGroup.proxies || [])];

    // Search filter
    const q = store.nodeSearch.trim().toLowerCase();
    if (q) {
      items = items.filter(
        (p) => (p.name || '').toLowerCase().includes(q) || (p.type || '').toLowerCase().includes(q)
      );
    }

    // Availability / latency filter
    if (store.nodeFilter === 'available') {
      items = items.filter((p) => typeof p.delay === 'number' && p.delay > 0);
    } else if (store.nodeFilter === 'latency') {
      items.sort((a, b) => {
        const da = typeof a.delay === 'number' && a.delay > 0 ? a.delay : 999999;
        const db = typeof b.delay === 'number' && b.delay > 0 ? b.delay : 999999;
        return da - db;
      });
    }

    const info = new Set((getActiveProfile()?.chainCatalog?.entries || []).filter(e => e.information).map(e => e.name));
    if (info.size) items.sort((a, b) => Number(info.has(a.name)) - Number(info.has(b.name)));
    $('nodesCountMeta').textContent = `${items.length} / ${(activeGroup.proxies || []).length} 个节点`;

    nodeDelayPillMap.clear();
    if (!items.length) {
      grid.innerHTML = `<div class="glass-card" style="grid-column:1/-1;text-align:center;color:var(--text-secondary);">当前筛选条件下没有匹配的节点</div>`;
      return;
    }

    const visibleItems = items.length > nodesRenderLimit ? items.slice(0, nodesRenderLimit) : items;
    const gridFrag = document.createDocumentFragment();
    visibleItems.forEach((p) => {
      const isSelected = activeGroup.now === p.name;
      const dm = formatDelayMeta(p.delay);
      const card = document.createElement('div');
      card.className = `node-card${isSelected ? ' selected' : ''}`;
      card.innerHTML = `
        <div class="node-card-top">
          <div class="node-name">${escapeHtml(p.name)}</div>
          ${isSelected ? '<span class="node-check" title="当前选中">✓</span>' : ''}
        </div>
        <div class="node-card-bottom">
          <span class="node-type">${escapeHtml(p.type || (p.isGroup ? 'Group' : 'Proxy'))}</span>
          <div class="node-actions-right">
            <span class="delay-pill tone-${dm.tone} tabular-nums">${escapeHtml(dm.text)}</span>
            <button class="node-test-btn" type="button" title="测试此节点延迟与带宽">测速</button>
          </div>
        </div>
      `;
      const pill = card.querySelector('.delay-pill');
      if (pill) nodeDelayPillMap.set(p.name, pill);
      card.onclick = async (ev) => {
        if (ev.target.closest('.node-test-btn')) return;
        await handleSelectNode(activeGroup.name, p.name);
      };
      card.querySelector('.node-test-btn').onclick = (ev) => {
        ev.stopPropagation();
        openLineTestModal(activeGroup.name, p.name);
      };
      gridFrag.appendChild(card);
    });
    if (items.length > visibleItems.length) {
      const moreWrap = document.createElement('div');
      moreWrap.style.cssText = 'grid-column:1/-1;text-align:center;padding:8px 0;';
      const moreBtn = document.createElement('button');
      moreBtn.type = 'button';
      moreBtn.className = 'btn btn-secondary btn-sm';
      moreBtn.textContent = `加载更多节点（已显示 ${visibleItems.length} / ${items.length}）`;
      moreBtn.onclick = () => {
        nodesRenderLimit += 160;
        renderNodesView();
      };
      moreWrap.appendChild(moreBtn);
      gridFrag.appendChild(moreWrap);
    }
    grid.replaceChildren(gridFrag);
  }

  function renderChainView() {
    const active = getActiveProfile();
    const cfg = getChainConfig();
    const settings = getSettings();
    const busy = store.testingChain || store.optimizingChain;

    $('optChainEnabled').checked = cfg.enabled;
    $('optChainEnabled').disabled = !active;
    $('optChainOptimizeMux').checked = cfg.optimizeMux;
    if ($('optChainStrictNoFallback')) {
      $('optChainStrictNoFallback').checked = cfg.strictNoFallback;
      $('optChainStrictNoFallback').disabled = !active;
    }
    if ($('optChainFailover')) {
      $('optChainFailover').checked = cfg.strictNoFallback ? false : cfg.failover;
      $('optChainFailover').disabled = !active || cfg.strictNoFallback;
    }
    if ($('chainFailoverRow')) {
      $('chainFailoverRow').classList.toggle('dimmed', cfg.strictNoFallback);
    }
    if ($('chainFailoverTag')) {
      $('chainFailoverTag').className = `inline-tag ${cfg.strictNoFallback ? 'tone-isp' : 'tone-good'}`;
      $('chainFailoverTag').textContent = cfg.strictNoFallback ? '严格模式接管' : '更稳';
    }
    if ($('chainFailoverDesc')) {
      $('chainFailoverDesc').textContent = cfg.strictNoFallback
        ? '防串 IP 严格模式已启用：住宅/落地断线将直接阻断，绝不回退机场机房 IP'
        : '纯净落地偶发波动或掉线时自动切回备用线路，恢复后再自动切回链式落地';
    }

    const aiBox = $('chainAiPresetsBox');
    if (aiBox) {
      aiBox.hidden = (cfg.scope || 'gemini') !== 'gemini';
      const presetLabels = { gemini: 'Gemini', antigravity: '反重力 Antigravity', chatgpt: 'ChatGPT', claude: 'Claude' };
      document.querySelectorAll('#chainAiChips .ai-chip').forEach((chip) => {
        const key = chip.dataset.preset;
        const on = cfg.aiPresets.includes(key);
        chip.classList.toggle('active', on);
        chip.textContent = `${on ? '✓ ' : ''}${presetLabels[key] || key}`;
      });
      const domInput = $('chainCustomDomainsInput');
      if (domInput && document.activeElement !== domInput) {
        domInput.value = (cfg.customDomains || []).join(', ');
      }
    }

    const pill = $('chainStatusPill');
    if (!active) {
      pill.className = 'status-pill tone-neutral';
      pill.textContent = '未导入配置';
    } else if (cfg.enabled && cfg.entry && cfg.exit) {
      pill.className = 'status-pill tone-good';
      pill.textContent = store.status.state === 'running' && !store.pendingReconnect ? '已启用' : '已配置';
    } else if (cfg.enabled) {
      pill.className = 'status-pill tone-warning';
      pill.textContent = '待选节点';
    } else {
      pill.className = 'status-pill tone-neutral';
      pill.textContent = '未启用';
    }

    $('chainLocalMeta').textContent = getTakeoverMode(settings) === 'tun' ? '虚拟网卡 (TUN)' : '系统代理模式';
    $('chainEntryName').textContent = cfg.entry || '点击选快节点，或点右上自动挑';
    $('chainExitName').textContent = cfg.missingExit ? '落地已失效，请重新选择' : cfg.exit || '点击选择目标落地节点';

    // Update 3-step beginner progress pills
    const step1Done = Boolean(cfg.exit);
    const step2Done = Boolean(cfg.entry);
    const step3Done = Boolean(cfg.enabled && cfg.entry && cfg.exit);
    $('chainStep1')?.classList.toggle('done', step1Done);
    $('chainStep2')?.classList.toggle('done', step2Done);
    $('chainStep3')?.classList.toggle('done', step3Done);

    const catalog = active?.chainCatalog || {};
    const entryInfo = (catalog.entries || []).find((e) => e.name === cfg.entry);
    const exitInfo = (catalog.exits || []).find(e => sameSource(e, cfg) && e.name === cfg.exit);
    $('chainEntryMeta').textContent = entryInfo
      ? `${entryInfo.isGroup ? '策略组' : entryInfo.type || '代理'} · 第 1 站高速中转`
      : '建议选香港 / 新加坡 / 日本等低延迟线路';
    $('chainExitMeta').textContent = cfg.missingExit
      ? (cfg.enabled && cfg.strictNoFallback ? '防串 IP 严格模式已阻断连接' : '链式代理已停用')
      : exitInfo?.exitProfileId ? `${exitInfo.type.toUpperCase()} · 来自配置 · ${exitInfo.profileName}` : exitInfo
      ? exitInfo.isResidential
        ? `🏠 ${exitInfo.ispTag || 'ISP住宅'} · ${(exitInfo.type || 'socks5').toUpperCase()} · ${exitInfo.maskedEndpoint || '独立住宅落地'}`
        : `${exitInfo.type || '代理'} · 第 2 站纯净落地`
      : '建议选美国 / 住宅 / 可稳定用 Gemini 的节点';

    const scopeMeta = {
      gemini: {
        name: '仅 Gemini / AI',
        meta: '日常网页零额外延迟',
        hint: '推荐：仅 13 条 Gemini 核心域名走链式纯净落地，其余网页直走低延迟单跳，日常体感延迟零增加。',
      },
      all: {
        name: '全部海外流量',
        meta: '国内直连仍不绕路',
        hint: '所有海外网站统一经「高速中转 → 纯净落地」访问，国内网站继续直连。',
      },
      select: {
        name: '加入节点列表',
        meta: '在策略组里按需自选',
        hint: '把合成好的链式线路放到策略组中，按需切换。',
      },
    }[cfg.scope || 'gemini'];

    $('chainScopeTargetName').textContent = scopeMeta.name;
    $('chainScopeTargetMeta').textContent = scopeMeta.meta;
    $('chainScopeHint').textContent = scopeMeta.hint;
    document.querySelectorAll('#chainScopeSegment [data-scope]').forEach((btn) => {
      const isActive = btn.dataset.scope === (cfg.scope || 'gemini');
      btn.classList.toggle('active', isActive);
      btn.setAttribute('aria-checked', String(isActive));
    });

    $('testChainBtn').disabled = busy || !active || !cfg.entry || !cfg.exit;
    $('testChainBtn').textContent = store.testingChain ? '测速中...' : '测当前链路延迟';
    $('optimizeChainBtn').disabled = busy || !active || !cfg.exit;
    $('optimizeChainBtn').textContent = store.optimizingChain ? '正在自动找最快中转...' : '✨ 一键自动找最快中转';
    $('chainSwapBtn').disabled = busy || !cfg.entry || !cfg.exit || Boolean(cfg.exitProfileId);
    $('chainApplyReconnectBtn').disabled = busy || !active;
    $('chainApplyReconnectBtn').textContent = store.status.state === 'running' ? '保存并重连生效' : '保存并启用';

    // Benchmark KPIs & pipeline pills
    const tr = store.chainTestResult;
    const setArrowPill = (id, text, tone) => {
      const el = $(id);
      if (!el) return;
      el.className = `arrow-pill tone-${tone} tabular-nums`;
      el.textContent = text;
    };

    if (tr) {
      const entryText = typeof tr.entryMs === 'number' && tr.entryMs > 0 ? `${tr.entryMs} ms` : '--';
      const totalText = typeof tr.chainMs === 'number' && tr.chainMs > 0 ? `${tr.chainMs} ms` : '超时';
      const overText = typeof tr.overheadMs === 'number' ? `+${tr.overheadMs} ms` : '--';
      const directText = typeof tr.exitDirectMs === 'number' && tr.exitDirectMs > 0 ? `${tr.exitDirectMs} ms` : '直连不通';
      const overLabel =
        typeof tr.overheadMs !== 'number'
          ? '--'
          : tr.overheadMs <= 60
          ? `+${tr.overheadMs} ms · 几乎无感`
          : tr.overheadMs <= 150
          ? `+${tr.overheadMs} ms · 流畅可用`
          : `+${tr.overheadMs} ms · 建议换近中转`;
      const overTone = typeof tr.overheadMs !== 'number' ? 'neutral' : tr.overheadMs <= 60 ? 'good' : tr.overheadMs <= 150 ? 'warning' : 'bad';
      const totalTone = tr.ok ? (tr.chainMs <= 220 ? 'good' : tr.chainMs <= 450 ? 'warning' : 'bad') : 'bad';

      setArrowPill('chainHop1Pill', `第1站 ${entryText}`, tr.entryMs > 0 ? 'good' : 'neutral');
      setArrowPill('chainOverheadPill', `损耗 ${overText}`, overTone);
      setArrowPill('chainTotalPill', `总延迟 ${totalText}`, totalTone);

      $('chainKpiEntry').textContent = entryText;
      $('chainKpiTotal').textContent = totalText;
      $('chainKpiOverhead').textContent = overLabel;
      $('chainKpiDirect').textContent = directText;
      $('chainBenchStatus').className = `status-pill tone-${tr.tone || (tr.ok ? 'good' : 'bad')}`;
      $('chainBenchStatus').textContent = tr.ok ? '实测完成' : '链路异常';
      $('chainBenchSubtitle').textContent = tr.summary || '链式测速完成';

      if (Array.isArray(tr.warnings) && tr.warnings.length) {
        $('chainWarningsBox').hidden = false;
        $('chainWarningsBox').textContent = '优化提示：' + tr.warnings.join('；');
      } else {
        $('chainWarningsBox').hidden = true;
      }
    } else {
      setArrowPill('chainHop1Pill', '单跳 --', 'neutral');
      setArrowPill('chainOverheadPill', '损耗 --', 'neutral');
      setArrowPill('chainTotalPill', '端到端 --', 'neutral');
      $('chainKpiEntry').textContent = '--';
      $('chainKpiTotal').textContent = '--';
      $('chainKpiOverhead').textContent = '--';
      $('chainKpiDirect').textContent = '--';
      $('chainBenchStatus').className = 'status-pill tone-neutral';
      $('chainBenchStatus').textContent = busy ? '测速中' : '待测';
      $('chainWarningsBox').hidden = true;
    }

    // Ranked candidate entry list
    const rankList = $('chainRankList');
    rankList.innerHTML = '';
    if (!store.chainOptimizeResults.length) {
      rankList.innerHTML = `<div class="chain-rank-empty">${
        store.optimizingChain
          ? '正在单实例并发探测多个候选前置中转到该落地节点的真实端到端延迟，请稍候...'
          : '选择「纯净落地」节点后，点击右上角「一键优选最低延迟中转」即可并发实测多个候选入口并按最低延迟排行。'
      }</div>`;
    } else {
      store.chainOptimizeResults.forEach((item, idx) => {
        const row = document.createElement('div');
        row.className = `chain-rank-item${idx === 0 && item.ok ? ' best' : ''}`;
        const msText = item.ok && item.chainMs > 0 ? `${item.chainMs} ms` : '超时';
        const over = typeof item.overheadMs === 'number' ? ` · 损耗 +${item.overheadMs} ms` : '';
        const entryPart = typeof item.entryMs === 'number' && item.entryMs > 0 ? `单跳 ${item.entryMs} ms` : '';
        row.innerHTML = `
          <div class="chain-rank-info">
            <div class="chain-rank-name">${idx === 0 && item.ok ? '🏆 ' : `#${idx + 1} `}${escapeHtml(item.entry)}</div>
            <div class="chain-rank-meta tabular-nums">${escapeHtml([entryPart, `端到端 ${msText}${over}`].filter(Boolean).join(' · '))}</div>
          </div>
          <button class="btn ${idx === 0 && item.ok ? 'btn-primary' : 'btn-secondary'} btn-sm" type="button" ${!item.ok ? 'disabled' : ''}>采用</button>
        `;
        row.querySelector('button').onclick = async () => {
          await saveChainPatch({ entry: item.entry, enabled: true }, { autoReconnect: false });
          store.chainTestResult = {
            ok: item.ok,
            entryMs: item.entryMs,
            chainMs: item.chainMs,
            overheadMs: item.overheadMs,
            exitDirectMs: tr?.exitDirectMs ?? null,
            summary: `已选中最优中转 ${item.entry}（端到端 ${item.chainMs} ms）`,
            tone: 'good',
            warnings: tr?.warnings || [],
          };
          renderAll();
          showToast(`已选用中转「${item.entry}」${store.status.state === 'running' ? '，点击「保存并重连生效」启用' : ''}`, 'good');
        };
        rankList.appendChild(row);
      });
    }

    renderResidentialSection();
  }

  async function importResidentialYaml(id) {
    try {
      const result = id ? await api.extractResidential(id) : await api.importResidentialYaml();
      if (!result) return;
      store.state = result.state;
      const count = result.added.length;
      if (count && store.status.state === 'running') store.pendingReconnect = true;
      renderAll();
      const skipped = result.errors.length;
      showToast(count ? `已导入 ${count} 个住宅节点${skipped ? '，跳过 ' + skipped + ' 个无效节点' : ''}`
        : skipped ? '没有可用的住宅节点，请检查参数和前置代理' : '这些节点已在独立住宅库中', count ? 'good' : 'warning');
    } catch (err) { showToast(err.message || '无法导入住宅 YAML', 'bad'); }
  }

  function renderResidentialSection() {
    const grid = $('residentialNodesGrid');
    const badge = $('residentialCountBadge');
    const exitBar = $('residentialExitResult');
    const checkBtn = $('checkResidentialExitBtn');
    if (!grid) return;

    const nodes = Array.isArray(store.state?.residentialNodes) ? store.state.residentialNodes : [];
    const active = getActiveProfile();
    const cfg = getChainConfig();
    const exits = active?.chainCatalog?.exits || [];
    const shared = exits.filter(e => e.exitProfileId);
    const selected = shared.find(e => sameSource(e, cfg));
    const featured = selected || shared.find(e => e.isResidential) || shared[0];
    $('crossLanding').hidden = !featured;
    if (featured) {
      $('crossLandingName').textContent = featured.name + (featured.isResidential ? ' · 住宅落地' : ' · 跨配置落地');
      $('crossLandingSource').textContent = `来自配置 · ${featured.profileName}　共 ${shared.length} 个可选落地`;
      $('useLanding').textContent = selected ? '更换链式落地' : '直接设为链式落地';
      $('useLanding').onclick = async () => {
        if (selected) return openTargetPicker('chain-exit');
        if (await saveChainPatch(exitPatch(featured))) {
          showToast(featured.isResidential ? '已设为住宅落地，并开启防串 IP 严格模式' : '已设为链式落地', 'good');
        }
      };
      $('extractLanding').hidden = !['socks5', 'http'].includes(featured.type);
      $('extractLanding').onclick = () => importResidentialYaml(featured.exitProfileId);
    }
    const resolvedById = new Map();
    exits.forEach((e) => {
      if (e.isResidential && e.residentialId) resolvedById.set(e.residentialId, e.name);
    });

    if (badge) badge.textContent = `${nodes.length} 个住宅节点`;
    if (checkBtn) {
      checkBtn.disabled = store.checkingResExit || store.status.state !== 'running';
      checkBtn.textContent = store.checkingResExit ? '体检中...' : '出口体检';
    }

    if (exitBar) {
      const r = store.resExitResult;
      if (!r) {
        exitBar.hidden = true;
      } else {
        exitBar.hidden = false;
        const pill = $('resExitStatusPill');
        const ipEl = $('resExitIpText');
        const toggleBtn = $('toggleResExitIpBtn');
        const geoEl = $('resExitGeoText');
        const metaEl = $('resExitMetaText');
        if (r.ok) {
          const viaChain = r.probeRoute === 'chain';
          pill.className = `status-pill ${viaChain && r.strictNoFallback ? 'tone-good' : 'tone-neutral'}`;
          pill.textContent = viaChain && r.isResidentialExit
            ? r.strictNoFallback ? '住宅出口 · 防串保护' : '住宅链式出口'
            : viaChain ? '链式出口' : '当前常规出口';
          ipEl.textContent = store.resExitRevealIp ? r.ip : (r.maskedIp || r.ip);
          toggleBtn.hidden = false;
          toggleBtn.textContent = store.resExitRevealIp ? '隐藏 IP' : '显示完整 IP';
          const geoParts = [r.country, r.region, r.city].filter(Boolean);
          geoEl.textContent = geoParts.join(' · ') || '归属地未知';
          const metaParts = [
            r.isp || r.org ? `ISP/组织：${r.isp || r.org}` : '',
            r.asn ? `ASN：${r.asn}` : '',
            typeof r.latencyMs === 'number' ? `耗时 ${r.latencyMs} ms` : '',
            viaChain
              ? (r.strictNoFallback ? '已实测链式出口 · 严禁回退机房 IP' : '已实测链式出口 · 未开严格防串 IP')
              : '未启用链式代理 · 仅代表常规出口',
          ].filter(Boolean);
          metaEl.textContent = metaParts.join('   ·   ');
        } else {
          pill.className = 'status-pill tone-bad';
          pill.textContent = '体检失败';
          ipEl.textContent = r.error || '未能获取出口信息';
          toggleBtn.hidden = true;
          geoEl.textContent = '';
          metaEl.textContent = '请确认代理已启动且所选节点可正常访问外网。';
        }
      }
    }

    grid.innerHTML = '';
    if (!nodes.length) {
      grid.innerHTML = `<div class="residential-empty">
        独立库为空。可从 YAML 导入或粘贴住宅代理，其他配置中的落地也能直接选用。
      </div>`;
      return;
    }

    nodes.forEach((node) => {
      const resolvedName = resolvedById.get(node.id) || node.name;
      const isCurrentExit = Boolean(
        active && !cfg.exitProfileId && (cfg.exitResidentialId ? cfg.exitResidentialId === node.id : cfg.exit === resolvedName)
      );
      const card = document.createElement('div');
      card.className = `residential-node-card${isCurrentExit ? ' is-exit' : ''}`;
      const protoLabel = String(node.protocol || 'socks5').toUpperCase();
      const udpLabel = node.protocol === 'socks5' ? (node.udp ? 'UDP 开' : 'UDP 关') : '仅 TCP';
      const authLabel = node.hasAuth ? '含认证' : '无认证';
      card.innerHTML = `
        <div class="res-card-head">
          <div class="res-card-title">${escapeHtml(node.name)}</div>
          ${isCurrentExit ? '<span class="status-pill tone-good">当前落地</span>' : ''}
        </div>
        <div class="res-card-badges">
          <span class="inline-tag tone-isp">${escapeHtml(node.ispTag || '静态住宅')}</span>
          <span class="node-type">${escapeHtml(protoLabel)} · ${escapeHtml(udpLabel)}</span>
          <span class="node-type">${escapeHtml(authLabel)}</span>
        </div>
        <div class="res-card-endpoint">${escapeHtml(node.maskedEndpoint || `${node.server}:${node.port}`)}</div>
        ${node.note ? `<div class="res-card-note" title="${escapeHtml(node.note)}">${escapeHtml(node.note)}</div>` : ''}
        <div class="res-card-actions">
          <button class="btn ${isCurrentExit ? 'btn-secondary' : 'btn-primary'} btn-sm" type="button" data-act="use-exit" ${!active ? 'disabled' : ''}>${isCurrentExit ? '已设为落地' : '设为链式落地'}</button>
          <button class="btn btn-secondary btn-sm" type="button" data-act="edit">编辑</button>
          <button class="btn btn-secondary btn-sm" type="button" data-act="delete" style="color:var(--bad-fg);">删除</button>
        </div>
      `;

      card.querySelector('[data-act="use-exit"]').onclick = async () => {
        if (!active) {
          showToast('请先导入一条机场订阅作为第 1 站中转', 'warning');
          return;
        }
        const ok = await saveChainPatch({ exit: resolvedName, exitResidentialId: node.id, strictNoFallback: true });
        if (ok) {
          store.chainTestResult = null;
          showToast(`已将「${resolvedName}」设为链式落地，并自动开启防串 IP 严格模式`, 'good');
        }
      };
      card.querySelector('[data-act="edit"]').onclick = () => openEditResidentialModal(node);
      card.querySelector('[data-act="delete"]').onclick = async () => {
        try {
          const res = await api.deleteResidentialNode(node.id);
          if (res?.state) store.state = res.state;
          if (store.status.state === 'running') store.pendingReconnect = true;
          renderAll();
          showToast(`已删除住宅节点「${node.name}」`, 'neutral');
        } catch (err) {
          showToast(err.message || '删除住宅节点失败', 'bad');
        }
      };

      grid.appendChild(card);
    });
  }

  function syncResEditProtocolFlags() {
    const proto = $('resEditProtocol')?.value || 'socks5';
    const udpEl = $('resEditUdp');
    const tlsEl = $('resEditTls');
    const skipEl = $('resEditSkipVerify');
    if (!udpEl || !tlsEl || !skipEl) return;
    if (proto === 'https') {
      udpEl.checked = false;
      udpEl.disabled = true;
      tlsEl.checked = true;
      tlsEl.disabled = true;
      skipEl.disabled = false;
    } else if (proto === 'http') {
      udpEl.checked = false;
      udpEl.disabled = true;
      tlsEl.checked = false;
      tlsEl.disabled = true;
      skipEl.checked = false;
      skipEl.disabled = true;
    } else {
      udpEl.disabled = false;
      tlsEl.disabled = false;
      if (!tlsEl.checked) skipEl.checked = false;
      skipEl.disabled = !tlsEl.checked;
    }
  }

  function openEditResidentialModal(node = null) {
    store.editingResId = node ? node.id : null;
    $('modalEditResTitle').textContent = node ? '编辑住宅 IP 节点' : '手动添加住宅 IP 节点';
    $('resEditName').value = node?.name || '';
    $('resEditTag').value = node?.ispTag || '双ISP家宽';
    $('resEditProtocol').value = node?.protocol || 'socks5';
    $('resEditServer').value = '';
    $('resEditServer').placeholder = node ? `当前 ${node.maskedEndpoint || '已脱敏'}（留空保持原主机）` : '203.0.113.10';
    $('resEditPort').value = '';
    $('resEditPort').placeholder = node ? '留空保持原端口' : '1080';
    $('resEditUser').value = '';
    $('resEditUser').placeholder = node?.hasAuth ? '已配置认证（留空保持原用户名）' : '无认证可留空';
    $('resEditPass').value = '';
    $('resEditPass').placeholder = node?.hasPassword ? '留空保持原密码不变' : '无认证可留空';
    const clearPassWrap = $('resEditClearPassWrap');
    const clearPassEl = $('resEditClearPass');
    if (clearPassWrap && clearPassEl) {
      clearPassEl.checked = false;
      clearPassWrap.hidden = !(node && node.hasPassword);
    }
    $('resEditUdp').checked = Boolean(node?.udp);
    $('resEditTls').checked = Boolean(node?.tls || node?.protocol === 'https');
    $('resEditSkipVerify').checked = Boolean(node?.skipCertVerify);
    $('resEditNote').value = node?.note || '';
    $('resEditError').hidden = true;
    syncResEditProtocolFlags();
    openModal('modalEditResidential');
    setTimeout(() => $(node ? 'resEditName' : 'resEditServer').focus(), 40);
  }

  function resetResidentialExitView() {
    store.resExitSeq += 1;
    store.checkingResExit = false;
    store.resExitResult = null;
    store.resExitRevealIp = false;
  }

  async function handleCheckResidentialExit() {
    if (store.checkingResExit || store.status.state !== 'running') {
      if (store.status.state !== 'running') showToast('请先启动代理后再执行出口体检', 'warning');
      return;
    }
    const seq = ++store.resExitSeq;
    store.checkingResExit = true;
    store.resExitRevealIp = false;
    renderResidentialSection();
    try {
      const res = await api.checkResidentialExit();
      if (seq !== store.resExitSeq) return;
      store.resExitResult = res;
      showToast(res?.ok ? `出口体检完成 (${res.country || '已定位'} · ${res.latencyMs} ms)` : res?.error || '出口体检失败', res?.ok ? 'good' : 'warning');
    } catch (err) {
      if (seq !== store.resExitSeq) return;
      store.resExitResult = { ok: false, error: err.message || '出口体检失败' };
      showToast(err.message || '出口体检失败', 'bad');
    } finally {
      if (seq === store.resExitSeq) {
        store.checkingResExit = false;
        renderResidentialSection();
      }
    }
  }

  const AI_CONN_HOSTS = [
    'gemini.google.com', 'bard.google.com', 'generativelanguage.googleapis.com',
    'aistudio.google.com', 'ai.google.dev', 'deepmind.google', 'deepmind.com',
    'chatgpt.com', 'openai.com', 'oaistatic.com', 'oaiusercontent.com',
    'claude.ai', 'anthropic.com',
  ];

  function isAiHost(host) {
    const h = String(host || '').toLowerCase();
    return AI_CONN_HOSTS.some((d) => h === d || h.endsWith('.' + d));
  }

  function stopConnPolling() {
    if (store.connTimer !== null) {
      clearInterval(store.connTimer);
      store.connTimer = null;
    }
  }

  function startConnPolling() {
    stopConnPolling();
    refreshConnections({ silent: true });
    store.connTimer = setInterval(() => {
      if (!document.hidden && $('view-connections')?.classList.contains('active') && store.status.state === 'running') {
        refreshConnections({ silent: true });
      }
    }, 1500);
  }

  async function refreshConnections({ silent = false } = {}) {
    if (store.status.state !== 'running' || typeof api?.getConnections !== 'function') {
      store.connSnapshot = { downloadTotal: 0, uploadTotal: 0, connections: [] };
      renderConnectionsView();
      return;
    }
    try {
      const snap = await api.getConnections();
      store.connSnapshot = snap && typeof snap === 'object' ? snap : { downloadTotal: 0, uploadTotal: 0, connections: [] };
      renderConnectionsView();
    } catch (err) {
      if (!silent) showToast(err.message || '获取实时连接失败', 'bad');
    }
  }

  function renderConnectionsView() {
    const listEl = $('connList');
    const emptyEl = $('connsEmptyState');
    const toolbar = $('connsToolbar');
    if (!listEl || !emptyEl) return;

    const running = store.status.state === 'running';
    $('refreshConnsBtn').disabled = !running;
    $('closeAllConnsBtn').disabled = !running;

    const rawConns = Array.isArray(store.connSnapshot?.connections) ? store.connSnapshot.connections : [];
    const navBadge = $('navConnsCount');
    if (navBadge) {
      navBadge.hidden = !running || rawConns.length === 0;
      navBadge.textContent = String(rawConns.length);
    }

    if (!running) {
      listEl.innerHTML = '';
      if (toolbar) toolbar.hidden = true;
      emptyEl.hidden = false;
      $('connsEmptyTitle').textContent = '尚未启动代理';
      $('connsEmptyDesc').textContent = '启动代理后，这里会实时展示当前所有活跃连接、命中规则与实际走哪条节点。';
      $('connKpiActive').textContent = '0';
      $('connKpiChained').textContent = '0';
      $('connKpiAi').textContent = '0';
      $('connKpiTraffic').textContent = '0 B';
      return;
    }

    if (toolbar) toolbar.hidden = false;
    const appliedChain = store.status.appliedSettings?.chain || {};
    const chainMarkers = new Set([appliedChain.chainName, appliedChain.failoverGroup, '链式落地', '链式容灾'].filter(Boolean));

    const normalized = rawConns.map((c) => {
      const meta = c?.metadata || {};
      const host = meta.host || meta.destinationIP || '未知目标';
      const chains = Array.isArray(c?.chains) ? c.chains : [];
      const exitNode = chains[0] || '';
      const isChained = chains.some((ch) => chainMarkers.has(ch));
      const isDirect = exitNode === 'DIRECT' || chains.includes('DIRECT');
      const isAi = isAiHost(host);
      const up = Number(c?.upload) || 0;
      const down = Number(c?.download) || 0;
      return {
        id: String(c?.id || ''),
        host,
        dstPort: meta.destinationPort || '',
        network: String(meta.network || 'tcp').toUpperCase(),
        process: meta.process || meta.processPath?.split(/[\\/]/).pop() || '',
        rule: [c?.rule, c?.rulePayload].filter(Boolean).join(' · ') || 'MATCH',
        chains,
        exitNode,
        isChained,
        isDirect,
        isAi,
        up,
        down,
        total: up + down,
      };
    });

    const chainedCount = normalized.filter((c) => c.isChained).length;
    const aiCount = normalized.filter((c) => c.isAi).length;
    const totalTraffic = (Number(store.connSnapshot?.downloadTotal) || 0) + (Number(store.connSnapshot?.uploadTotal) || 0);

    $('connKpiActive').textContent = String(normalized.length);
    $('connKpiChained').textContent = String(chainedCount);
    $('connKpiAi').textContent = String(aiCount);
    $('connKpiTraffic').textContent = formatBytes(totalTraffic);

    const q = store.connSearch.trim().toLowerCase();
    let visible = normalized.filter((item) => {
      if (store.connFilter === 'chained' && !item.isChained) return false;
      if (store.connFilter === 'ai' && !item.isAi) return false;
      if (store.connFilter === 'direct' && !item.isDirect) return false;
      if (!q) return true;
      return (
        item.host.toLowerCase().includes(q) ||
        item.process.toLowerCase().includes(q) ||
        item.rule.toLowerCase().includes(q) ||
        item.chains.join(' ').toLowerCase().includes(q)
      );
    });
    visible.sort((a, b) => b.total - a.total);
    $('connsCountMeta').textContent = `${visible.length} / ${normalized.length} 条连接`;

    if (!visible.length) {
      listEl.innerHTML = '';
      emptyEl.hidden = false;
      $('connsEmptyTitle').textContent = normalized.length ? '当前筛选条件下没有连接' : '当前暂无活跃连接';
      $('connsEmptyDesc').textContent = normalized.length
        ? '可尝试清空搜索关键字或切换上方筛选标签。'
        : '打开浏览器访问网页或 Gemini 后，连接会实时出现在这里。';
      return;
    }

    emptyEl.hidden = true;
    listEl.innerHTML = '';
    visible.slice(0, 120).forEach((item) => {
      const row = document.createElement('div');
      row.className = `conn-row${item.isChained ? ' is-chained' : ''}`;
      const tags = [];
      if (item.isChained) tags.push('<span class="inline-tag tone-good">链式出口</span>');
      if (item.isAi) tags.push('<span class="inline-tag tone-neutral">AI</span>');
      if (item.isDirect) tags.push('<span class="inline-tag tone-neutral">直连</span>');
      const pathText = item.chains.length ? [...item.chains].reverse().join(' → ') : item.exitNode || '-';
      row.innerHTML = `
        <div class="conn-main">
          <div class="conn-host-line">
            <span class="conn-host" title="${escapeHtml(item.host)}">${escapeHtml(item.host)}${item.dstPort ? `:${escapeHtml(item.dstPort)}` : ''}</span>
            ${tags.join('')}
          </div>
          <div class="conn-sub">
            <span class="node-type">${escapeHtml(item.network)}</span>
            ${item.process ? `<span>进程：${escapeHtml(item.process)}</span>` : ''}
          </div>
        </div>
        <div class="conn-route">
          <div class="conn-chain-path" title="${escapeHtml(pathText)}">${escapeHtml(pathText)}</div>
          <div class="conn-rule" title="${escapeHtml(item.rule)}">规则：${escapeHtml(item.rule)}</div>
        </div>
        <div class="conn-right">
          <div class="conn-bytes tabular-nums">
            <div>↓ ${escapeHtml(formatBytes(item.down))}</div>
            <div>↑ ${escapeHtml(formatBytes(item.up))}</div>
          </div>
          <button class="btn btn-secondary btn-sm" type="button">断开</button>
        </div>
      `;
      row.querySelector('button').onclick = async () => {
        try {
          await api.closeConnection(item.id);
          await refreshConnections({ silent: true });
          showToast(`已断开 ${item.host}`, 'neutral');
        } catch (err) {
          showToast(err.message || '断开连接失败', 'bad');
        }
      };
      listEl.appendChild(row);
    });
  }

  function renderProfilesView() {
    const list = $('profilesList');
    const empty = $('profilesEmptyState');
    const profiles = store.state.profiles || [];

    if (!profiles.length) {
      list.innerHTML = '';
      empty.hidden = false;
      return;
    }
    empty.hidden = true;
    list.innerHTML = '';

    profiles.forEach((p) => {
      const isActive = p.id === store.state.activeId;
      const quota = p.quota;
      const pct = quota && typeof quota.ratio === 'number' ? Math.max(0, Math.min(100, Math.round(quota.ratio * 100))) : 0;
      const qTone = quota?.tone || 'neutral';

      const card = document.createElement('div');
      card.className = `profile-card${isActive ? ' active' : ''}`;
      card.innerHTML = `
        <div class="profile-head">
          <div>
            <h3 class="profile-title">${escapeHtml(p.name)}</h3>
            <div class="profile-meta">${p.url ? 'HTTPS 订阅' : '本地 YAML 文件'}${p.quotaTime ? ` · 更新于 ${new Date(p.quotaTime).toLocaleString()}` : ''}</div>
          </div>
          <span class="status-pill ${isActive ? 'tone-good' : 'tone-neutral'}">${isActive ? '当前使用' : '备用'}</span>
        </div>
        ${
          quota && quota.hasQuota
            ? `
          <div class="quota-box">
            <div class="quota-top">
              <span>${escapeHtml(quota.display)}</span>
              <span class="tabular-nums">${pct}% 已用</span>
            </div>
            <div class="quota-bar"><div class="quota-fill tone-${qTone}" style="width:${pct}%"></div></div>
            ${quota.details ? `<div class="quota-details">${escapeHtml(quota.details)}</div>` : ''}
          </div>
        `
            : quota && quota.display
            ? `<div class="quota-box"><div class="quota-details">${escapeHtml(quota.display)}</div></div>`
            : ''
        }
        ${p.residentialCount ? `<div class="profile-landing"><span class="inline-tag tone-isp">含住宅落地 · ${p.residentialCount}</span>无需切换到此配置，在其他订阅的链式代理中可直接选用。</div>` : ''}
        <div class="profile-actions">
          ${p.canExtract ? '<button class="btn btn-secondary btn-sm" data-act="extract">提取到住宅库</button>' : ''}
          ${!isActive ? '<button class="btn btn-primary btn-sm" data-act="activate">设为当前</button>' : ''}
          ${p.url ? '<button class="btn btn-secondary btn-sm" data-act="refresh">更新订阅</button>' : ''}
          <button class="btn btn-secondary btn-sm" data-act="rename">重命名</button>
          <button class="btn btn-secondary btn-sm" data-act="delete" style="color:var(--bad-fg);">删除</button>
        </div>
      `;

      const extractBtn = card.querySelector('[data-act="extract"]');
      if (extractBtn) extractBtn.onclick = () => importResidentialYaml(p.id);
      const activateBtn = card.querySelector('[data-act="activate"]');
      if (activateBtn) {
        activateBtn.onclick = async () => {
          try {
            const nextState = await api.setActiveProfile(p.id);
            if (nextState) store.state = nextState;
            if (store.status.state === 'running') store.pendingReconnect = true;
            renderAll();
            showToast(`已切换至「${p.name}」${store.status.state === 'running' ? '，可点击重连生效' : ''}`, 'good');
          } catch (err) {
            showToast(err.message || '切换配置失败', 'bad');
          }
        };
      }

      const refreshBtn = card.querySelector('[data-act="refresh"]');
      if (refreshBtn) {
        refreshBtn.onclick = async () => {
          refreshBtn.disabled = true;
          refreshBtn.textContent = '更新中...';
          try {
            const nextState = await api.importSubscription({ existingId: p.id, name: p.name });
            if (nextState) store.state = nextState;
            if ((isActive || getChainConfig().exitProfileId === p.id || getGeminiTarget()?.exitProfileId === p.id) &&
                store.status.state === 'running') store.pendingReconnect = true;
            renderAll();
            showToast(`「${p.name}」订阅已更新`, 'good');
          } catch (err) {
            showToast(err.message || '订阅更新失败', 'bad');
          } finally {
            refreshBtn.disabled = false;
            refreshBtn.textContent = '更新订阅';
          }
        };
      }

      card.querySelector('[data-act="rename"]').onclick = () => {
        store.pendingRenameProfileId = p.id;
        $('renameProfileInput').value = p.name;
        $('renameFormError').hidden = true;
        openModal('modalRename');
        setTimeout(() => $('renameProfileInput').focus(), 40);
      };

      card.querySelector('[data-act="delete"]').onclick = () => {
        store.pendingDeleteProfileId = p.id;
        const referenced = Object.values(store.state.chainConfigs || {}).some(c => c.enabled && c.exitProfileId === p.id);
        $('confirmDeleteText').textContent = `确定要删除配置「${p.name}」吗？该配置的本地 YAML 将一并移除。` +
          (referenced ? '使用该配置落地的链路将失效，严格模式会阻断连接。' : '');
        openModal('modalConfirmDelete');
      };

      list.appendChild(card);
    });
  }

  function renderSettingsView() {
    const settings = getSettings();
    const s = store.status;
    const tMode = getTakeoverMode(settings);
    const isTun = tMode === 'tun';

    $('settingsReconnectBtn').hidden = !(s.state === 'running' && store.pendingReconnect);

    document.querySelectorAll('#settingsTakeoverGrid .takeover-card').forEach((btn) => {
      const isActive = btn.dataset.takeover === tMode;
      btn.classList.toggle('active', isActive);
      btn.setAttribute('aria-checked', String(isActive));
    });
    $('tunElevTag').hidden = Boolean(store.elevated);
    $('tunReadyTag').hidden = !store.elevated;
    $('settingsTunAdminPrompt').hidden = !(isTun && !store.elevated);

    $('optStrictRoute').checked = Boolean(settings.strictRoute);
    $('optStrictRoute').disabled = !isTun;
    $('strictRouteRow').classList.toggle('dimmed', !isTun);
    $('strictRouteTunOnlyTag').hidden = isTun;

    const stackVal = settings.tunStack || 'mixed';
    const stackBlock = $('tunStackBlock');
    if (stackBlock) {
      stackBlock.classList.toggle('dimmed', !isTun);
      $('tunStackOnlyTag').hidden = isTun;
      document.querySelectorAll('#tunStackSegment .seg-btn').forEach((btn) => {
        btn.classList.toggle('active', btn.dataset.stack === stackVal);
        btn.disabled = !isTun;
      });
    }
    if ($('optTcpConcurrent')) $('optTcpConcurrent').checked = settings.tcpConcurrent !== false;
    if ($('optUnifiedDelay')) $('optUnifiedDelay').checked = settings.unifiedDelay !== false;

    $('optIpv6').checked = Boolean(settings.ipv6);
    if ($('optAntigravityPreset')) $('optAntigravityPreset').checked = settings.antigravityPreset !== false;
    $('optBlockQuic').checked = settings.blockQuic !== false;
    if ($('optResidentialGuard')) $('optResidentialGuard').checked = settings.residentialGuard !== false;

    const forceDnsHijack = isTun && (Boolean(settings.privacyDns) || !settings.customDns);
    $('optDnsHijack').checked = forceDnsHijack || settings.dnsHijack !== false;
    $('optDnsHijack').disabled = !isTun || forceDnsHijack;
    $('dnsHijackRow').classList.toggle('dimmed', !isTun);
    $('dnsHijackTunOnlyTag').hidden = isTun && !forceDnsHijack;
    $('dnsHijackTunOnlyTag').textContent = !isTun ? '仅虚拟网卡模式生效' : 'Fake-IP / 隐私 DNS 自动接管';

    $('optPrivacyDns').checked = Boolean(settings.privacyDns);
    $('optCustomDns').checked = Boolean(settings.customDns);

    // Privacy DNS subblock
    const privacyOn = Boolean(settings.privacyDns);
    const provider = settings.privacyProvider || 'auto';
    $('privacyProviderBlock').hidden = !privacyOn;
    document.querySelectorAll('#privacyProviderSegment .seg-btn').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.provider === provider);
    });
    $('cfChinaWarning').hidden = !(privacyOn && provider === 'cf');
    $('dnsTargetValue').textContent = getDnsTarget() || '加密直连';

    // Dim custom DNS while privacy DNS is active
    $('customDnsRow').classList.toggle('dimmed', privacyOn);
    $('customDnsPausedTag').hidden = !privacyOn;
    $('optCustomDns').disabled = privacyOn;

    // Live DNS summary footer strip (keeps card visually full and aligned)
    const dnsModeEl = $('dnsSummaryMode');
    const dnsNoteEl = $('dnsSummaryNote');
    if (dnsModeEl && dnsNoteEl) {
      dnsModeEl.textContent = formatDnsModeLabel(settings, s.dohState);
      if (privacyOn) {
        dnsNoteEl.textContent = `当前启用 DoH 加密引导（出口：${getDnsTarget() || '加密直连'}）；订阅刷新与节点解析均不回退明文系统 DNS。`;
      } else if (settings.customDns) {
        dnsNoteEl.textContent = '已启用自定义 DNS YAML 覆写；如开启隐私 DNS，将自动优先采用加密 DoH 策略。';
      } else {
        dnsNoteEl.textContent = isTun
          ? '虚拟网卡模式下已自动接管 TUN 53 端口（UDP/TCP）并启用 Fake-IP 本地豁免；如需防运营商污染可开启上方隐私 DNS。'
          : '系统代理模式下由内核按订阅默认 DNS 解析；如需防 DNS 污染可开启上方隐私 DNS。';
      }
    }

    // Theme cards & auto-launch
    applyTheme(settings.themeMode || 'system');
    if ($('optAutoLaunch')) $('optAutoLaunch').checked = Boolean(settings.autoLaunch);

    // Diagnostics KV
    $('diagVersion').textContent = `v${store.version}`;
    $('diagPlatform').textContent = `${store.platform} (${store.arch})`;
    $('diagMixedPort').textContent = s.state === 'running' ? `127.0.0.1:${s.mixedPort || 7890}` : '未监听';
    $('diagDohState').textContent = s.dohState
      ? s.dohState.ok
        ? `正常 (${s.dohState.provider || 'auto'})`
        : `失败 (${s.dohState.errorCode || 'ERR'})`
      : settings.privacyDns
      ? '待启动引导'
      : '未启用';
  }

  // ==================== ACTIONS ====================
  async function patchSettings(patch, { autoReconnect = false, throwOnError = false } = {}) {
    try {
      const nextState = await api.updateSettings(patch);
      if (nextState) store.state = nextState;

      const networkKeys = [
        'takeoverMode',
        'systemProxy',
        'tunMode',
        'tunStack',
        'tcpConcurrent',
        'unifiedDelay',
        'strictRoute',
        'ipv6',
        'antigravityPreset',
        'blockQuic',
        'residentialGuard',
        'dnsHijack',
        'privacyDns',
        'privacyProvider',
        'customDns',
        'customDnsYaml',
      ];
      const touchesNetwork = Object.keys(patch).some((k) => networkKeys.includes(k));
      if (touchesNetwork && store.status.state === 'running') {
        store.pendingReconnect = true;
      }

      renderAll();

      if (autoReconnect && (store.status.state === 'running' || store.status.state === 'error')) {
        await handleReconnect();
      }
      return true;
    } catch (err) {
      showToast(err.message || '保存设置失败', 'bad');
      renderAll();
      if (throwOnError) throw err;
      return false;
    }
  }

  async function handleTakeoverSwitch(nextMode) {
    if (nextMode === getTakeoverMode()) return;
    if (nextMode === 'tun' && !store.elevated) {
      await patchSettings({ takeoverMode: 'tun' });
      showToast('已选为虚拟网卡模式：请点击「以管理员身份重启」以启用 TUN 网卡', 'warning');
      return;
    }
    const wasRunning = store.status.state === 'running';
    await patchSettings({ takeoverMode: nextMode }, { autoReconnect: wasRunning });
    if (!wasRunning) {
      showToast(`已切换至：${nextMode === 'tun' ? '虚拟网卡模式 (TUN)' : '系统代理模式'}`, 'good');
    }
  }

  async function handleRelaunchAsAdmin() {
    if (typeof api?.relaunchAsAdmin !== 'function') {
      showToast('当前环境不支持一键提权重启，请右键以管理员身份运行程序', 'warning');
      return;
    }
    try {
      await api.relaunchAsAdmin();
      showToast('正在以管理员身份重启...', 'good');
    } catch (err) {
      showToast(err.message || '管理员提权重启已取消', 'warning');
    }
  }

  async function handlePowerToggle() {
    const state = store.status.state;
    if (state === 'starting' || state === 'stopping') return;

    if (state === 'running') {
      try {
        await api.disconnect();
        store.pendingReconnect = false;
        store.groups = [];
        store.sessionBytes = 0;
        if (speedChart) speedChart.reset();
        $('downSpeedText').textContent = '0 B/s';
        $('upSpeedText').textContent = '0 B/s';
        $('sessionTotalText').textContent = '本次 0 B';
        showToast('代理已断开，系统代理已恢复', 'neutral');
      } catch (err) {
        showToast(err.message || '断开失败', 'bad');
      }
      return;
    }

    if (!getActiveProfile()) {
      showToast('请先导入一条订阅配置或本地 YAML', 'warning');
      switchView('profiles');
      openModal('modalImportSub');
      return;
    }

    if (!store.coreAvailable) {
      showToast('Mihomo 内核缺失，请先运行 fetch-core 脚本', 'bad');
      return;
    }

    try {
      store.status = { ...store.status, state: 'starting', lastError: '' };
      renderAll();
      await api.connect();
      store.pendingReconnect = false;
      store.googleCheck = null;
      await loadGroups({ silent: true });
      showToast('代理已启动', 'good');
    } catch (err) {
      store.status = { ...store.status, state: 'error', lastError: err.message || '启动失败' };
      renderAll();
      showToast(err.message || '启动失败', 'bad');
    }
  }

  async function handleReconnect() {
    try {
      store.status = { ...store.status, state: 'starting', lastError: '' };
      renderAll();
      await api.reconnect();
      store.pendingReconnect = false;
      await loadGroups({ silent: true });
      showToast('已重新连接并应用最新配置', 'good');
    } catch (err) {
      store.status = { ...store.status, state: 'error', lastError: err.message || '重连失败' };
      renderAll();
      showToast(err.message || '重连失败', 'bad');
    }
  }

  async function loadGroups({ silent = false } = {}) {
    if (store.status.state !== 'running') return;
    try {
      const groups = await api.getGroups();
      store.groups = Array.isArray(groups) ? groups : [];
      renderAll();
    } catch (err) {
      if (!silent) showToast(err.message || '获取策略组失败', 'bad');
    }
  }

  async function handleSelectNode(group, node) {
    try {
      const res = await api.selectNode(group, node);
      if (!res || res.ok === false) {
        await loadGroups({ silent: true });
        showToast(`节点「${node}」已失效，列表已刷新`, 'warning');
        return;
      }
      const targetGroup = store.groups.find((g) => g.name === group);
      if (targetGroup) targetGroup.now = node;
      resetResidentialExitView();
      renderAll();
      showToast(`已切换「${group}」→ ${node}`, 'good');
    } catch (err) {
      showToast(err.message || '切换节点失败', 'bad');
    }
  }

  async function handleTestAllDelays() {
    const activeGroup = store.groups.find((g) => g.name === store.selectedGroupName) || store.groups[0];
    if (!activeGroup || store.testingAllDelays) return;
    store.testingAllDelays = true;
    renderNodesView();
    try {
      const delays = await api.testAllDelays(activeGroup.name);
      if (delays && typeof delays === 'object') {
        (activeGroup.proxies || []).forEach((p) => {
          if (Object.prototype.hasOwnProperty.call(delays, p.name)) {
            p.delay = delays[p.name];
          }
        });
      }
      showToast(`「${activeGroup.name}」延迟测试完成`, 'good');
    } catch (err) {
      showToast(err.message || '批量测速失败', 'bad');
    } finally {
      store.testingAllDelays = false;
      renderNodesView();
    }
  }

  async function handleCheckGoogleWeb() {
    if (store.checkingGoogle || store.status.state !== 'running') return;
    const seq = ++store.googleCheckSeq;
    const startPort = store.status.mixedPort;
    store.checkingGoogle = true;
    renderDashboard();
    try {
      const res = await api.checkGoogleWeb();
      if (seq !== store.googleCheckSeq || store.status.state !== 'running' || store.status.mixedPort !== startPort) {
        return;
      }
      store.googleCheck = res;
      showToast(res.ok ? `Google 连通正常 (${res.latencyMs || '-'} ms)` : res.summary || 'Google 连通异常', res.ok ? 'good' : 'warning');
    } catch (err) {
      if (seq !== store.googleCheckSeq) return;
      store.googleCheck = { ok: false, summary: '检测失败', detail: err.message || '网络异常', tone: 'bad' };
      showToast(err.message || '检测失败', 'bad');
    } finally {
      if (seq === store.googleCheckSeq) {
        store.checkingGoogle = false;
        renderDashboard();
      }
    }
  }

  // ==================== LINE TEST MODAL ====================
  function openLineTestModal(group, node) {
    if (store.status.state !== 'running') {
      showToast('请先启动代理后再进行线路测试', 'warning');
      return;
    }
    store.lineTestSeq += 1;
    store.activeLineTest = { group, node };
    $('lineTestTargetText').textContent = `${group} → ${node}`;
    $('lineTestStatusPill').className = 'status-pill tone-neutral';
    $('lineTestStatusPill').textContent = '就绪';
    $('lineTestProgressText').textContent = '请选择上方测试项目开始';
    $('lineTestMetrics').hidden = true;
    $('lineTestMetrics').innerHTML = '';
    $('lineTestDetail').hidden = true;
    $('lineTestDetail').textContent = '';
    openModal('modalLineTest');
  }

  async function runLineTest(mode) {
    if (!store.activeLineTest) return;
    const { group, node } = store.activeLineTest;
    const seq = ++store.lineTestSeq;
    const cards = document.querySelectorAll('.test-action-card');
    cards.forEach((c) => (c.disabled = true));

    $('lineTestStatusPill').className = 'status-pill tone-warning';
    $('lineTestStatusPill').textContent = '测试中';
    $('lineTestProgressText').textContent =
      mode === 'latency'
        ? '正在执行 3 次 HTTPS 延迟探针...'
        : mode === 'bandwidth'
        ? '正在执行 Cloudflare 4 MiB 下行 / 2 MiB 上行测速...'
        : '正在通过该线路检测 Google HTTPS...';
    $('lineTestMetrics').hidden = true;
    $('lineTestDetail').hidden = true;

    try {
      const res = await api.testNode({ group, node, mode });
      if (seq !== store.lineTestSeq || !store.activeLineTest || store.activeLineTest.group !== group || store.activeLineTest.node !== node) {
        return;
      }
      const ok = res && (res.ok !== false);
      $('lineTestStatusPill').className = `status-pill tone-${ok ? 'good' : 'bad'}`;
      $('lineTestStatusPill').textContent = ok ? '完成' : '异常';
      $('lineTestProgressText').textContent = res?.summary || (ok ? '测试完成' : '测试失败');

      const metrics = [];
      if (typeof res?.latencyMs === 'number' && res.latencyMs > 0) {
        metrics.push({ label: '中位延迟', value: `${res.latencyMs} ms` });
      }
      if (typeof res?.downMbps === 'number') {
        metrics.push({ label: '下行带宽', value: `${res.downMbps.toFixed(1)} Mbps` });
      }
      if (typeof res?.upMbps === 'number') {
        metrics.push({ label: '上行带宽', value: `${res.upMbps.toFixed(1)} Mbps` });
      }
      if (res?.status) {
        metrics.push({ label: 'HTTP 状态', value: String(res.status) });
      }

      if (metrics.length) {
        $('lineTestMetrics').hidden = false;
        $('lineTestMetrics').innerHTML = metrics
          .map((m) => `<div class="test-metric-box"><span>${escapeHtml(m.label)}</span><strong class="tabular-nums">${escapeHtml(m.value)}</strong></div>`)
          .join('');
      }

      const detailParts = [];
      if (Array.isArray(res?.samples) && res.samples.length) {
        detailParts.push(`3 次探针采样：${res.samples.map((v) => `${v} ms`).join(' / ')}`);
      }
      if (res?.detail || res?.error) {
        detailParts.push(res.detail || res.error);
      }
      if (detailParts.length) {
        $('lineTestDetail').hidden = false;
        $('lineTestDetail').textContent = detailParts.join('\n');
      }

      if (res?.summary) {
        store.state.lastTestSummary = `${node} · ${res.summary}`;
        renderDashboard();
      }
    } catch (err) {
      if (seq !== store.lineTestSeq) return;
      $('lineTestStatusPill').className = 'status-pill tone-bad';
      $('lineTestStatusPill').textContent = '失败';
      $('lineTestProgressText').textContent = err.message || '线路测试失败';
    } finally {
      if (seq === store.lineTestSeq) {
        cards.forEach((c) => (c.disabled = false));
      }
    }
  }

  // ==================== CHAINED PROXY ACTIONS ====================
  async function saveChainPatch(patch, { autoReconnect = false } = {}) {
    if (!getActiveProfile()) {
      showToast('请先导入订阅配置', 'warning');
      return false;
    }
    try {
      const nextState = await api.setChainConfig(patch);
      if ('exit' in patch || 'entry' in patch) {
        store.chainTestResult = null;
        if ('exit' in patch) store.chainOptimizeResults = [];
      }
      if (nextState) store.state = nextState;
      resetResidentialExitView();
      if (store.status.state === 'running') store.pendingReconnect = true;
      renderAll();
      if (autoReconnect && store.status.state === 'running') {
        await handleReconnect();
      }
      return true;
    } catch (err) {
      showToast(err.message || '链式配置校验失败', 'bad');
      renderAll();
      return false;
    }
  }

  async function handleTestChain() {
    const cfg = getChainConfig();
    if (!cfg.entry || !cfg.exit) {
      showToast('请先选择前置中转节点与纯净落地节点', 'warning');
      return;
    }
    store.testingChain = true;
    renderChainView();
    try {
      const res = await api.testChain({ entry: cfg.entry, exit: cfg.exit, ...sourceRef(cfg), optimizeMux: cfg.optimizeMux });
      store.chainTestResult = res;
      showToast(res?.summary || (res?.ok ? '链式测速完成' : '链式测速异常'), res?.ok ? 'good' : 'warning');
    } catch (err) {
      store.chainTestResult = { ok: false, summary: err.message || '链式测速失败', tone: 'bad' };
      showToast(err.message || '链式测速失败', 'bad');
    } finally {
      store.testingChain = false;
      renderAll();
    }
  }

  async function handleOptimizeChainEntry() {
    const cfg = getChainConfig();
    if (!cfg.exit) {
      showToast('请先选择一个「纯净落地」节点', 'warning');
      return;
    }
    store.optimizingChain = true;
    store.chainOptimizeResults = [];
    renderChainView();
    try {
      const res = await api.optimizeChainEntry({ exit: cfg.exit, ...sourceRef(cfg), maxCandidates: 6, optimizeMux: cfg.optimizeMux });
      store.chainOptimizeResults = Array.isArray(res?.results) ? res.results : [];
      if (res?.bestEntry) {
        await saveChainPatch({ entry: res.bestEntry }, { autoReconnect: false });
        store.chainTestResult = {
          ok: true,
          entryMs: res.results?.[0]?.entryMs ?? null,
          chainMs: res.bestChainMs,
          overheadMs: res.bestOverheadMs ?? null,
          exitDirectMs: null,
          summary: `最优中转：${res.bestEntry} · 端到端 ${res.bestChainMs} ms`,
          tone: 'good',
          warnings: [],
        };
        showToast(`已自动选出最低延迟中转：${res.bestEntry} (${res.bestChainMs} ms)`, 'good');
      } else {
        showToast('候选前置中转均未测通，请检查订阅节点状态', 'warning');
      }
    } catch (err) {
      showToast(err.message || '中转优选失败', 'bad');
    } finally {
      store.optimizingChain = false;
      renderAll();
    }
  }

  // ==================== TARGET PICKER (GEMINI / DNS / CHAIN) ====================
  function openTargetPicker(mode) {
    if (!getActiveProfile()) {
      showToast('请先导入订阅配置', 'warning');
      return;
    }
    store.activePickerMode = mode;
    const titles = {
      gemini: ['选择 Gemini 出口目标', '将 13 条 Gemini 核心域名优先路由至指定策略组或节点'],
      dns: ['选择隐私 DNS 出口', '仅影响网站解析器，不影响节点域名加密引导'],
      'chain-entry': ['选择前置中转节点 (Entry)', '作为第 1 跳高速入口连接纯净落地节点（支持节点或策略组）'],
      'chain-exit': ['选择链式落地', '直接选用其他配置中的节点，无需切换订阅。住宅落地将自动开启防串 IP 严格模式。'],
    };
    const [t, sub] = titles[mode] || ['选择目标', ''];
    $('modalTargetTitle').textContent = t;
    $('modalTargetSub').textContent = sub;
    $('targetSearchInput').placeholder = mode === 'chain-exit' || mode === 'gemini' ? '搜索节点或来源配置' : '搜索节点或策略组';
    $('targetSearchInput').value = '';
    pickerOptionsCache = { key: '', catalogRef: null, options: [] };
    renderTargetPickerList('');
    openModal('modalTargetPicker');
    setTimeout(() => $('targetSearchInput').focus(), 40);
  }

  function collectTargetOptions(mode) {
    const active = getActiveProfile();
    if (!active) return [];
    const cfg = getChainConfig();
    const { entries = [], exits = [] } = active.chainCatalog || {};
    if (mode === 'chain-entry') return entries.filter(e => cfg.exitProfileId || e.name !== cfg.exit);
    if (mode === 'chain-exit') return exits.filter(e => e.exitProfileId || e.name !== cfg.entry);
    const targets = mode === 'dns' ? active.dnsTargets || [] : active.geminiTargets || [];
    const local = new Map(exits.filter(e => !e.exitProfileId).map(e => [e.name, e]));
    const items = targets.filter(name => name !== 'GLOBAL').map(name => local.get(name) || { name });
    return mode === 'dns' ? items : [...items, ...exits.filter(e => e.exitProfileId)];
  }

  function renderTargetPickerList(filterText, { resetLimit = true } = {}) {
    if (resetLimit) pickerRenderLimit = 150;
    const mode = store.activePickerMode;
    const isGemini = mode === 'gemini';
    const isDns = mode === 'dns';
    const cfg = getChainConfig();
    const active = getActiveProfile();
    const current = isGemini ? getGeminiTarget() : isDns ? getDnsTarget() : mode === 'chain-entry' ? cfg.entry : cfg.exit;
    const list = $('targetPickerList');
    const q = (filterText || '').trim().toLowerCase();

    const baseOpts = isGemini
      ? [{ value: '', label: '跟随主规则（默认）', searchKey: '跟随主规则 默认' }]
      : isDns
      ? [{ value: '', label: '加密直连（默认）', searchKey: '加密直连 默认' }]
      : [];

    const currentSource = isGemini ? current : mode === 'chain-exit' ? cfg : null;
    const catalogRef = active?.chainCatalog || null;
    const catalogKey = `${mode}|${active?.id || ''}|${cfg.entry}|${cfg.exit}|${cfg.exitProfileId || ''}|${cfg.exitResidentialId || ''}`;
    let taggedOpts;
    if (pickerOptionsCache.key === catalogKey && pickerOptionsCache.catalogRef === catalogRef && catalogRef !== null) {
      taggedOpts = pickerOptionsCache.options;
    } else {
      taggedOpts = collectTargetOptions(mode).map(item => {
        const { name, isResidential, recommendedRole, residentialId, exitProfileId, information } = item;
        const recommended = recommendedRole === (mode === 'chain-entry' ? 'entry' : 'exit');
        const grouped = mode === 'chain-exit' || isGemini;
        let group = '', priority = 0, recLabel = '', recTone = '';
        if (information) {
          priority = -1;
          group = '订阅信息';
        } else if (grouped && residentialId) {
          group = '独立 ISP 住宅库';
          priority = 4;
          recLabel = item.ispTag || '住宅';
          recTone = 'tone-isp';
        } else if (exitProfileId) {
          group = '其他配置中的落地';
          priority = isResidential ? 3 : 2;
          recLabel = '来自配置 · ' + item.profileName;
          recTone = isResidential ? 'tone-isp' : 'tone-neutral';
        } else if (mode === 'chain-exit') {
          group = recommended ? '当前订阅推荐落地' : '其他节点';
          priority = recommended ? 1 : 0;
        } else if (mode === 'chain-entry' && recommended) {
          priority = 1;
          recLabel = '推荐中转';
          recTone = 'tone-good';
        } else if (isGemini) group = '当前配置';
        return { item, value: name, label: name, group, recLabel, recTone, priority, isResidential,
          searchKey: `${name} ${recLabel} ${group}`.toLowerCase() };
      }).sort((a, b) => b.priority - a.priority);
      pickerOptionsCache = { key: catalogKey, catalogRef, options: taggedOpts };
    }

    const options = q
      ? [...baseOpts, ...taggedOpts].filter((opt) => opt.searchKey.includes(q))
      : [...baseOpts, ...taggedOpts];

    if (!options.length) {
      list.innerHTML = '';
      list.textContent = q ? '未找到匹配项，请更换关键词' : '没有可选节点，请先导入含节点的配置';
      return;
    }
    const visible = options.length > pickerRenderLimit ? options.slice(0, pickerRenderLimit) : options;
    const frag = document.createDocumentFragment();
    let lastGroup = '';
    visible.forEach((opt) => {
      if (opt.group && opt.group !== lastGroup) {
        const heading = document.createElement('div');
        heading.className = 'picker-group';
        heading.textContent = lastGroup = opt.group;
        frag.appendChild(heading);
      }
      const chosen = mode === 'chain-exit' && opt.item?.residentialId && cfg.exitResidentialId
        ? opt.item.residentialId === cfg.exitResidentialId
        : sameSource(opt.item, currentSource) && opt.value === (current?.exitProxyName || current);
      const btn = document.createElement('button');
      btn.className = `picker-item${chosen ? ' active' : ''}`;
      btn.setAttribute('aria-pressed', String(chosen));
      const tagHtml = opt.recLabel ? `<span class="picker-rec-tag ${opt.recTone}">${escapeHtml(opt.recLabel)}</span>` : '';
      btn.innerHTML = `<span class="picker-item-left">${tagHtml}<span>${escapeHtml(opt.label)}</span></span>${chosen ? '<span>已选</span>' : ''}`;
      btn.onclick = async () => {
        try {
          if (mode === 'chain-entry' || mode === 'chain-exit') {
            const patch = mode === 'chain-entry'
              ? { entry: opt.value }
              : exitPatch(opt.item);
            const ok = await saveChainPatch(patch);
            if (ok) {
              store.chainTestResult = null;
              closeAllModals();
              showToast(
                mode === 'chain-exit' && opt.isResidential
                  ? `已选用 ISP 住宅落地「${opt.label}」，并自动开启防串 IP 严格模式`
                  : `已设置${mode === 'chain-entry' ? '前置中转' : '纯净落地'}：${opt.label}`,
                'good'
              );
            }
            return;
          }
          const nextState = isGemini ? await api.setGeminiTarget(opt.item?.exitProfileId ? sourceRef(opt.item) : opt.value) : await api.setDnsTarget(opt.value);
          if (nextState) store.state = nextState;
          if (store.status.state === 'running') store.pendingReconnect = true;
          closeAllModals();
          renderAll();
          showToast(
            `${isGemini ? 'Gemini 出口' : '隐私 DNS 出口'}已设为「${opt.label}」${
              store.status.state === 'running' ? '，重连后生效' : ''
            }`,
            'good'
          );
        } catch (err) {
          showToast(err.message || '保存目标失败', 'bad');
        }
      };
      frag.appendChild(btn);
    });
    if (options.length > visible.length) {
      const moreBtn = document.createElement('button');
      moreBtn.type = 'button';
      moreBtn.className = 'btn btn-secondary btn-sm';
      moreBtn.style.cssText = 'width:100%;margin-top:6px;';
      moreBtn.textContent = `加载更多选项（已显示 ${visible.length} / ${options.length}）`;
      moreBtn.onclick = () => {
        pickerRenderLimit += 200;
        renderTargetPickerList(filterText, { resetLimit: false });
      };
      frag.appendChild(moreBtn);
    }
    list.replaceChildren(frag);
  }

  // ==================== EVENT BINDING ====================
  function bindEvents() {
    // Window controls
    document.querySelectorAll('[data-win]').forEach((btn) => {
      btn.onclick = () => api.windowControl(btn.dataset.win);
    });

    // Quick theme toggle in titlebar
    $('quickThemeBtn').onclick = () => {
      const order = ['system', 'light', 'dark'];
      const cur = getSettings().themeMode || 'system';
      const next = order[(order.indexOf(cur) + 1) % order.length];
      patchSettings({ themeMode: next });
      const labels = { system: '跟随系统', light: '极光浅昼', dark: '极夜峡湾' };
      showToast(`主题已切换为：${labels[next]}`, 'neutral');
    };

    // Keyboard support for interactive cards/rows
    const bindKeyActivate = (el, fn) => {
      if (!el) return;
      el.onclick = fn;
      el.onkeydown = (ev) => {
        if (ev.key === 'Enter' || ev.key === ' ') {
          ev.preventDefault();
          fn();
        }
      };
    };

    // Sidebar nav
    document.querySelectorAll('.nav-item').forEach((btn) => {
      btn.onclick = () => switchView(btn.dataset.view);
    });
    bindKeyActivate($('sidebarProfileBtn'), () => switchView('profiles'));
    $('nodesOpenChain').onclick = () => switchView('chain');
    $('openResidentialYamlBtn').onclick = () => importResidentialYaml();
    $('nodesGoConnectBtn').onclick = () => switchView('dashboard');
    if ($('connsGoConnectBtn')) $('connsGoConnectBtn').onclick = () => switchView('dashboard');
    if ($('refreshConnsBtn')) $('refreshConnsBtn').onclick = () => refreshConnections({ silent: false });
    if ($('closeAllConnsBtn')) {
      $('closeAllConnsBtn').onclick = async () => {
        try {
          await api.closeAllConnections();
          await refreshConnections({ silent: true });
          showToast('已断开全部活跃连接', 'neutral');
        } catch (err) {
          showToast(err.message || '断开全部连接失败', 'bad');
        }
      };
    }
    if ($('connSearchInput')) {
      $('connSearchInput').oninput = (ev) => {
        store.connSearch = ev.target.value;
        renderConnectionsView();
      };
    }
    document.querySelectorAll('#connFilterPills .pill-btn').forEach((btn) => {
      btn.onclick = () => {
        store.connFilter = btn.dataset.connFilter;
        document.querySelectorAll('#connFilterPills .pill-btn').forEach((b) => b.classList.toggle('active', b === btn));
        renderConnectionsView();
      };
    });

    // Dashboard controls
    $('powerOrbBtn').onclick = handlePowerToggle;
    $('heroReconnectBtn').onclick = handleReconnect;
    $('settingsReconnectBtn').onclick = handleReconnect;
    $('checkGoogleBtn').onclick = handleCheckGoogleWeb;

    $('googleLogsBtn').onclick = async () => {
      try {
        const logs = await api.getRecentGoogleLogs();
        $('modalTextViewerTitle').textContent = '近期 Google 相关日志';
        $('modalTextViewerSub').textContent = '仅保留内存环形缓冲中的近期脱敏路由日志';
        $('textViewerContent').textContent =
          Array.isArray(logs) && logs.length ? logs.join('\n') : '暂无近期 Google 相关连接日志。请先启动代理并访问 Google/Gemini。';
        openModal('modalTextViewer');
      } catch (err) {
        showToast(err.message || '读取日志失败', 'bad');
      }
    };

    $('quickLineTestBtn').onclick = () => {
      const g = store.groups[0];
      if (!g) {
        showToast('请先启动代理并加载策略组', 'warning');
        return;
      }
      openLineTestModal(g.name, g.now || (g.proxies && g.proxies[0]?.name) || g.name);
    };

    document.querySelectorAll('#dashboardTakeoverGrid .takeover-card, #settingsTakeoverGrid .takeover-card').forEach((btn) => {
      btn.onclick = () => handleTakeoverSwitch(btn.dataset.takeover);
    });
    $('dashRelaunchAdminBtn').onclick = handleRelaunchAsAdmin;
    $('settingsRelaunchAdminBtn').onclick = handleRelaunchAsAdmin;

    document.querySelectorAll('#modeSegment .seg-btn').forEach((btn) => {
      btn.onclick = async () => {
        const mode = btn.dataset.mode;
        if (mode === getSettings().mode) return;
        await patchSettings({ mode }, { autoReconnect: store.status.state === 'running' });
      };
    });

    bindKeyActivate($('quickGroupRow'), () => switchView('nodes'));
    bindKeyActivate($('geminiTargetRow'), () => openTargetPicker('gemini'));
    bindKeyActivate($('copyProxyEnvRow'), async () => {
      const port = store.status.state === 'running' ? (store.status.mixedPort || 7890) : 7890;
      const cmd = `$env:HTTP_PROXY="http://127.0.0.1:${port}"; $env:HTTPS_PROXY="http://127.0.0.1:${port}"; $env:ALL_PROXY="http://127.0.0.1:${port}"; $env:NO_PROXY="localhost,127.0.0.1,::1"`;
      try {
        await navigator.clipboard.writeText(cmd);
        showToast(`已复制反重力 / 终端代理变量（端口 ${port}）`, 'good');
      } catch {
        showToast('请手动在终端设置 HTTP_PROXY=http://127.0.0.1:' + port, 'warning');
      }
    });
    bindKeyActivate($('dnsTargetRow'), () => openTargetPicker('dns'));

    // Chained Proxy view bindings
    $('optChainEnabled').onchange = async (e) => {
      const wantOn = e.target.checked;
      const cfg = getChainConfig();
      if (wantOn && (!cfg.entry || !cfg.exit)) {
        e.target.checked = false;
        showToast('请先选择「前置中转」与「纯净落地」节点后再开启链式代理', 'warning');
        return;
      }
      await saveChainPatch({ enabled: wantOn });
    };
    $('optChainOptimizeMux').onchange = (e) => saveChainPatch({ optimizeMux: e.target.checked });
    if ($('optChainStrictNoFallback')) {
      $('optChainStrictNoFallback').onchange = (e) => saveChainPatch({ strictNoFallback: e.target.checked });
    }
    if ($('optChainFailover')) {
      $('optChainFailover').onchange = (e) => saveChainPatch({ failover: e.target.checked });
    }
    if ($('checkResidentialExitBtn')) {
      $('checkResidentialExitBtn').onclick = handleCheckResidentialExit;
    }
    if ($('toggleResExitIpBtn')) {
      $('toggleResExitIpBtn').onclick = () => {
        store.resExitRevealIp = !store.resExitRevealIp;
        renderResidentialSection();
      };
    }
    if ($('openImportResidentialBtn')) {
      $('openImportResidentialBtn').onclick = () => {
        $('resImportTextarea').value = '';
        $('resImportError').hidden = true;
        openModal('modalImportResidential');
        setTimeout(() => $('resImportTextarea').focus(), 40);
      };
    }
    if ($('openNewResidentialBtn')) {
      $('openNewResidentialBtn').onclick = () => openEditResidentialModal(null);
    }
    if ($('resEditProtocol')) {
      $('resEditProtocol').onchange = syncResEditProtocolFlags;
    }
    if ($('resEditTls')) {
      $('resEditTls').onchange = syncResEditProtocolFlags;
    }
    if ($('confirmImportResBtn')) {
      $('confirmImportResBtn').onclick = async () => {
        const text = $('resImportTextarea').value.trim();
        const errEl = $('resImportError');
        if (!text) {
          errEl.textContent = '请粘贴至少一条住宅 IP（如 ip:port:user:pass 或 socks5://...）';
          errEl.hidden = false;
          return;
        }
        errEl.hidden = true;
        const btn = $('confirmImportResBtn');
        btn.disabled = true;
        btn.textContent = '解析导入中...';
        try {
          const res = await api.importResidentialNodes({
            text,
            defaultProtocol: $('resImportProtocol').value,
            defaultTag: $('resImportTag').value,
          });
          if (res?.state) store.state = res.state;
          const addedCount = Array.isArray(res?.added) ? res.added.length : 0;
          const errCount = Array.isArray(res?.errors) ? res.errors.length : 0;
          if (addedCount > 0 && store.status.state === 'running') store.pendingReconnect = true;
          if (errCount > 0 && addedCount === 0) {
            errEl.textContent = res.errors.slice(0, 3).map((e) => `第 ${e.line} 行：${e.message}`).join('；');
            errEl.hidden = false;
            return;
          }
          closeAllModals();
          renderAll();
          showToast(
            errCount > 0
              ? `成功导入 ${addedCount} 条住宅 IP（跳过 ${errCount} 条无效行）`
              : addedCount ? `成功导入 ${addedCount} 条住宅 IP` : '没有新增节点，已跳过重复项',
            addedCount > 0 ? 'good' : 'warning'
          );
        } catch (err) {
          errEl.textContent = err.message || '批量导入失败';
          errEl.hidden = false;
        } finally {
          btn.disabled = false;
          btn.textContent = '解析并导入';
        }
      };
    }
    if ($('confirmSaveResBtn')) {
      $('confirmSaveResBtn').onclick = async () => {
        const btn = $('confirmSaveResBtn');
        if (btn.disabled) return;
        const errEl = $('resEditError');
        const editingId = store.editingResId;
        const server = $('resEditServer').value.trim();
        const portRaw = $('resEditPort').value.trim();
        const port = portRaw ? Number(portRaw) : NaN;
        if (!editingId && (!server || !Number.isInteger(port) || port < 1 || port > 65535)) {
          errEl.textContent = '请填写有效的服务器地址和端口（1–65535）';
          errEl.hidden = false;
          return;
        }
        if (editingId && portRaw && (!Number.isInteger(port) || port < 1 || port > 65535)) {
          errEl.textContent = '端口须为 1–65535 的整数';
          errEl.hidden = false;
          return;
        }
        errEl.hidden = true;
        const userInput = $('resEditUser').value.trim();
        const passInput = $('resEditPass').value;
        const clearPassword = Boolean($('resEditClearPass')?.checked);
        const payload = {
          name: $('resEditName').value.trim(),
          ispTag: $('resEditTag').value,
          protocol: $('resEditProtocol').value,
          udp: $('resEditUdp').checked,
          tls: $('resEditTls').checked,
          skipCertVerify: $('resEditSkipVerify').checked,
          note: $('resEditNote').value.trim(),
        };
        if (editingId) {
          payload.id = editingId;
          if (server) payload.server = server;
          else payload.keepServer = true;
          if (portRaw) payload.port = port;
          else payload.keepPort = true;
          if (userInput) payload.username = userInput;
          else payload.keepUsername = true;
          if (clearPassword) {
            payload.password = '';
            payload.clearPassword = true;
          } else if (passInput) {
            payload.password = passInput;
          } else {
            payload.keepPassword = true;
          }
        } else {
          payload.server = server;
          payload.port = port;
          payload.username = userInput;
          payload.password = passInput;
        }
        btn.disabled = true;
        btn.textContent = '保存中...';
        try {
          const res = await api.saveResidentialNode(payload);
          if (res?.state) store.state = res.state;
          if (store.status.state === 'running') store.pendingReconnect = true;
          resetResidentialExitView();
          closeAllModals();
          renderAll();
          showToast(editingId ? '住宅 IP 已更新' : '住宅 IP 已添加', 'good');
        } catch (err) {
          errEl.textContent = err.message || '保存住宅节点失败';
          errEl.hidden = false;
        } finally {
          btn.disabled = false;
          btn.textContent = '保存住宅节点';
        }
      };
    }
    document.querySelectorAll('#chainAiChips .ai-chip').forEach((chip) => {
      chip.onclick = () => {
        const cfg = getChainConfig();
        const key = chip.dataset.preset;
        const set = new Set(cfg.aiPresets);
        if (set.has(key)) {
          if (set.size <= 1) {
            showToast('至少保留一个 AI 场景（如 Gemini）', 'warning');
            return;
          }
          set.delete(key);
        } else {
          set.add(key);
        }
        saveChainPatch({ aiPresets: Array.from(set) });
      };
    });
    const domInput = $('chainCustomDomainsInput');
    if (domInput) {
      const commitDomains = () => {
        const domains = domInput.value
          .split(/[\s,，;；]+/)
          .map((s) => s.trim().toLowerCase())
          .filter(Boolean);
        saveChainPatch({ customDomains: Array.from(new Set(domains)) });
      };
      domInput.onblur = commitDomains;
      domInput.onkeydown = (ev) => {
        if (ev.key === 'Enter') {
          ev.preventDefault();
          commitDomains();
          domInput.blur();
        }
      };
    }
    $('chainEntryBtn').onclick = () => openTargetPicker('chain-entry');
    $('chainExitBtn').onclick = () => openTargetPicker('chain-exit');
    document.querySelectorAll('#chainScopeSegment [data-scope]').forEach((btn) => {
      btn.onclick = () => saveChainPatch({ scope: btn.dataset.scope });
    });
    $('testChainBtn').onclick = handleTestChain;
    $('optimizeChainBtn').onclick = handleOptimizeChainEntry;
    $('chainSwapBtn').onclick = async () => {
      const cfg = getChainConfig();
      if (!cfg.entry || !cfg.exit) return;
      const ok = await saveChainPatch({ entry: cfg.exit, exit: cfg.entry });
      if (ok) {
        store.chainTestResult = null;
        showToast('已互换中转与落地节点', 'good');
      }
    };
    $('chainApplyReconnectBtn').onclick = async () => {
      const cfg = getChainConfig();
      if (!cfg.entry || !cfg.exit) {
        showToast('请先选好第 1 站「高速中转」和第 2 站「纯净落地」节点', 'warning');
        return;
      }
      const nextCfg = { enabled: true };
      const ok = await saveChainPatch(nextCfg, { autoReconnect: store.status.state === 'running' });
      if (ok && store.status.state !== 'running') {
        showToast('链式代理已开启并保存，点击概览电源键连接即可生效', 'good');
      }
    };

    // Nodes toolbar
    $('refreshGroupsBtn').onclick = () => loadGroups({ silent: false });
    $('testAllDelaysBtn').onclick = handleTestAllDelays;
    $('nodeSearchInput').oninput = (ev) => {
      store.nodeSearch = ev.target.value;
      nodesRenderLimit = 120;
      clearTimeout(nodeSearchTimer);
      nodeSearchTimer = setTimeout(() => renderNodesView(), 50);
    };
    document.querySelectorAll('#nodeFilterPills .pill-btn').forEach((btn) => {
      btn.onclick = () => {
        store.nodeFilter = btn.dataset.filter;
        document.querySelectorAll('#nodeFilterPills .pill-btn').forEach((b) => b.classList.toggle('active', b === btn));
        renderNodesView();
      };
    });

    // Profiles actions
    const openSubImport = () => {
      $('subNameInput').value = '';
      $('subUrlInput').value = '';
      $('subFormError').hidden = true;
      openModal('modalImportSub');
      setTimeout(() => $('subUrlInput').focus(), 40);
    };
    $('importSubBtn').onclick = openSubImport;
    $('emptyImportSubBtn').onclick = openSubImport;

    const doImportYaml = async () => {
      const beforeIds = new Set((store.state.profiles || []).map((p) => p.id));
      try {
        const nextState = await api.importLocalYaml();
        if (nextState) {
          const added = (nextState.profiles || []).some((p) => !beforeIds.has(p.id));
          store.state = nextState;
          if (added && store.status.state === 'running') store.pendingReconnect = true;
          renderAll();
          if (added) {
            showToast(`本地 YAML 配置导入成功${store.status.state === 'running' ? '，重连后生效' : ''}`, 'good');
          }
        }
      } catch (err) {
        showToast(err.message || '导入本地 YAML 失败', 'bad');
      }
    };
    $('importYamlBtn').onclick = doImportYaml;
    $('emptyImportYamlBtn').onclick = doImportYaml;

    $('confirmImportSubBtn').onclick = async () => {
      const name = $('subNameInput').value.trim();
      const url = $('subUrlInput').value.trim();
      const errEl = $('subFormError');
      if (!url || !/^https:\/\//i.test(url)) {
        errEl.textContent = '请输入有效的 https:// 订阅链接';
        errEl.hidden = false;
        return;
      }
      errEl.hidden = true;
      const btn = $('confirmImportSubBtn');
      btn.disabled = true;
      btn.textContent = '正在拉取并校验...';
      try {
        const nextState = await api.importSubscription({ name, url });
        if (nextState) store.state = nextState;
        if (store.status.state === 'running') store.pendingReconnect = true;
        closeAllModals();
        renderAll();
        showToast(`订阅导入成功${store.status.state === 'running' ? '，重连后生效' : ''}`, 'good');
      } catch (err) {
        errEl.textContent = err.message || '订阅拉取或 YAML 校验失败';
        errEl.hidden = false;
      } finally {
        btn.disabled = false;
        btn.textContent = '导入并校验';
      }
    };

    // Rename & Delete Modals
    $('confirmRenameBtn').onclick = async () => {
      const newName = $('renameProfileInput').value.trim();
      if (!newName) {
        $('renameFormError').textContent = '配置名称不能为空';
        $('renameFormError').hidden = false;
        return;
      }
      try {
        const nextState = await api.renameProfile(store.pendingRenameProfileId, newName);
        if (nextState) store.state = nextState;
        closeAllModals();
        renderAll();
        showToast('配置名称已更新', 'good');
      } catch (err) {
        $('renameFormError').textContent = err.message || '重命名失败';
        $('renameFormError').hidden = false;
      }
    };

    $('confirmDeleteBtn').onclick = async () => {
      try {
        const nextState = await api.deleteProfile(store.pendingDeleteProfileId);
        if (nextState) store.state = nextState;
        closeAllModals();
        renderAll();
        showToast('配置已删除', 'neutral');
      } catch (err) {
        showToast(err.message || '删除失败', 'bad');
      }
    };

    // Settings toggles
    document.querySelectorAll('#tunStackSegment .seg-btn').forEach((btn) => {
      btn.onclick = () => patchSettings({ tunStack: btn.dataset.stack });
    });
    $('optStrictRoute').onchange = (e) => patchSettings({ strictRoute: e.target.checked });
    if ($('optTcpConcurrent')) $('optTcpConcurrent').onchange = (e) => patchSettings({ tcpConcurrent: e.target.checked });
    if ($('optUnifiedDelay')) $('optUnifiedDelay').onchange = (e) => patchSettings({ unifiedDelay: e.target.checked });
    $('optIpv6').onchange = (e) => patchSettings({ ipv6: e.target.checked });
    if ($('optAntigravityPreset')) $('optAntigravityPreset').onchange = (e) => patchSettings({ antigravityPreset: e.target.checked });
    $('optBlockQuic').onchange = (e) => patchSettings({ blockQuic: e.target.checked });
    if ($('optResidentialGuard')) {
      $('optResidentialGuard').onchange = (e) => patchSettings({ residentialGuard: e.target.checked });
    }
    $('optDnsHijack').onchange = (e) => patchSettings({ dnsHijack: e.target.checked });
    $('optPrivacyDns').onchange = (e) => patchSettings({ privacyDns: e.target.checked });
    $('optCustomDns').onchange = (e) => patchSettings({ customDns: e.target.checked });
    if ($('optAutoLaunch')) {
      $('optAutoLaunch').onchange = (e) => patchSettings({ autoLaunch: e.target.checked });
    }

    document.querySelectorAll('#privacyProviderSegment .seg-btn').forEach((btn) => {
      btn.onclick = () => patchSettings({ privacyProvider: btn.dataset.provider });
    });

    document.querySelectorAll('#themeModeCards .theme-option').forEach((btn) => {
      btn.onclick = () => patchSettings({ themeMode: btn.dataset.themeMode });
    });

    // DNS YAML editor
    $('editDnsYamlBtn').onclick = () => {
      $('dnsYamlTextarea').value = getSettings().customDnsYaml || DEFAULT_DNS_YAML_FALLBACK;
      $('dnsYamlError').hidden = true;
      openModal('modalDnsYaml');
    };
    $('resetDnsYamlBtn').onclick = () => {
      $('dnsYamlTextarea').value = DEFAULT_DNS_YAML_FALLBACK;
      $('dnsYamlError').hidden = true;
    };
    $('saveDnsYamlBtn').onclick = async () => {
      const text = $('dnsYamlTextarea').value;
      const errEl = $('dnsYamlError');
      try {
        const res = await api.validateDnsYaml(text);
        if (!res || !res.ok) {
          errEl.textContent = res?.error || 'DNS YAML 校验失败，请确保包含非空的 nameserver';
          errEl.hidden = false;
          return;
        }
        errEl.hidden = true;
        await patchSettings({ customDnsYaml: text }, { throwOnError: true });
        closeAllModals();
        showToast('DNS 覆写配置已保存', 'good');
      } catch (err) {
        errEl.textContent = err.message || 'DNS YAML 校验失败';
        errEl.hidden = false;
      }
    };

    // Diagnostics
    const doCopyDiagnostics = async () => {
      try {
        const res = await api.exportDiagnostics();
        if (!res?.copied && res?.text && navigator.clipboard) {
          await navigator.clipboard.writeText(res.text);
        }
        showToast('已复制脱敏诊断报告到剪贴板', 'good');
      } catch (err) {
        showToast(err.message || '导出诊断失败', 'bad');
      }
    };
    $('copyDiagnosticsBtn').onclick = doCopyDiagnostics;
    $('copyDiagnosticsBtn2').onclick = doCopyDiagnostics;
    $('previewDiagnosticsBtn').onclick = async () => {
      try {
        const res = await api.exportDiagnostics({ copy: false });
        $('modalTextViewerTitle').textContent = '脱敏诊断报告';
        $('modalTextViewerSub').textContent = '已自动剔除订阅 URL、节点域名/IP 与敏感凭据';
        $('textViewerContent').textContent = res?.text || '暂无诊断信息';
        openModal('modalTextViewer');
      } catch (err) {
        showToast(err.message || '生成诊断报告失败', 'bad');
      }
    };

    $('textViewerCopyBtn').onclick = async () => {
      try {
        await navigator.clipboard.writeText($('textViewerContent').textContent || '');
        showToast('内容已复制', 'good');
      } catch {
        showToast('复制失败', 'bad');
      }
    };

    // Line Test cards
    document.querySelectorAll('.test-action-card').forEach((card) => {
      card.onclick = () => runLineTest(card.dataset.testMode);
    });

    // Target picker search (debounced for 1000+ node subscriptions)
    $('targetSearchInput').oninput = (ev) => {
      const value = ev.target.value;
      clearTimeout(pickerSearchTimer);
      pickerSearchTimer = setTimeout(() => renderTargetPickerList(value), 50);
    };

    // Modal closing
    document.querySelectorAll('[data-close-modal]').forEach((btn) => {
      btn.onclick = closeAllModals;
    });
    $('modalBackdrop').onclick = (ev) => {
      if (ev.target === $('modalBackdrop')) closeAllModals();
    };
    document.addEventListener('keydown', (ev) => {
      if (ev.key === 'Escape' && !$('modalBackdrop').hidden) {
        closeAllModals();
      }
    });
  }

  // ==================== IPC EVENT SUBSCRIPTIONS ====================
  function subscribeEvents() {
    if (!api) return;

    if (typeof api.onStatus === 'function') {
      api.onStatus((nextStatus) => {
        const prev = store.status.state;
        if (nextStatus && nextStatus.stateSync) {
          store.state = nextStatus.stateSync;
        }
        const { stateSync: _ignored, ...cleanStatus } = nextStatus || {};
        store.status = { ...store.status, ...cleanStatus };
        if (store.status.state === 'running' && prev !== 'running') {
          store.pendingReconnect = false;
          store.googleCheckSeq += 1;
          store.googleCheck = null;
          resetResidentialExitView();
          loadGroups({ silent: true });
        } else if (store.status.state === 'stopped' || store.status.state === 'error') {
          store.groups = [];
          store.sessionBytes = 0;
          store.googleCheckSeq += 1;
          store.googleCheck = null;
          resetResidentialExitView();
          if (speedChart) speedChart.reset();
        }
        renderAll();
      });
    }

    if (typeof api.onTraffic === 'function') {
      api.onTraffic((sample) => {
        const down = Math.max(0, Number(sample?.down) || 0);
        const up = Math.max(0, Number(sample?.up) || 0);
        store.sessionBytes += down + up;
        if (!document.hidden && activeViewName === 'dashboard') {
          $('downSpeedText').textContent = formatSpeed(down);
          $('upSpeedText').textContent = formatSpeed(up);
          $('sessionTotalText').textContent = `本次 ${formatBytes(store.sessionBytes)}`;
        }
        if (speedChart) speedChart.push(down, up);
      });
    }

    if (typeof api.onDelayUpdate === 'function') {
      api.onDelayUpdate((payload) => {
        if (!payload) return;
        const { group, node, delay } = payload;
        store.groups.forEach((g) => {
          if (group && g.name !== group) return;
          (g.proxies || []).forEach((p) => {
            if (p.name === node) p.delay = delay;
          });
        });
        if (activeViewName !== 'nodes') {
          dirtyViews.add('nodes');
          return;
        }
        if (group && group !== store.selectedGroupName) return;
        if (store.nodeFilter === 'all') {
          const pill = nodeDelayPillMap.get(node);
          if (pill) {
            const dm = formatDelayMeta(delay);
            pill.className = `delay-pill tone-${dm.tone} tabular-nums`;
            pill.textContent = dm.text;
            return;
          }
        }
        if (!delayResortTimer) {
          delayResortTimer = setTimeout(() => {
            delayResortTimer = null;
            if (activeViewName === 'nodes') renderNodesView();
          }, 120);
        }
      });
    }

    if (typeof api.onTestProgress === 'function') {
      api.onTestProgress((msg) => {
        if (msg?.mode === 'chain-optimize' && msg.message) {
          $('chainBenchSubtitle').textContent = msg.message;
        }
        if (!$('modalLineTest').hidden && msg && store.activeLineTest) {
          if (msg.group && msg.group !== store.activeLineTest.group) return;
          if (msg.node && msg.node !== store.activeLineTest.node) return;
          $('lineTestProgressText').textContent = typeof msg === 'string' ? msg : msg.message || '测试进行中...';
        }
      });
    }
  }

  // ==================== BOOTSTRAP ====================
  async function boot() {
    mediaDarkQuery = window.matchMedia('(prefers-color-scheme: dark)');
    mediaDarkQuery.addEventListener('change', () => {
      if ((getSettings().themeMode || 'system') === 'system') {
        applyTheme('system');
      }
    });

    speedChart = new window.AuroraSpeedChart($('speedCanvas'));
    bindEvents();
    subscribeEvents();

    if (!api) {
      renderAll();
      showToast('预览模式：未检测到 Electron Preload 桥接', 'warning');
      return;
    }

    try {
      const bootData = await api.getBootstrap();
      if (bootData) {
        store.version = bootData.version || store.version;
        store.platform = bootData.platform || store.platform;
        store.arch = bootData.arch || store.arch;
        store.coreAvailable = bootData.coreAvailable !== false;
        store.elevated = Boolean(bootData.elevated);
        if (bootData.state) store.state = bootData.state;
        if (bootData.status) store.status = { ...store.status, ...bootData.status };
      }
      renderAll();
      if (store.status.state === 'running') {
        await loadGroups({ silent: true });
      }
    } catch (err) {
      renderAll();
      showToast(err.message || '初始化数据加载失败', 'bad');
    }
  }

  window.addEventListener('DOMContentLoaded', boot);
})();
