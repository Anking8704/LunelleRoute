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
      settings: {
        mode: 'rule',
        takeoverMode: 'system-proxy',
        systemProxy: true,
        tunMode: false,
        tunStack: 'mixed',
        tcpConcurrent: true,
        unifiedDelay: true,
        ipv6: false,
        blockQuic: true,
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
      scope: saved?.scope || 'gemini',
      optimizeMux: saved?.optimizeMux !== false,
      failover: saved?.failover !== false,
      aiPresets: rawPresets,
      customDomains: rawDomains,
    };
  }

  const ENTRY_REC_RE = /(香港|HK|新加坡|SG|日本|JP|台湾|TW|韩国|KR|IPLC|IEPL|专线|中转|BGP|CN2|高速)/i;
  const EXIT_REC_RE = /(家宽|住宅|原生|静态|ISP|AI|GPT|Gemini|Claude|美国|US|英国|UK|纯净|解锁|落地)/i;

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

  function applyTheme(mode) {
    const resolved = resolveTheme(mode || 'system');
    document.documentElement.setAttribute('data-theme', resolved);
    document.querySelectorAll('#themeModeCards .theme-option').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.themeMode === (mode || 'system'));
    });
    if (speedChart) speedChart.scheduleDraw();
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

  function closeAllModals() {
    const backdrop = $('modalBackdrop');
    if (backdrop) backdrop.hidden = true;
    MODAL_IDS.forEach((id) => {
      const el = $(id);
      if (el) el.hidden = true;
    });
    if (store.lastFocusEl && document.contains(store.lastFocusEl)) {
      store.lastFocusEl.focus();
    }
    store.lastFocusEl = null;
  }

  // ==================== NAVIGATION ====================
  function switchView(viewName) {
    document.querySelectorAll('.nav-item').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.view === viewName);
    });
    document.querySelectorAll('.view').forEach((sec) => {
      sec.classList.toggle('active', sec.id === `view-${viewName}`);
    });
    if (viewName === 'nodes' && store.status.state === 'running') {
      loadGroups({ silent: true });
    }
    if (viewName === 'connections') {
      startConnPolling();
    } else {
      stopConnPolling();
    }
    if (viewName === 'dashboard' && speedChart) {
      speedChart.scheduleDraw();
    }
  }

  // ==================== RENDERING ====================
  function renderAll() {
    renderChromeAndSidebar();
    renderDashboard();
    renderNodesView();
    renderChainView();
    renderConnectionsView();
    renderProfilesView();
    renderSettingsView();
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
      $('geminiTargetValue').textContent = geminiTarget || '跟随主规则';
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

    // Render group strip
    strip.innerHTML = '';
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
        renderNodesView();
      };
      strip.appendChild(btn);
    });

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

    $('nodesCountMeta').textContent = `${items.length} / ${(activeGroup.proxies || []).length} 个节点`;

    grid.innerHTML = '';
    if (!items.length) {
      grid.innerHTML = `<div class="glass-card" style="grid-column:1/-1;text-align:center;color:var(--text-secondary);">当前筛选条件下没有匹配的节点</div>`;
      return;
    }

    items.forEach((p) => {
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
      card.onclick = async (ev) => {
        if (ev.target.closest('.node-test-btn')) return;
        await handleSelectNode(activeGroup.name, p.name);
      };
      card.querySelector('.node-test-btn').onclick = (ev) => {
        ev.stopPropagation();
        openLineTestModal(activeGroup.name, p.name);
      };
      grid.appendChild(card);
    });
  }

  function renderChainView() {
    const active = getActiveProfile();
    const cfg = getChainConfig();
    const settings = getSettings();
    const busy = store.testingChain || store.optimizingChain;

    $('optChainEnabled').checked = cfg.enabled;
    $('optChainEnabled').disabled = !active;
    $('optChainOptimizeMux').checked = cfg.optimizeMux;
    if ($('optChainFailover')) $('optChainFailover').checked = cfg.failover;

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
    $('chainExitName').textContent = cfg.exit || '点击选择目标落地节点';

    // Update 3-step beginner progress pills
    const step1Done = Boolean(cfg.exit);
    const step2Done = Boolean(cfg.entry);
    const step3Done = Boolean(cfg.enabled && cfg.entry && cfg.exit);
    $('chainStep1')?.classList.toggle('done', step1Done);
    $('chainStep2')?.classList.toggle('done', step2Done);
    $('chainStep3')?.classList.toggle('done', step3Done);

    const catalog = active?.chainCatalog || {};
    const entryInfo = (catalog.entries || []).find((e) => e.name === cfg.entry);
    const exitInfo = (catalog.exits || []).find((e) => e.name === cfg.exit);
    $('chainEntryMeta').textContent = entryInfo
      ? `${entryInfo.isGroup ? '策略组' : entryInfo.type || '代理'} · 第 1 站高速中转`
      : '建议选香港 / 新加坡 / 日本等低延迟线路';
    $('chainExitMeta').textContent = exitInfo
      ? `${exitInfo.type || '代理'} · 第 2 站纯净落地`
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
    $('chainSwapBtn').disabled = busy || !cfg.entry || !cfg.exit;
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
        <div class="profile-actions">
          ${!isActive ? '<button class="btn btn-primary btn-sm" data-act="activate">设为当前</button>' : ''}
          ${p.url ? '<button class="btn btn-secondary btn-sm" data-act="refresh">更新订阅</button>' : ''}
          <button class="btn btn-secondary btn-sm" data-act="rename">重命名</button>
          <button class="btn btn-secondary btn-sm" data-act="delete" style="color:var(--bad-fg);">删除</button>
        </div>
      `;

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
            const nextState = await api.importSubscription({ existingId: p.id, name: p.name, url: p.url });
            if (nextState) store.state = nextState;
            if (isActive && store.status.state === 'running') store.pendingReconnect = true;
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
        $('confirmDeleteText').textContent = `确定要删除配置「${p.name}」吗？该配置的本地 YAML 将一并移除。`;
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
    const next = { ...getChainConfig(), ...patch };
    try {
      const nextState = await api.setChainConfig(next);
      if (nextState) store.state = nextState;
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
      const res = await api.testChain({ entry: cfg.entry, exit: cfg.exit, optimizeMux: cfg.optimizeMux });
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
      const res = await api.optimizeChainEntry({ exit: cfg.exit, maxCandidates: 6, optimizeMux: cfg.optimizeMux });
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
      'chain-exit': ['选择纯净落地节点 (Exit)', '作为第 2 跳最终出口（仅支持具体代理节点，避免策略组套娃环路）'],
    };
    const [t, sub] = titles[mode] || ['选择目标', ''];
    $('modalTargetTitle').textContent = t;
    $('modalTargetSub').textContent = sub;
    $('targetSearchInput').value = '';
    renderTargetPickerList('');
    openModal('modalTargetPicker');
    setTimeout(() => $('targetSearchInput').focus(), 40);
  }

  function collectTargetOptions(mode) {
    const active = getActiveProfile();
    if (!active) return [];
    const cfg = getChainConfig();
    if (mode === 'chain-entry') {
      const entries = active.chainCatalog?.entries || [];
      return entries.map((e) => e.name).filter((n) => n && n !== cfg.exit);
    }
    if (mode === 'chain-exit') {
      const exits = active.chainCatalog?.exits || [];
      return exits.map((e) => e.name).filter((n) => n && n !== cfg.entry);
    }
    const list =
      mode === 'dns'
        ? active.dnsTargets || active.targets || []
        : active.geminiTargets || active.targets || [];
    return Array.from(new Set(list)).filter((t) => {
      if (!t || t === 'REJECT' || t === 'GLOBAL') return false;
      if (mode === 'dns' && /[&=]/.test(t)) return false;
      return true;
    });
  }

  function renderTargetPickerList(filterText) {
    const mode = store.activePickerMode;
    const isGemini = mode === 'gemini';
    const isDns = mode === 'dns';
    const cfg = getChainConfig();
    const current = isGemini ? getGeminiTarget() : isDns ? getDnsTarget() : mode === 'chain-entry' ? cfg.entry : cfg.exit;
    const list = $('targetPickerList');
    const q = (filterText || '').trim().toLowerCase();

    const baseOpts = isGemini
      ? [{ value: '', label: '跟随主规则（默认）' }]
      : isDns
      ? [{ value: '', label: '加密直连（默认）' }]
      : [];

    const rawOpts = collectTargetOptions(mode);
    const active = getActiveProfile();
    const roleMap = new Map();
    if (mode === 'chain-entry') {
      (active?.chainCatalog?.entries || []).forEach((e) => roleMap.set(e.name, e.recommendedRole || ''));
    } else if (mode === 'chain-exit') {
      (active?.chainCatalog?.exits || []).forEach((e) => roleMap.set(e.name, e.recommendedRole || ''));
    }
    const taggedOpts = rawOpts.map((t) => {
      let recLabel = '';
      let recTone = '';
      const role = roleMap.get(t);
      if (mode === 'chain-entry' && (role === 'entry' || (!role && !roleMap.has(t) && ENTRY_REC_RE.test(t)))) {
        recLabel = '推荐中转';
        recTone = 'tone-good';
      } else if (mode === 'chain-exit' && (role === 'exit' || (!role && !roleMap.has(t) && EXIT_REC_RE.test(t)))) {
        recLabel = '推荐落地';
        recTone = 'tone-neutral';
      }
      return { value: t, label: t, recLabel, recTone };
    });
    if (mode === 'chain-entry' || mode === 'chain-exit') {
      taggedOpts.sort((a, b) => (b.recLabel ? 1 : 0) - (a.recLabel ? 1 : 0));
    }

    const options = [...baseOpts, ...taggedOpts].filter(
      (opt) => !q || opt.label.toLowerCase().includes(q)
    );

    list.innerHTML = '';
    if (!options.length) {
      list.innerHTML = `<div class="chain-rank-empty">当前配置中没有可选节点，请先导入含节点的订阅。</div>`;
      return;
    }
    options.forEach((opt) => {
      const btn = document.createElement('button');
      btn.className = `picker-item${opt.value === current ? ' active' : ''}`;
      const tagHtml = opt.recLabel ? `<span class="picker-rec-tag ${opt.recTone}">${escapeHtml(opt.recLabel)}</span>` : '';
      btn.innerHTML = `<span class="picker-item-left">${tagHtml}<span>${escapeHtml(opt.label)}</span></span>${opt.value === current ? '<span>✓</span>' : ''}`;
      btn.onclick = async () => {
        try {
          if (mode === 'chain-entry' || mode === 'chain-exit') {
            const patch = mode === 'chain-entry' ? { entry: opt.value } : { exit: opt.value };
            const ok = await saveChainPatch(patch);
            if (ok) {
              store.chainTestResult = null;
              closeAllModals();
              showToast(`已设置${mode === 'chain-entry' ? '前置中转' : '纯净落地'}：${opt.label}`, 'good');
            }
            return;
          }
          const nextState = isGemini ? await api.setGeminiTarget(opt.value) : await api.setDnsTarget(opt.value);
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
      list.appendChild(btn);
    });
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
    if ($('optChainFailover')) {
      $('optChainFailover').onchange = (e) => saveChainPatch({ failover: e.target.checked });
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
      const nextCfg = { ...cfg, enabled: true };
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
      renderNodesView();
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

    // Target picker search
    $('targetSearchInput').oninput = (ev) => renderTargetPickerList(ev.target.value);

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
          loadGroups({ silent: true });
        } else if (store.status.state === 'stopped') {
          store.groups = [];
          store.sessionBytes = 0;
          store.googleCheckSeq += 1;
          store.googleCheck = null;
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
        $('downSpeedText').textContent = formatSpeed(down);
        $('upSpeedText').textContent = formatSpeed(up);
        $('sessionTotalText').textContent = `本次 ${formatBytes(store.sessionBytes)}`;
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
        if ($('view-nodes').classList.contains('active')) {
          renderNodesView();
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
