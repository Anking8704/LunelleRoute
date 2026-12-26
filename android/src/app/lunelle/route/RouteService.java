package app.lunelle.route;

import android.app.*;
import android.content.*;
import android.net.*;
import android.os.*;
import java.io.*;
import java.net.*;
import java.util.*;
import java.util.concurrent.*;

public final class RouteService extends VpnService {
  static final String START = "app.lunelle.route.START", STOP = "app.lunelle.route.STOP";
  static final String CHAIN_SELECTION = "__LUNELLE_CHAIN__";
  static final ExecutorService serial = Executors.newSingleThreadExecutor();
  static volatile String state = "已断开", detail = "", liveId = "";
  static volatile boolean active = false;
  static volatile BenchRoute bench;
  static volatile VpnCheck webCheck;
  static volatile String liveMode = "", ruleTarget = "";
  private static boolean initialized;
  private volatile int request;
  private volatile boolean destroyed;
  private boolean blockedFailure;
  private Thread serialThread;
  private Core.Result activeLoad;
  private boolean nativeTun;
  private CompletableFuture<Void> stoppingCore;
  // Access only on the process-wide serial executor, including across service recreation.
  private static Core.Result previousLoad;
  private final TunSlot<ParcelFileDescriptor> tuns = new TunSlot<>();
  private int latestStartId;
  private boolean platformDns;
  private boolean residentialRuntime;
  private java.util.function.Function<Boolean, String> renderSession;
  private String globalChainTarget = "";
  private String selectChainTarget = "";
  private Set<String> selectChainGroups = Collections.emptySet();
  static volatile String appliedDnsLabel = "";
  static volatile boolean appliedPrivacyDns = false;
  static volatile String appliedPrivacyProvider = "";
  static volatile boolean appliedPhoneNodeDns = true;
  static volatile boolean appliedCustomDns = false;
  static volatile boolean appliedHijackDns = false;
  static volatile boolean appliedStrict = true;
  static volatile boolean appliedIpv6 = false;
  static volatile boolean appliedLegacyStack = false;
  static volatile boolean appliedBlockQuic = true;
  static volatile boolean appliedTcpConcurrent = true, appliedUnifiedDelay = true, appliedLiveConnections = false;
  static volatile int appliedResidentialCount;
  static volatile boolean appliedResidentialGuard, appliedStrictNoFallback;
  static volatile boolean appliedStrictGlobalAll = false;
  static volatile String appliedStrictGlobalTarget = "", appliedSelectChainTarget = "";
  // Store and the service share the process-wide preferences lock when publishing a runtime file.
  static File currentRuntimeConfig;
  static volatile java.util.function.Consumer<String> onResidentialDeleted, onProfileChanged;

  static boolean isGlobalSwitchBlocked(String target) {
    return appliedStrictGlobalAll && !appliedStrictGlobalTarget.equals(target);
  }

  static String encodeChainSelection(String target) {
    return !appliedSelectChainTarget.isEmpty() && appliedSelectChainTarget.equals(target) ? CHAIN_SELECTION : target;
  }

  static String restoreSelection(String saved, String previousChain, String currentChain) {
    if (CHAIN_SELECTION.equals(saved) || (!previousChain.isEmpty() && previousChain.equals(saved)))
      return currentChain;
    return saved;
  }

  interface OpenTun<T> { T open() throws Exception; }
  interface StartTun<T> { void start(T tun) throws IOException; }

  static final class TunSlot<T extends Closeable> {
    private T retained;

    private synchronized void replace(OpenTun<T> open) throws Exception {
      T next = open.open(); // Android redirects traffic to next before releasing the old interface.
      close();
      retained = next;
    }

    void prepare(boolean privacy, OpenTun<T> guard, Runnable teardown) throws Exception {
      if (privacy) replace(guard);
      else close();
      teardown.run();
    }

    synchronized void forward(OpenTun<T> open, StartTun<T> start) throws Exception {
      replace(open);
      start.start(retained); // Native owns a duplicate. Keep this FD if startup fails.
      close();
    }

    synchronized boolean held() { return retained != null; }

    synchronized void close() {
      if (retained != null) {
        try { retained.close(); } catch (IOException ignored) {}
        retained = null;
      }
    }
  }

  private volatile boolean ownsEngine;
  private boolean encryptedDns;
  private boolean sessionIpv6;
  private String secureProvider, secureTarget;
  private File runtimeConfig;
  private DohBootstrap.Endpoint secureEndpoint;
  private Network probedNetwork;
  private final Map<Network, Boolean> blocked = new ConcurrentHashMap<>();
  private volatile boolean captiveOnly;
  static volatile NodeDns.Failure nodeFailure;
  private static volatile String networkType = "未知", privateDnsState = "未知", lastStage = "无";
  private static volatile boolean validated;
  private static volatile String networkIssue = "", liveDnsPolicy = "未知";
  private static final java.util.concurrent.atomic.AtomicLong
      protectErrors = new java.util.concurrent.atomic.AtomicLong(),
      bindErrors = new java.util.concurrent.atomic.AtomicLong(),
      failures = new java.util.concurrent.atomic.AtomicLong();
  private NodeDns nodeResolver;
  private volatile Network physicalNetwork;
  static final RouteEvents events = new RouteEvents();
  static final Traffic traffic = new Traffic();
  private final Handler meterHandler = new Handler(Looper.getMainLooper());
  private final long[] sample = new long[4];
  private int tick;
  private final Runnable meter =
      new Runnable() {
        public void run() {
          if (!ownsEngine || !active) return;
          PowerManager pm = getSystemService(PowerManager.class);
          boolean interactive = pm == null || pm.isInteractive();
          Core.traffic(sample);
          traffic.add(sample);
          if (interactive && ++tick % 3 == 0)
            getSystemService(NotificationManager.class)
                .notify(
                    15,
                    notice(
                        "↓ "
                            + Traffic.speed(sample[1])
                            + "    ↑ "
                            + Traffic.speed(sample[0])
                            + "   ·   "
                            + detail));
          meterHandler.postDelayed(this, interactive ? 1000 : 5000);
        }
      };
  private ConnectivityManager network;
  private volatile LinkObserver callback, defaultCallback;
  private SystemDns systemDns;
  private final Runnable refreshNetwork =
      () -> {
        LinkObserver owner = callback;
        int token = request;
        serial.execute(() -> {
          if (owner != null && callback == owner && ownsEngine && active)
            work(token, () -> refreshDns(token));
        });
      };
  private BroadcastReceiver packagesChanged;
  private Store store;
  private static final String CHANNEL = "tunnel";

  @Override
  public void onCreate() {
    super.onCreate();
    store = new Store(this);
    network = getSystemService(ConnectivityManager.class);
    getSystemService(NotificationManager.class)
        .createNotificationChannel(
            new NotificationChannel(CHANNEL, "代理连接", NotificationManager.IMPORTANCE_LOW));
  }

  private Notification notice(String message) {
    PendingIntent open =
        PendingIntent.getActivity(
            this, 0, new Intent(this, MainActivity.class), PendingIntent.FLAG_IMMUTABLE);
    PendingIntent stop =
        PendingIntent.getService(
            this,
            1,
            new Intent(this, RouteService.class).setAction(STOP),
            PendingIntent.FLAG_IMMUTABLE);
    return new Notification.Builder(this, CHANNEL)
        .setSmallIcon(R.drawable.route_mark)
        .setContentTitle("Lunelle Route")
        .setContentText(message)
        .setContentIntent(open)
        .setOngoing(true)
        .addAction(new Notification.Action.Builder(null, "断开", stop).build())
        .build();
  }

  @Override
  public int onStartCommand(Intent i, int flags, int id) {
    boolean halt = i != null && STOP.equals(i.getAction());
    latestStartId = id;
    int token = supersede(halt);
    state = halt ? "正在断开" : "正在连接";
    detail = "";
    startForeground(15, notice(state));
    if (halt) {
      finishStop(token);
      return START_NOT_STICKY;
    }
    serial.execute(() -> work(token, () -> {
      blockedFailure = false;
      boolean privacy = store.privacyDns(), ipv6 = store.ipv6();
      String activeId = store.current();
      ProfileConfig.ChainConfig requested = store.resolveChain(activeId, store.chainConfig(activeId), false);
      boolean missingExit = ProfileConfig.strictResidentialMissing(requested);
      try {
        tuns.prepare(privacy || missingExit, () -> establish(token, ipv6, true, true), this::teardown);
      } catch (Exception failure) {
        synchronized (tuns) {
          if (obsolete(token)) return;
          if (active && !tuns.held()) {
            state = "已连接";
            detail = "未能建立阻断隧道，仍沿用上次连接 · " + friendly(failure);
            getSystemService(NotificationManager.class).notify(15, notice(detail));
            return;
          }
        }
        throw failure;
      }
      if (missingExit) throw new IllegalArgumentException(requested.missingMessage());
      connect(token, privacy, ipv6);
    }));
    return START_NOT_STICKY;
  }

  private void finishStop(int token) {
    // The guard has closed and native stop has been dispatched. UI exit must not wait for reset().
    stopDone(token, "");
    serial.execute(() -> work(token, this::teardown));
  }

  private int supersede(boolean release) {
    synchronized (tuns) {
      ++request;
      if (activeLoad != null) activeLoad.cancel();
      if (serialThread != null) serialThread.interrupt();
      if (release) {
        events.end();
        tuns.close();
        if (nativeTun && stoppingCore == null)
          stoppingCore = CompletableFuture.runAsync(Core::stop);
      }
      return request;
    }
  }

  interface Work { void run() throws Exception; }

  private void work(int token, Work operation) {
    synchronized (tuns) {
      if (obsolete(token)) return;
      serialThread = Thread.currentThread();
    }
    try {
      operation.run();
    } catch (Exception | LinkageError failure) {
      if (!obsolete(token)) {
        synchronized (tuns) {
          if (!obsolete(token) && tuns.held()) {
            blockedFailure = true;
            active = false;
            liveId = "";
            detail = friendly(failure) + " · 已阻断明文流量，可重试或断开";
            state = "连接失败";
            getSystemService(NotificationManager.class).notify(15, notice(state + " · " + detail));
          }
        }
        teardown();
        if (!blockedFailure) stopDone(token, friendly(failure));
      }
    } finally {
      synchronized (tuns) {
        serialThread = null;
        Thread.interrupted();
      }
    }
  }

  private boolean obsolete(int id) {
    return destroyed || request != id;
  }

  private static String friendly(Throwable t) {
    String s = t.getMessage();
    return s == null ? t.getClass().getSimpleName() : s;
  }

  private void stopDone(int id, String reason) {
    synchronized (tuns) {
      if (obsolete(id)) return;
      active = false;
      liveId = "";
      detail = reason;
      state = reason.isEmpty() ? "已断开" : "连接失败";
    }
    new Handler(getMainLooper())
        .post(
            () -> {
              if (!obsolete(id)) {
                stopForeground(true);
                stopSelfResult(latestStartId);
              }
            });
  }

  private void connect(int id, boolean privacy, boolean ipv6) throws Exception {
    String profile = store.current();
    boolean strict = store.strict(), dnsOn = store.customDns();
    boolean phonePreference = store.prefs.getBoolean("phoneNodeDns", true);
    boolean hijackPreference = store.hijackDns();
    boolean legacy = store.prefs.getBoolean("legacyStack", false);
    boolean blockQuic = store.blockQuic();
    boolean tcpConcurrent = store.tcpConcurrent();
    boolean unifiedDelay = store.unifiedDelay();
    boolean liveConnections = store.liveConnections();
    String customDns = store.dns();
    encryptedDns = privacy;
    boolean hijack = hijackPreference || encryptedDns;
    String mode = store.mode();
    String gemini = store.prefs.getString("gemini." + profile, "");
    boolean residentialGuard = store.residentialGuard();
    String primary = store.prefs.getString("primary." + profile, "");
    List<Store.App> installed = store.apps();
    Set<String> owners = new HashSet<>();
    if (!gemini.isEmpty())
      for (Store.App app : installed)
        if (app.pkg.equals(ProfileConfig.GOOGLE) || app.pkg.equals(ProfileConfig.GEMINI))
          owners.add(app.key);
    boolean phoneDns =
        !encryptedDns
            && phonePreference
            && (!dnsOn
                || ProfileConfig.list(ProfileConfig.dns(customDns).get("proxy-server-nameserver"))
                    .isEmpty());
    DohBootstrap.reset();
    nodeFailure = null;
    long probeDeadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(4900);
    watchNetwork();
    awaitInitialNetworks();
    physicalNetwork = underlyingNetwork();
    platformDns = platformDns(updateNetworkInfo(physicalNetwork));
    sessionIpv6 = ipv6;
    secureProvider = store.privacyProvider();
    secureTarget = store.prefs.getString("dnsTarget." + profile, "");
    liveDnsPolicy = encryptedDns ? "加密 / " + secureProvider
        : (dnsOn ? "自定义" : "订阅") + (phoneDns ? " / 节点使用手机网络 DNS" : "");
    if (encryptedDns) {
      probedNetwork = physicalNetwork;
      secureEndpoint = probe(probedNetwork, probeDeadline);
    } else if (captiveOnly) {
      recordFailure("Wi-Fi 认证");
      throw new IOException(networkIssue);
    }
    if (!encryptedDns) nodeResolver = new NodeDns(
        () -> physicalNetwork, () -> captiveOnly, f -> {
          nodeFailure = f;
          recordFailure("节点 DNS / " + f.kind.name());
        });
    Map<String, String> policies = store.policies(profile);
    String node = phoneDns ? nodeResolver.endpoint() : "";
    BenchRoute testing = new BenchRoute(profile);
    String bridge = encryptedDns ? "" : nodeResolver.endpoint();
    String target = secureTarget;
    DohBootstrap.Endpoint selected = secureEndpoint;
    File home = new File(getFilesDir(), "clash");
    home.mkdirs();
    ProfileConfig.ChainConfig chain;
    List<ResidentialProxy.Node> residentialNodes;
    ProfileConfig.Rendered rendered;
    String merged;
    synchronized (store.prefs) {
      String raw = store.raw(profile);
      chain = store.resolveChain(profile, store.chainConfig(profile), !gemini.isEmpty() &&
          ("rule".equals(mode) || "auto".equals(mode)));
      if (ProfileConfig.strictResidentialMissing(chain)) {
        tuns.replace(() -> establish(id, ipv6, true, true));
        throw new IllegalArgumentException(chain.missingMessage());
      }
      residentialNodes = store.residentialNodes();
      String googleTarget = store.geminiTarget(profile, raw, residentialNodes);
      residentialRuntime = !residentialNodes.isEmpty() || (chain.enabled && chain.external()) || chain.geminiExit != null;
      java.util.function.Function<Boolean, ProfileConfig.Rendered> render = usePlatform -> ProfileConfig.renderProfile(
          raw, ipv6, dnsOn, customDns,
          policies, googleTarget, owners, mode, privacy, target, node, selected, usePlatform ? bridge : "",
          blockQuic, chain, primary, tcpConcurrent, unifiedDelay, liveConnections,
          residentialNodes, residentialGuard, testing);
      renderSession = usePlatform -> render.apply(usePlatform).yaml;
      rendered = render.apply(!privacy && platformDns);
      testing.excludedEntries = rendered.excludedEntries;
      globalChainTarget = rendered.globalChainTarget;
      selectChainTarget = rendered.selectChainTarget;
      selectChainGroups = rendered.selectChainGroups;
      merged = rendered.yaml;
      File dir = new File(home, profile);
      dir.mkdirs();
      runtimeConfig = new File(dir, "config.yaml");
      currentRuntimeConfig = runtimeConfig;
      String exitId = rendered.residentialExitId;
      if (chain.strictNoFallback && !exitId.isEmpty())
        onResidentialDeleted = deleted -> {
          if (exitId.equals(deleted)) blockDeletedExit(id, ipv6, ProfileConfig.RESIDENTIAL_DELETED);
        };
      if ((chain.enabled && chain.external()) || chain.geminiExit != null) {
        onProfileChanged = sourceId -> {
          boolean lostChain = chain.enabled && sourceId.equals(chain.exitProfileId) &&
              store.resolveExit(profile, sourceId, chain.exitProxyName) == null;
          boolean lostGemini = chain.geminiExit != null && sourceId.equals(chain.geminiExit.profileId) &&
              store.resolveExit(profile, sourceId, chain.geminiExit.name) == null;
          if (lostChain && chain.strictNoFallback) blockDeletedExit(id, ipv6, ProfileConfig.PROFILE_EXIT_DELETED);
          else if ((lostChain || lostGemini) && !obsolete(id)) finishStop(supersede(true));
        };
      }
      Store.write(runtimeConfig, merged);
    }
    if (!initialized) {
      for (String file : new String[] {"geoip.metadb", "geosite.dat", "ASN.mmdb", "BundleMRS.7z"}) {
        File dst = new File(home, file);
        if (dst.exists()) continue;
        File tmp = new File(home, file + ".part");
        try (InputStream in = getAssets().open(file);
            OutputStream out = new FileOutputStream(tmp)) {
          byte[] buf = new byte[65536];
          int n;
          while ((n = in.read(buf)) != -1) out.write(buf, 0, n);
        }
        if (!tmp.renameTo(dst)) throw new IOException("无法准备规则数据库。");
      }
      Core.init(Core.utf(home.getPath()), Build.VERSION.SDK_INT);
      Core.observe(events);
      RouteEvents.observingSink = Core::setObserving;
      RouteEvents.syncNativeGate();
      initialized = true;
    }
    ownsEngine = true;
    Core.packages(Core.utf(packagePairs(installed)));
    refreshDns(id);
    loadConfig(id);
    String fallback = rendered.guardedGlobal ? rendered.globalPreferredTarget : rendered.catchAllTarget;
    String effectiveMode = rendered.guardedGlobal ? "global" : rendered.effectiveMode;
    applySelections(profile, effectiveMode, testing.group, fallback);
    synchronized (tuns) {
      if (obsolete(id)) return;
      events.begin(!residentialRuntime && !gemini.isEmpty(), liveConnections && !residentialRuntime,
          rendered.chainNodeName, owners);
    }
    forward(id, ipv6, strict || encryptedDns, hijack, legacy);
    synchronized (tuns) {
      if (obsolete(id)) return;
      appliedPrivacyDns = privacy;
      appliedPrivacyProvider = secureProvider;
      appliedPhoneNodeDns = phonePreference;
      appliedCustomDns = dnsOn;
      appliedHijackDns = hijackPreference;
      appliedStrict = strict;
      appliedIpv6 = ipv6;
      appliedLegacyStack = legacy;
      appliedBlockQuic = blockQuic;
      appliedTcpConcurrent = tcpConcurrent;
      appliedUnifiedDelay = unifiedDelay;
      appliedLiveConnections = liveConnections && !residentialRuntime;
      appliedResidentialCount = residentialNodes.size() + (chain.external() && rendered.isResidentialExit ? 1 : 0);
      appliedResidentialGuard = rendered.residentialGuard;
      appliedStrictNoFallback = chain.enabled && chain.strictNoFallback;
      boolean strictGlobalAll = chain.strictNoFallback && !globalChainTarget.isEmpty();
      appliedStrictGlobalTarget = strictGlobalAll ? globalChainTarget : "";
      appliedStrictGlobalAll = strictGlobalAll;
      appliedSelectChainTarget = selectChainTarget;
      appliedDnsLabel = dnsLabel();
      traffic.clear();
      ruleTarget = fallback;
      liveMode = effectiveMode;
      webCheck = new VpnCheck(network);
      bench = testing;
      active = true;
      liveId = profile;
      detail = store.name(profile);
      state = "已连接";
      getSystemService(NotificationManager.class).notify(15, notice("已连接 · " + detail));
      meterHandler.removeCallbacks(meter);
      meterHandler.post(meter);
    }
    packagesChanged =
        new BroadcastReceiver() {
          public void onReceive(Context c, Intent i) {
            Store.invalidateAppsCache();
            serial.execute(
                () -> {
                  if (ownsEngine) Core.packages(Core.utf(packagePairs(store.apps())));
                });
          }
        };
    IntentFilter filter = new IntentFilter();
    filter.addAction(Intent.ACTION_PACKAGE_ADDED);
    filter.addAction(Intent.ACTION_PACKAGE_REMOVED);
    filter.addDataScheme("package");
    registerReceiver(packagesChanged, filter);
  }

  private void blockDeletedExit(int session, boolean ipv6, String reason) {
    int token;
    synchronized (tuns) {
      if (obsolete(session)) return;
      token = supersede(false);
    }
    serial.execute(() -> work(token, () -> {
      tuns.replace(() -> establish(token, ipv6, true, true));
      throw new IllegalArgumentException(reason);
    }));
  }

  private String dnsLabel() {
    if (encryptedDns) return "隐私 DoH · " + ("ali".equals(secureEndpoint.provider) ? "阿里" : "CF");
    if (appliedCustomDns) return "自定义 DNS";
    if (platformDns) return "系统私人 DNS";
    return appliedPhoneNodeDns ? "手机网络 DNS" : "订阅 DNS";
  }

  private static boolean platformDns(LinkProperties link) {
    return link == null || link.isPrivateDnsActive()
        || (link.getPrivateDnsServerName() != null && !link.getPrivateDnsServerName().isEmpty());
  }

  private ParcelFileDescriptor establish(int id, boolean ipv6, boolean strict, boolean guard) throws Exception {
    if (obsolete(id)) throw new InterruptedIOException("连接请求已取消");
    Builder b =
        new Builder().setSession("Lunelle Route").setMtu(9000).setBlocking(false).setMetered(false);
    Routes.installAddresses(ipv6, b::addAddress, b::addDnsServer);
    // Omitting IPv6 addresses, DNS, routes AND allowFamily causes Android to block that family.
    Routes.install(ipv6, strict, (addr, prefix) -> b.addRoute(addr, prefix));
    b.setConfigureIntent(
        PendingIntent.getActivity(
            this, 0, new Intent(this, MainActivity.class), PendingIntent.FLAG_IMMUTABLE));
    // A retained guard follows Android's default underlay even after observers are torn down.
    if (!guard)
      b.setUnderlyingNetworks(physicalNetwork == null ? new Network[0] : new Network[] {physicalNetwork});
    ParcelFileDescriptor tun = b.establish();
    if (tun == null) throw new IOException("系统没有授予 VPN 权限。");
    return tun;
  }

  private void forward(int id, boolean ipv6, boolean strict, boolean hijack, boolean legacy)
      throws Exception {
    if (encryptedDns) {
      Network now = underlyingNetwork();
      if (now == null || !now.equals(probedNetwork)) {
        updateNetworkInfo(now);
        if (now == null) {
          DohBootstrap.error = captiveOnly ? DohBootstrap.Error.CAPTIVE : DohBootstrap.Error.NO_NETWORK;
          DohBootstrap.lastError = networkIssue;
          recordFailure("隐私 DNS / " + DohBootstrap.error.name());
          throw new IOException(networkIssue);
        }
        throw new IOException("物理网络在隐私 DNS 探测后已切换，请重试");
      }
    }
    try {
      tuns.forward(() -> establish(id, ipv6, strict, false), tun -> {
        int status = Core.start(tun.dup().detachFd(), ipv6, hijack, legacy, this);
        if (status != 0) throw new IOException("Mihomo 未能启动 TUN。");
        nativeTun = true;
      });
    } catch (Exception | LinkageError failure) {
      if (!encryptedDns && !platformDns) tuns.close();
      throw failure;
    }
  }

  private void loadConfig(int id) throws Exception {
    if (previousLoad != null) {
      previousLoad.awaitNativeCompletion();
      previousLoad = null;
    }
    Core.Result result = new Core.Result();
    try {
      synchronized (tuns) {
        if (obsolete(id)) throw new InterruptedException();
        activeLoad = result;
        Core.loadConfig(Core.utf(runtimeConfig.getParent()), result);
        previousLoad = result;
      }
      result.await();
      previousLoad = null;
    } catch (TimeoutException | InterruptedException | CancellationException stopped) {
      if (previousLoad == result) result.afterNativeCompletion(() -> serial.execute(() -> {
        if (previousLoad == result) {
          Core.stop();
          previousLoad = null;
        }
      }));
      throw stopped;
    } catch (Exception invalid) {
      if (residentialRuntime) throw new IOException("住宅代理运行配置加载失败。");
      throw invalid;
    } finally {
      synchronized (tuns) { activeLoad = null; }
    }
  }

  private void applySelections(String profile, String mode, String benchGroup, String preferred)
      throws Exception {
    boolean forceChain = "global".equals(mode) && !globalChainTarget.isEmpty();
    Map<String, String> selections = new TreeMap<>();
    synchronized (store.prefs) {
      String targetKey = "chainSelectionTarget." + profile;
      String previousChain = store.prefs.getString(targetKey, "");
      SharedPreferences.Editor edit = store.prefs.edit().putString(targetKey, selectChainTarget);
      for (Map.Entry<String, String> selection : store.selections(profile).entrySet()) {
        String group = selection.getKey(), saved = selection.getValue();
        if (!previousChain.isEmpty() && previousChain.equals(saved)) {
          edit.putString("node." + profile + "." + group, CHAIN_SELECTION);
        }
        selections.put(group, restoreSelection(saved, previousChain, selectChainTarget));
      }
      edit.apply();
    }
    for (Map.Entry<String, String> selection : selections.entrySet()) {
      if ((forceChain || !"global".equals(mode)) && "GLOBAL".equals(selection.getKey())) continue;
      String target = selection.getValue();
      if (target.isEmpty()) continue;
      if (selectChainTarget.equals(target)) {
        if (!selectChainGroups.contains(selection.getKey()) || !Core.selectVerified(selection.getKey(), target))
          throw new IOException("已选链式出口不可用，请在策略组中重新选择。");
      } else Core.select(Core.utf(selection.getKey()), Core.utf(target));
    }
    if (forceChain) {
      if (!Core.selectVerified("GLOBAL", globalChainTarget)) throw new IOException("全局链式出口切换未生效。");
    } else if ("global".equals(mode)) {
      ensureGlobalProxy(selections.get("GLOBAL"), benchGroup, preferred);
    }
  }

  private void ensureGlobalProxy(String saved, String benchGroup, String preferred)
      throws Exception {
    org.json.JSONObject group = new org.json.JSONObject(Core.text(Core.group(Core.utf("GLOBAL"))));
    org.json.JSONArray members = group.getJSONArray("proxies");
    if (saved != null && !saved.isEmpty()) {
      if (saved.equals(group.optString("now")) || Core.selectVerified("GLOBAL", saved)) return;
      throw new IOException("已选全局出口不可用，请在全局节点中重新选择。");
    }
    String current = group.optString("now");
    for (int i = 0; i < members.length(); i++) {
      org.json.JSONObject member = members.getJSONObject(i);
      String name = member.optString("name");
      String type = member.optString("type").toLowerCase(Locale.ROOT);
      if (name.equals(benchGroup)
          || type.startsWith("reject")
          || type.equals("direct")
          || type.equals("pass")
          || type.equals("compatible")
          || type.equals("dns")) continue;

      if (name.equals(preferred) && !name.equals("GLOBAL") && Core.selectVerified("GLOBAL", name))
        return;
    }
    for (int i = 0; i < members.length(); i++) {
      org.json.JSONObject member = members.getJSONObject(i);
      String type = member.optString("type").toLowerCase(Locale.ROOT);
      if (current.equals(member.optString("name"))
          && !current.equals(benchGroup)
          && !member.optBoolean("isGroup")
          && !Arrays.asList("direct", "pass", "compatible", "dns").contains(type)
          && !type.startsWith("reject")) return;
    }
    String firstGroup = "";
    for (int i = 0; i < members.length(); i++) {
      org.json.JSONObject node = members.getJSONObject(i);
      String name = node.optString("name");
      String type = node.optString("type").toLowerCase(Locale.ROOT);
      if (name.equals(benchGroup)
          || type.startsWith("reject")
          || type.equals("direct")
          || type.equals("pass")
          || type.equals("compatible")
          || type.equals("dns")) continue;
      if (node.optBoolean("isGroup")) {
        if (firstGroup.isEmpty()) firstGroup = name;
        continue;
      }
      if (Core.selectVerified("GLOBAL", name)) return;
    }
    if (!firstGroup.isEmpty() && Core.selectVerified("GLOBAL", firstGroup)) return;
    throw new IOException("全局模式没有可用的代理节点。请检查订阅。");
  }

  static String packagePairs(List<Store.App> installed) {
    // CMFA QueryAppByUid returns one string per full UID. Use the same shared-UID key as the rules.
    Map<Integer, String> pairs = new TreeMap<>();
    for (Store.App a : installed) pairs.put(a.uid, a.key);
    StringJoiner list = new StringJoiner(",");
    for (Map.Entry<Integer, String> e : pairs.entrySet()) list.add(e.getKey() + ":" + e.getValue());
    return list.toString();
  }

  private final class LinkObserver extends ConnectivityManager.NetworkCallback {
    private void changed() {
      if (this != callback && this != defaultCallback) return;
      if (!meterHandler.hasCallbacks(refreshNetwork)) meterHandler.postDelayed(refreshNetwork, 250);
    }

    @Override
    public void onAvailable(Network net) {
      changed();
    }

    @Override
    public void onLost(Network net) {
      if (this == callback) blocked.remove(net);
      changed();
    }

    @Override
    public void onBlockedStatusChanged(Network net, boolean isBlocked) {
      if (this == callback) {
        synchronized (blocked) {
          blocked.put(net, isBlocked);
          blocked.notifyAll();
        }
      }
      changed();
    }

    @Override
    public void onLinkPropertiesChanged(Network net, LinkProperties link) {
      changed();
    }

    @Override
    public void onCapabilitiesChanged(Network net, NetworkCapabilities caps) {
      changed();
    }
  }

  private void watchNetwork() {
    systemDns = new SystemDns();
    NetworkRequest req =
        new NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build();
    LinkObserver physical = new LinkObserver();
    callback = physical;
    try {
      network.registerNetworkCallback(req, physical, meterHandler);
    } catch (RuntimeException failure) {
      callback = null;
      throw failure;
    }
    LinkObserver activeNetwork = new LinkObserver();
    network.registerDefaultNetworkCallback(activeNetwork, meterHandler);
    defaultCallback = activeNetwork;
  }

  private boolean physical(NetworkCapabilities caps) {
    return caps != null
        && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
        && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
        && !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN);
  }

  private void awaitInitialNetworks() throws InterruptedException {
    // Android delivers the initial blocked state immediately after each onAvailable.
    // Wait off the main thread. Networks with unknown UID access stay ineligible.
    Set<Network> expected = new HashSet<>();
    for (Network n : network.getAllNetworks())
      if (physical(network.getNetworkCapabilities(n))) expected.add(n);
    long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(750);
    synchronized (blocked) {
      while (!blocked.keySet().containsAll(expected)) {
        long remaining = deadline - System.nanoTime();
        if (remaining <= 0) break;
        TimeUnit.NANOSECONDS.timedWait(blocked, remaining);
      }
    }
  }

  static int rankNetwork(boolean vpn, boolean captive, boolean suspended, boolean blocked,
      boolean validated, boolean activeNetwork, int transportRank) {
    if (vpn || captive || suspended || blocked) return Integer.MAX_VALUE;
    return (validated ? 0 : 16) + (activeNetwork ? 0 : 4) + transportRank;
  }

  private Network underlyingNetwork() {
    Network activeNetwork = network.getActiveNetwork();
    Network best = null;
    int bestRank = Integer.MAX_VALUE;
    boolean portal = false;
    for (Network n : network.getAllNetworks()) {
      NetworkCapabilities caps = network.getNetworkCapabilities(n);
      if (!physical(caps)) continue;
      boolean captive = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL);
      boolean suspended = !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_SUSPENDED);
      boolean denied = !Boolean.FALSE.equals(blocked.get(n));
      portal |= captive && !suspended && !denied;
      int transport = caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ? 0
          : caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) ? 1 : 2;
      int rank = rankNetwork(false, captive, suspended, denied,
          caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED), n.equals(activeNetwork), transport);
      if (rank == Integer.MAX_VALUE) continue;
      if (best == null || rank < bestRank
          || (rank == bestRank && n.getNetworkHandle() < best.getNetworkHandle())) {
        best = n;
        bestRank = rank;
      }
    }
    captiveOnly = best == null && portal;
    return best;
  }

  private LinkProperties updateNetworkInfo(Network n) {
    NetworkCapabilities caps = n == null ? null : network.getNetworkCapabilities(n);
    LinkProperties link = n == null ? null : network.getLinkProperties(n);
    networkIssue = n != null ? "" : WebFailure.bootstrap(
        captiveOnly ? DohBootstrap.Error.CAPTIVE : DohBootstrap.Error.NO_NETWORK, "");
    networkType = caps == null ? (captiveOnly ? "Wi-Fi（需认证）" : "无")
        : caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ? "Wi-Fi"
        : caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) ? "移动网络"
        : caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) ? "以太网" : "其他物理网络";
    validated = caps != null && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED);
    privateDnsState = link == null ? "未知" : link.getPrivateDnsServerName() != null
        ? (link.isPrivateDnsActive() ? "严格（生效）" : "严格（未生效）")
        : link.isPrivateDnsActive() ? "自动（生效）" : "未生效";
    return link;
  }

  private DohBootstrap.Endpoint probe(Network n, long deadline) throws IOException {
    try {
      return DohBootstrap.select(this, n, captiveOnly, secureProvider, sessionIpv6, deadline);
    } catch (IOException failure) {
      recordFailure("隐私 DNS / " + DohBootstrap.error.name());
      throw failure;
    }
  }

  private void refreshDns(int id) throws Exception {
    Network physical = underlyingNetwork();
    boolean changed = !Objects.equals(physical, physicalNetwork);
    boolean previouslyValidated = validated;
    String previousIssue = networkIssue;
    LinkProperties link = updateNetworkInfo(physical);
    String change = systemDns.update(
        physical == null ? 0 : physical.getNetworkHandle(),
        link == null ? Collections.emptyList() : link.getDnsServers(), encryptedDns,
        link != null && link.isPrivateDnsActive(), link == null ? null : link.getPrivateDnsServerName());
    boolean nextPlatform = platformDns(link);
    if (active && !encryptedDns && nextPlatform != platformDns)
      tuns.replace(() -> establish(id, sessionIpv6, true, true));
    if (nodeResolver != null) {
      synchronized (nodeResolver) {
        if (change != null || changed) nodeResolver.invalidateInFlight();
        physicalNetwork = physical;
      }
    } else physicalNetwork = physical;
    if (changed && active)
      setUnderlyingNetworks(physical == null ? new Network[0] : new Network[] {physical});
    if (change != null) Core.dns(Core.utf(change));
    if (!encryptedDns && nextPlatform != platformDns) {
      platformDns = nextPlatform;
      Store.write(runtimeConfig, renderSession.apply(platformDns));
      if (active) {
        reload(id);
        forward(id, sessionIpv6, appliedStrict, appliedHijackDns, appliedLegacyStack);
        appliedDnsLabel = dnsLabel();
      }
    }
    boolean retry = physical != null && !DohBootstrap.lastError.isEmpty()
        && (change != null || (validated && !previouslyValidated));
    boolean issueChanged = !previousIssue.equals(networkIssue);
    if (active && encryptedDns && (!Objects.equals(physical, probedNetwork) || issueChanged || retry)) {
      probedNetwork = physical;
      tuns.replace(() -> establish(id, sessionIpv6, true, true));
      long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(4900);
      DohBootstrap.Endpoint selected = probe(physical, deadline);
      if (selected != secureEndpoint) updateSecureEndpoint(id, selected);
      forward(id, sessionIpv6, true, true, appliedLegacyStack);
      appliedDnsLabel = dnsLabel();
      detail = store.name(liveId);
    } else if (active && (changed || issueChanged) && !encryptedDns) {
      detail = networkIssue.isEmpty() ? store.name(liveId) : networkIssue;
    }
  }

  private void updateSecureEndpoint(int id, DohBootstrap.Endpoint selected) throws Exception {
    String runtime;
    try (InputStream in = new android.util.AtomicFile(runtimeConfig).openRead()) { runtime = Store.read(in); }
    Map<String, Object> cfg = ProfileConfig.mapping(runtime);
    Map<String, Object> dns = ProfileConfig.dict(cfg.get("dns"));
    dns.putAll(ProfileConfig.privateDns(secureTarget, DohBootstrap.runtimeUrls(selected)));
    cfg.put("dns", dns);
    Store.write(runtimeConfig, ProfileConfig.emitRuntime(cfg, runtime));
    try {
      reload(id);
      secureEndpoint = selected;
    } catch (Exception failure) {
      DohBootstrap.error = DohBootstrap.Error.CONFIG;
      DohBootstrap.lastError = WebFailure.bootstrap(DohBootstrap.error, secureProvider);
      recordFailure("隐私 DNS 配置");
      throw failure;
    }
  }

  private void reload(int id) throws Exception {
    loadConfig(id);
    applySelections(liveId, liveMode, bench.group, ruleTarget);
  }

  @FunctionalInterface
  interface SocketBinder {
    void bind(int fd) throws IOException;
  }

  private final java.util.function.IntPredicate protectFd = this::protect;
  private final SocketBinder bindFd = fd -> {
    Network selected = physicalNetwork;
    if (selected == null) return;
    try (ParcelFileDescriptor dup = ParcelFileDescriptor.fromFd(fd)) {
      selected.bindSocket(dup.getFileDescriptor());
    }
  };

  public void markSocket(int fd) {
    markSocket(fd, protectFd, bindFd);
  }

  static void markSocket(int fd, java.util.function.IntPredicate protect, SocketBinder binder) {
    boolean protectedSocket;
    try {
      protectedSocket = protect.test(fd);
    } catch (RuntimeException failure) {
      protectedSocket = false;
    }
    if (!protectedSocket) {
      protectErrors.incrementAndGet();
      recordFailure("socket protect");
      return;
    }
    try {
      binder.bind(fd);
    } catch (IOException | RuntimeException failure) {
      bindErrors.incrementAndGet();
      recordFailure("socket bind");
    }
  }

  static String networkProblem() {
    return networkIssue.isEmpty() ? DohBootstrap.lastError : networkIssue;
  }

  private static void recordFailure(String stage) {
    lastStage = stage;
    failures.incrementAndGet();
  }

  static void recordWebFailure(WebFailure.Stage stage) {
    recordFailure("网页检测 / " + stage.name);
  }

  static String exportDiagnostics(Store store) {
    String version = "未知";
    if (store != null) {
      try {
        String name = store.context.getPackageManager()
            .getPackageInfo(store.context.getPackageName(), 0).versionName;
        if (name != null && name.matches("[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}")) version = name;
      } catch (android.content.pm.PackageManager.NameNotFoundException ignored) {}
    }
    boolean connected = active;
    String mode = connected ? liveMode : store == null ? "" : store.mode();
    if (!Arrays.asList("auto", "rule", "global", "direct").contains(mode)) mode = "未知";
    String policy = connected ? liveDnsPolicy : store == null ? "未知" : store.privacyDns() ? "加密 / " + store.privacyProvider()
        : store.customDns() ? "自定义" : "订阅";
    NodeDns.Failure recent = nodeFailure;
    String quic = connected ? (!"rule".equals(mode) ? "当前模式不适用" : appliedBlockQuic ? "开启" : "关闭")
        : store == null ? "未知" : store.blockQuic() ? "已设置为开启" : "已设置为关闭";
    String tcp = "未知", delay = "未知";
    if (connected || store != null) {
      tcp = (connected ? appliedTcpConcurrent : store.tcpConcurrent()) ? "开启" : "关闭";
      delay = (connected ? appliedUnifiedDelay : store.unifiedDelay()) ? "开启" : "关闭";
    }
    return "Lunelle Route " + version + "\nAndroid API " + Build.VERSION.SDK_INT
        + "\n模式 " + mode + "\nDNS 策略 " + policy
        + "\n阻断 QUIC（UDP 443） " + quic
        + "\n性能调优 TCP并发=" + tcp + " · 统一延迟=" + delay
        + (connected ? "\n住宅节点 " + appliedResidentialCount
            + " · STUN 阻断 " + (appliedResidentialGuard ? "开启" : "关闭")
            + " · 防串 IP " + (appliedStrictNoFallback ? "开启" : "关闭") : "")
        + "\nDoH 引导 " + (DohBootstrap.probing ? "探测中"
            : DohBootstrap.error != DohBootstrap.Error.NONE ? DohBootstrap.error.name()
            : "cf".equals(DohBootstrap.lastProvider) ? "cf" : "ali".equals(DohBootstrap.lastProvider) ? "ali" : "未探测")
        + "\n最近物理网络 " + networkType + " / 已验证 " + validated
        + "\n系统 Private DNS " + privateDnsState
        + "\n最近错误阶段 " + lastStage + "\n错误总数 " + failures.get()
        + "\n最近节点 DNS " + (recent == null ? "无" : recent.kind.name() + " (" + recent.code + ")")
        + "\nprotect 失败 " + protectErrors.get() + "\nbind 失败 " + bindErrors.get();
  }

  public int queryOwner(int protocol, String src, String dest) {
    try {
      return network.getConnectionOwnerUid(protocol, address(src), address(dest));
    } catch (RuntimeException e) {
      return -1;
    }
  }

  private static InetSocketAddress address(String addr) {
    int colon = addr.lastIndexOf(':');
    String host = addr.substring(0, colon);
    if (host.startsWith("[") && host.endsWith("]")) host = host.substring(1, host.length() - 1);
    return new InetSocketAddress(InetAddresses.parseNumericAddress(host),
        Integer.parseInt(addr.substring(colon + 1)));
  }

  private void teardown() {
    if (ownsEngine) events.end();
    if (nodeResolver != null) {
      nodeResolver.close();
      nodeResolver = null;
    }
    physicalNetwork = null;
    VpnCheck previous = webCheck;
    webCheck = null;
    if (previous != null) previous.reset();
    liveMode = ruleTarget = "";
    bench = null;
    LineTest.cancel();
    LinkObserver primary = callback, secondary = defaultCallback;
    callback = defaultCallback = null;
    blocked.clear();
    renderSession = null;
    globalChainTarget = "";
    selectChainTarget = "";
    selectChainGroups = Collections.emptySet();
    residentialRuntime = false;
    probedNetwork = null;
    secureEndpoint = null;
    meterHandler.removeCallbacks(refreshNetwork);
    if (primary != null) network.unregisterNetworkCallback(primary);
    if (secondary != null) network.unregisterNetworkCallback(secondary);
    if (packagesChanged != null) {
      unregisterReceiver(packagesChanged);
      packagesChanged = null;
    }
    if (ownsEngine) {
      ownsEngine = false;
      meterHandler.removeCallbacks(meter);
      traffic.clear();
      CompletableFuture<Void> stop;
      synchronized (tuns) {
        nativeTun = false;
        stop = stoppingCore;
        stoppingCore = null;
      }
      if (stop == null) Core.stop();
      else stop.join();
      active = false;
      liveId = "";
    }
    appliedStrictGlobalAll = false;
    appliedStrictGlobalTarget = appliedSelectChainTarget = "";
    synchronized (store.prefs) {
      if (runtimeConfig != null) {
        deleteStoppedRuntimeConfig(runtimeConfig);
        runtimeConfig = null;
      }
    }
  }

  static void deleteStoppedRuntimeConfig(File config) {
    if (config.equals(currentRuntimeConfig)) {
      currentRuntimeConfig = null;
      onResidentialDeleted = null;
      onProfileChanged = null;
    }
    Store.deleteRuntimeConfig(config);
  }

  @Override
  public void onRevoke() {
    finishStop(supersede(true));
  }

  @Override
  public void onDestroy() {
    destroyed = true;
    supersede(true);
    serial.execute(
        () -> {
          boolean wasRunning = ownsEngine || "正在连接".equals(state) || "正在断开".equals(state)
              || blockedFailure;
          teardown();
          if (wasRunning) {
            state = "已断开";
            detail = "";
          }
        });
    super.onDestroy();
  }
}
