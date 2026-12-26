package app.lunelle.route;

import android.animation.ValueAnimator;
import android.app.*;
import android.content.*;
import android.content.res.ColorStateList;
import android.database.Cursor;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.net.*;
import android.os.*;
import android.provider.OpenableColumns;
import android.provider.Settings;
import android.text.TextUtils;
import android.view.*;
import android.view.animation.AccelerateDecelerateInterpolator;
import android.widget.*;
import app.lunelle.route.ui.EdgeInsets;
import app.lunelle.route.ui.ThemePalette;
import java.io.*;
import java.util.*;
import java.util.concurrent.*;
import org.json.*;

public final class MainActivity extends Activity {
  private static final int WHITE = 0xffffffff;
  private static final ExecutorService workPool = Executors.newSingleThreadExecutor();
  private static final Object workLock = new Object();
  private static volatile boolean workRunning = false;
  private static volatile String workMessage = "";
  private static volatile boolean workDonePending = false;
  private static volatile Throwable workErrorPending = null;
  private static volatile MainActivity activeHost = null;

  private final ExecutorService io = Executors.newSingleThreadExecutor();
  private final Handler handler = new Handler(Looper.getMainLooper());
  private Store store;
  private ThemePalette theme;
  private LinearLayout root, topBar, body, nav, dockWrap;
  private ScrollView scrollView;
  private int tab;
  private int[] tabScrollY = new int[4];
  private List<Store.App> allApps;
  private List<String> targets = Collections.emptyList();
  private String appProfile = null, signature = "";
  private View power, haloView;
  private boolean haloBusy = false, haloActive = false, resumed = false;
  private ValueAnimator pulseAnimator;
  private AlertDialog activeWorkDialog;
  private TextView downSpeed, upSpeed, volume;
  private SpeedChart chart;
  private Button testButton;
  private TextView testResult, webResult;
  private LinearLayout webBanner;
  private Button checkButton;
  private boolean justEdited = false, loadingApps = false;
  private Runnable pendingAppFilter;

  // The UI retains names and protocol hints only. Credentials are resolved afresh by the service.
  private List<ProfileConfig.ProfileExit> exitCatalog = Collections.emptyList();
  private long catalogRevision = -1, loadingRevision = -1;
  private Runnable afterCatalog;

  private boolean catalogReady(Runnable pending) {
    long rev = store.prefs.getLong("profileRevision", 0);
    if (catalogRevision == rev) return true;
    if (pending != null) afterCatalog = pending;
    if (loadingRevision != rev) {
      loadingRevision = rev;
      io.execute(() -> {
        List<ProfileConfig.ProfileExit> rows = store.catalog();
        runOnUiThread(() -> {
          if (isDestroyed() || loadingRevision != rev) return;
          loadingRevision = -1;
          if (rev != store.prefs.getLong("profileRevision", 0)) { catalogReady(null); return; }
          exitCatalog = rows;
          catalogRevision = rev;
          if (tab == 0 || tab == 1) render();
          Runnable next = afterCatalog;
          afterCatalog = null;
          if (next != null) next.run();
        });
      });
    }
    return false;
  }

  private List<ProfileConfig.ProfileExit> otherExits(String activeId) {
    List<ProfileConfig.ProfileExit> result = new ArrayList<>();
    for (ProfileConfig.ProfileExit e : exitCatalog) if (!activeId.equals(e.profileId)) result.add(e);
    return result;
  }

  private String residentialSummary(String activeId) {
    int count = 0;
    for (ProfileConfig.ProfileExit e : exitCatalog) if (e.residential && !e.profileId.equals(activeId)) count++;
    return "独立库 " + store.residentialNodes().size() + " 个 · 其他配置 " + count + " 个住宅落地";
  }

  private boolean missingExit(ProfileConfig.ChainConfig chain) {
    if (!chain.external()) return chain.exit.startsWith(ProfileConfig.MISSING_RESIDENTIAL);
    return catalogRevision == store.prefs.getLong("profileRevision", 0) &&
        exitCatalog.stream().noneMatch(e -> e.matches(chain.exitProfileId, chain.exitProxyName));
  }

  private final Runnable poll =
      new Runnable() {
        public void run() {
          if (store == null) return;
          String latest =
              RouteService.state
                  + "|"
                  + RouteService.detail
                  + "|"
                  + RouteService.appliedDnsLabel
                  + "|"
                  + DohBootstrap.probing
                  + "|"
                  + DohBootstrap.lastProvider
                  + "|"
                  + DohBootstrap.lastError;
          if (!latest.equals(signature)) {
            signature = latest;
            if (tab == 0 || tab == 3) render();
          }
          if (tab == 0) refreshMeter();
          handler.postDelayed(this, 1000);
        }
      };

  @Override
  public void onCreate(Bundle state) {
    super.onCreate(state);
    CrashGuard.install(this);
    String priorCrash = CrashGuard.readAndClear(this);
    if (!priorCrash.isEmpty()) {
      showCrashFallback(priorCrash, state);
      return;
    }
    initMain(state);
  }

  private void initMain(Bundle state) {
    try {
      store = new Store(this);
      if (state != null) {
        tab = state.getInt("tab", 0);
        if (tab < 0 || tab > 3) tab = 0;
        int[] savedScroll = state.getIntArray("tabScrollY");
        if (savedScroll != null && savedScroll.length == 4) tabScrollY = savedScroll;
      }
      activeHost = this;
      render();
      syncWorkUi();
      if (resumed) {
        handler.removeCallbacks(poll);
        handler.post(poll);
      }
    } catch (Throwable t) {
      CrashGuard.save(this, Thread.currentThread(), t);
      showCrashFallback(CrashGuard.readAndClear(this), null);
    }
  }

  private void showCrashFallback(String trace, Bundle savedState) {
    LinearLayout box = new LinearLayout(this);
    box.setOrientation(LinearLayout.VERTICAL);
    int padPx = Math.round(20f * getResources().getDisplayMetrics().density);
    box.setPadding(padPx, padPx * 2, padPx, padPx);
    TextView heading = new TextView(this);
    heading.setText("上次启动遇到异常（已记录脱敏堆栈）");
    heading.setTextSize(18);
    box.addView(heading);

    LinearLayout bar = new LinearLayout(this);
    bar.setPadding(0, padPx / 2, 0, padPx / 2);
    Button copyBtn = new Button(this);
    copyBtn.setText("复制报错堆栈");
    copyBtn.setOnClickListener(
        v -> {
          ClipboardManager cm = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
          if (cm != null) {
            cm.setPrimaryClip(ClipData.newPlainText("Lunelle Route Crash", trace));
            Toast.makeText(this, "已复制堆栈", Toast.LENGTH_SHORT).show();
          }
        });
    bar.addView(copyBtn);
    Button contBtn = new Button(this);
    contBtn.setText("继续进入应用");
    contBtn.setOnClickListener(v -> initMain(savedState));
    bar.addView(contBtn);
    box.addView(bar);

    ScrollView sv = new ScrollView(this);
    TextView detail = new TextView(this);
    detail.setText(trace);
    detail.setTextSize(11);
    detail.setTypeface(Typeface.MONOSPACE);
    detail.setTextIsSelectable(true);
    sv.addView(detail);
    box.addView(sv, new LinearLayout.LayoutParams(-1, 0, 1));
    setContentView(box);
  }

  @Override
  protected void onSaveInstanceState(Bundle b) {
    super.onSaveInstanceState(b);
    if (scrollView != null && tab >= 0 && tab < tabScrollY.length) {
      tabScrollY[tab] = scrollView.getScrollY();
    }
    b.putInt("tab", tab);
    b.putIntArray("tabScrollY", tabScrollY);
  }

  @Override
  protected void onResume() {
    super.onResume();
    resumed = true;
    activeHost = this;
    if (store == null) return;
    startPulseIfNeeded();
    syncWorkUi();
    handler.post(poll);
  }

  @Override
  protected void onPause() {
    resumed = false;
    handler.removeCallbacks(poll);
    stopPulse();
    super.onPause();
  }

  @Override
  protected void onDestroy() {
    if (activeHost == this) activeHost = null;
    dismissWorkDialog();
    stopPulse();
    if (pendingAppFilter != null) {
      handler.removeCallbacks(pendingAppFilter);
      pendingAppFilter = null;
    }
    io.shutdown();
    super.onDestroy();
  }

  private void dismissWorkDialog() {
    if (activeWorkDialog != null) {
      try {
        activeWorkDialog.dismiss();
      } catch (Exception ignored) {
      }
      activeWorkDialog = null;
    }
  }

  private void startPulseIfNeeded() {
    stopPulse();
    if (!resumed || tab != 0 || haloView == null || !haloActive || !animationsEnabled()) return;
    final View targetHalo = haloView;
    final boolean isBusy = haloBusy;
    pulseAnimator = ValueAnimator.ofFloat(isBusy ? 0.90f : 0.96f, isBusy ? 1.08f : 1.03f);
    pulseAnimator.setDuration(isBusy ? 900L : 2200L);
    pulseAnimator.setRepeatCount(ValueAnimator.INFINITE);
    pulseAnimator.setRepeatMode(ValueAnimator.REVERSE);
    pulseAnimator.setInterpolator(new AccelerateDecelerateInterpolator());
    pulseAnimator.addUpdateListener(
        a -> {
          float s = (Float) a.getAnimatedValue();
          targetHalo.setScaleX(s);
          targetHalo.setScaleY(s);
          targetHalo.setAlpha(isBusy ? 0.95f - (s - 0.90f) * 2.5f : 0.72f);
        });
    pulseAnimator.start();
  }

  private void stopPulse() {
    if (pulseAnimator != null) {
      pulseAnimator.cancel();
      pulseAnimator = null;
    }
  }

  private boolean animationsEnabled() {
    try {
      return Settings.Global.getFloat(
              getContentResolver(), Settings.Global.ANIMATOR_DURATION_SCALE, 1f)
          > 0f;
    } catch (Exception ignored) {
      return true;
    }
  }

  private AlertDialog.Builder dialogBuilder() {
    int style =
        theme != null && theme.dark
            ? android.R.style.Theme_Material_Dialog_Alert
            : android.R.style.Theme_Material_Light_Dialog_Alert;
    return new AlertDialog.Builder(this, style);
  }

  int dp(float n) {
    return Math.round(n * getResources().getDisplayMetrics().density);
  }

  LinearLayout col() {
    LinearLayout l = new LinearLayout(this);
    l.setOrientation(LinearLayout.VERTICAL);
    return l;
  }

  LinearLayout row() {
    LinearLayout l = new LinearLayout(this);
    l.setGravity(Gravity.CENTER_VERTICAL);
    return l;
  }

  TextView text(String s, int size, int color, boolean bold) {
    TextView v = new TextView(this);
    v.setText(s);
    v.setTextSize(size);
    v.setTextColor(color);
    v.setTypeface(Typeface.create(bold ? "sans-serif-medium" : "sans-serif", Typeface.NORMAL));
    v.setIncludeFontPadding(true);
    return v;
  }

  GradientDrawable shape(int color, int r) {
    GradientDrawable d = new GradientDrawable();
    d.setColor(color);
    d.setCornerRadius(dp(r));
    return d;
  }

  void pad(View v, int x, int y) {
    v.setPadding(dp(x), dp(y), dp(x), dp(y));
  }

  void gap(LinearLayout parent, int h) {
    parent.addView(new View(this), 1, dp(h));
  }

  void weight(LinearLayout l, View v) {
    l.addView(v, new LinearLayout.LayoutParams(0, -2, 1));
  }

  void hint(String message) {
    Toast.makeText(this, message, Toast.LENGTH_SHORT).show();
  }

  void error(Throwable t) {
    if (isFinishing() || isDestroyed()) return;
    String s = t.getMessage();
    // Network errors can include a subscription's private query string.
    if (s != null) s = s.replaceAll("https?://[^\\s]+", "[远程地址]");
    dialogBuilder()
        .setTitle("操作未完成")
        .setMessage(s == null ? "请检查配置后重试。" : s)
        .setPositiveButton("知道了", null)
        .show();
  }

  Button button(String label, int bg, int ink, Runnable click) {
    Button b = new Button(this);
    b.setAllCaps(false);
    b.setText(label);
    b.setTextSize(14);
    b.setTextColor(ink);
    b.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
    b.setMaxLines(2);
    b.setEllipsize(TextUtils.TruncateAt.END);
    GradientDrawable fill = shape(bg, 13);
    int rippleColor = bg == Color.TRANSPARENT ? 0x225ca4ff : 0x28ffffff;
    b.setBackground(new RippleDrawable(ColorStateList.valueOf(rippleColor), fill, null));
    b.setStateListAnimator(null);
    b.setMinHeight(dp(44));
    b.setMinimumHeight(dp(44));
    pad(b, 14, 8);
    b.setOnClickListener(v -> click.run());
    return b;
  }

  TextView badge(String label, int bg, int border, int ink) {
    TextView v = text(label, 11, ink, true);
    v.setBackground(theme.pill(this, bg, border, 99));
    pad(v, 9, 3);
    return v;
  }

  void go(int dest) {
    if (scrollView != null && tab >= 0 && tab < tabScrollY.length) {
      tabScrollY[tab] = scrollView.getScrollY();
    }
    tab = dest;
    render();
  }

  void render() {
    if (isDestroyed() || store == null) return;
    if (tab == 0 || tab == 1) catalogReady(null);
    stopPulse();
    if (pendingAppFilter != null) {
      handler.removeCallbacks(pendingAppFilter);
      pendingAppFilter = null;
    }
    if (scrollView != null && tab >= 0 && tab < tabScrollY.length) {
      tabScrollY[tab] = scrollView.getScrollY();
    }
    chart = null;
    downSpeed = null;
    upSpeed = null;
    volume = null;
    webResult = null;
    webBanner = null;
    checkButton = null;
    testResult = null;
    testButton = null;
    power = null;
    haloView = null;
    haloActive = false;
    haloBusy = false;

    theme = ThemePalette.resolve(this, store.themeMode());

    root = col();
    root.setBackground(theme.canvasBackground());
    setContentView(root);
    EdgeInsets.enableEdgeToEdge(this, theme.dark);

    topBar = col();
    String[] names = {"Lunelle Route", "配置", "应用分流", "网络设置"};
    LinearLayout heading = row();
    topBar.addView(heading);
    if (tab == 0) {
      ImageView mark = new ImageView(this);
      mark.setImageResource(R.drawable.route_mark);
      heading.addView(mark, dp(36), dp(36));
      heading.addView(new View(this), dp(10), 1);
    }
    TextView pageTitle = text(names[tab], tab == 0 ? 22 : 26, theme.inkPrimary, true);
    pageTitle.setMaxLines(1);
    pageTitle.setEllipsize(TextUtils.TruncateAt.END);
    weight(heading, pageTitle);
    if (tab == 0) {
      TextView chip = text("配置  ⌄", 13, theme.accentPrimary, true);
      pad(chip, 12, 7);
      chip.setBackground(theme.pill(this, theme.accentPrimarySoft, theme.cardStroke, 16));
      chip.setOnClickListener(v -> go(1));
      heading.addView(chip);
    }
    root.addView(topBar);

    body = col();
    scrollView = null;
    if (tab == 2) {
      root.addView(body, new LinearLayout.LayoutParams(-1, 0, 1));
      applications();
    } else {
      scrollView = new ScrollView(this);
      scrollView.setFillViewport(false);
      scrollView.setOverScrollMode(View.OVER_SCROLL_IF_CONTENT_SCROLLS);
      scrollView.addView(body);
      root.addView(scrollView, new LinearLayout.LayoutParams(-1, 0, 1));
      if (tab == 0) overview();
      else if (tab == 1) profiles();
      else settings();
      gap(body, 22);
      final ScrollView targetSc = scrollView;
      final int targetTab = tab;
      final int restoreY = tabScrollY[targetTab];
      if (restoreY > 0) {
        targetSc.post(() -> {
          if (!isDestroyed() && tab == targetTab) targetSc.scrollTo(0, restoreY);
        });
      }
    }

    dockWrap = col();
    nav = row();
    GradientDrawable dock = shape(theme.navSurface, 24);
    dock.setStroke(Math.max(1, dp(1)), theme.navStroke);
    nav.setBackground(dock);
    nav.setElevation(dp(4));
    nav.setOutlineSpotShadowColor(theme.cardShadow);
    pad(nav, 8, 6);
    dockWrap.addView(nav, new LinearLayout.LayoutParams(-1, -2));
    root.addView(dockWrap, new LinearLayout.LayoutParams(-1, -2));

    String[] navs = {"概览", "配置", "应用", "设置"};
    int[] icons = {
      R.drawable.tab_home, R.drawable.tab_config, R.drawable.tab_apps, R.drawable.tab_settings
    };
    for (int i = 0; i < navs.length; i++) {
      final int dest = i;
      boolean activeTab = (i == tab);
      TextView n = text(navs[i], 12, activeTab ? theme.accentPrimary : theme.inkMuted, activeTab);
      n.setGravity(Gravity.CENTER);
      n.setMaxLines(1);
      android.graphics.drawable.Drawable icon = getDrawable(icons[i]).mutate();
      icon.setTint(activeTab ? theme.accentPrimary : theme.inkMuted);
      icon.setBounds(0, 0, dp(19), dp(19));
      n.setCompoundDrawables(null, icon, null, null);
      n.setCompoundDrawablePadding(dp(3));
      n.setPadding(0, dp(6), 0, dp(6));
      if (activeTab) n.setBackground(shape(theme.navPillActive, 14));
      n.setOnClickListener(v -> go(dest));
      weight(nav, n);
    }

    EdgeInsets.attach(
        root,
        (left, top, right, bottom, imeBottom) -> {
          int side = EdgeInsets.responsiveSidePaddingPx(this, left, right);
          int padL = left + side;
          int padR = right + side;
          if (topBar != null) topBar.setPadding(padL, top + dp(12), padR, dp(10));
          if (body != null) body.setPadding(padL, dp(4), padR, dp(4));
          if (dockWrap != null) {
            int dockPadL = left + Math.max(dp(14), side - dp(4));
            int dockPadR = right + Math.max(dp(14), side - dp(4));
            int bottomPad = Math.max(bottom, dp(8)) + imeBottom;
            dockWrap.setPadding(dockPadL, dp(4), dockPadR, bottomPad);
          }
        });
  }

  LinearLayout card() {
    LinearLayout c = col();
    c.setBackground(theme.roundedCard(this, 22));
    c.setElevation(theme.dark ? dp(1) : dp(2));
    c.setOutlineSpotShadowColor(theme.cardShadow);
    pad(c, 18, 16);
    body.addView(c);
    gap(body, 11);
    return c;
  }

  void title(String s) {
    gap(body, 8);
    TextView v = text(s, 15, theme.inkSecondary, true);
    v.setLetterSpacing(0.03f);
    body.addView(v);
    gap(body, 8);
  }

  void link(LinearLayout parent, String name, String desc, Runnable click) {
    LinearLayout item = row();
    pad(item, 2, 10);
    int icon = 0;
    if (name.equals("规则策略组") || name.equals("全局节点")) icon = R.drawable.route_nodes;
    else if (name.equals("Gemini 分流") || name.equals("链式代理")) icon = R.drawable.spark;
    else if (name.equals("导入订阅")) icon = R.drawable.link;
    else if (name.equals("导入本地 YAML")) icon = R.drawable.tab_config;
    else if (name.equals("编辑 DNS") || name.equals("隐私 DNS 出口")) icon = R.drawable.route_nodes;
    if (icon != 0) {
      ImageView iv = new ImageView(this);
      android.graphics.drawable.Drawable d = getDrawable(icon).mutate();
      boolean violetIcon = name.equals("Gemini 分流") || name.equals("链式代理");
      d.setTint(violetIcon ? theme.accentViolet : theme.accentPrimary);
      iv.setImageDrawable(d);
      iv.setScaleType(ImageView.ScaleType.CENTER);
      iv.setBackground(
          shape(violetIcon ? theme.accentVioletSoft : theme.accentPrimarySoft, 12));
      item.addView(iv, dp(38), dp(38));
      item.addView(new View(this), dp(11), 1);
    }
    LinearLayout words = col();
    words.addView(text(name, 16, theme.inkPrimary, true));
    if (!desc.isEmpty()) {
      TextView sub = text(desc, 13, theme.inkMuted, false);
      sub.setPadding(0, dp(2), 0, 0);
      words.addView(sub);
    }
    weight(item, words);
    TextView arrow = text("›", 22, theme.chevron, false);
    pad(arrow, 8, 0);
    item.addView(arrow);
    item.setOnClickListener(v -> click.run());
    parent.addView(item);
  }

  private String dnsSummaryLabel() {
    if (RouteService.active && !RouteService.appliedDnsLabel.isEmpty()) {
      return RouteService.appliedDnsLabel;
    }
    if (store.privacyDns()) {
      String p = DohBootstrap.lastProvider.isEmpty() ? store.privacyProvider() : DohBootstrap.lastProvider;
      if ("ali".equals(p)) return "隐私 DoH · 阿里";
      if ("cf".equals(p)) return "隐私 DoH · CF";
      return "隐私 DoH · 自动";
    }
    if (store.customDns()) return "自定义 DNS";
    return store.prefs.getBoolean("phoneNodeDns", true) ? "手机网络 DNS" : "订阅 DNS";
  }

  private boolean hasPendingSettings() {
    if (!RouteService.active) return false;
    if (justEdited || !store.current().equals(RouteService.liveId)) return true;
    boolean priv = store.privacyDns();
    if (priv != RouteService.appliedPrivacyDns) return true;
    if (priv && !store.privacyProvider().equals(RouteService.appliedPrivacyProvider)) return true;
    if (!priv && store.prefs.getBoolean("phoneNodeDns", true) != RouteService.appliedPhoneNodeDns) return true;
    if (!priv && store.customDns() != RouteService.appliedCustomDns) return true;
    boolean effectiveHijack = priv || store.hijackDns();
    if (effectiveHijack != RouteService.appliedHijackDns) return true;
    if (store.strict() != RouteService.appliedStrict) return true;
    if (store.ipv6() != RouteService.appliedIpv6) return true;
    if (store.blockQuic() != RouteService.appliedBlockQuic) return true;
    if (store.prefs.getBoolean("legacyStack", false) != RouteService.appliedLegacyStack) return true;
    if (store.tcpConcurrent() != RouteService.appliedTcpConcurrent) return true;
    if (store.unifiedDelay() != RouteService.appliedUnifiedDelay) return true;
    if (store.liveConnections() != RouteService.appliedLiveConnections) return true;
    return false;
  }

  void overview() {
    boolean running = RouteService.active;
    boolean busy = RouteService.state.startsWith("正在");
    LinearLayout hero = card();
    hero.setBackground(new IcePanel(getResources(), theme.dark));
    pad(hero, 20, 20);
    hero.setMinimumHeight(dp(150));
    hero.setGravity(Gravity.CENTER_VERTICAL);

    LinearLayout head = row();
    hero.addView(head);
    LinearLayout info = col();
    weight(head, info);

    Tone stateTone =
        busy
            ? Tone.WARNING
            : RouteService.state.contains("失败") ? Tone.BAD : running ? Tone.GOOD : Tone.NEUTRAL;

    LinearLayout pills = row();
    TextView protocol = text("● TUN / VPN", 11, stateTone.bright, true);
    protocol.setLetterSpacing(0.08f);
    protocol.setBackground(theme.pill(this, theme.heroChipBg, theme.heroChipStroke, 99));
    pad(protocol, 9, 3);
    pills.addView(protocol);
    pills.addView(new View(this), dp(6), 1);
    TextView dnsPill = text(dnsSummaryLabel(), 11, theme.inkOnHeroSub, true);
    dnsPill.setBackground(theme.pill(this, theme.heroChipBg, theme.heroChipStroke, 99));
    pad(dnsPill, 9, 3);
    dnsPill.setOnClickListener(v -> go(3));
    pills.addView(dnsPill);
    info.addView(pills);

    gap(info, 8);
    TextView bigState =
        text(
            running && RouteService.state.equals("已连接") ? "VPN 已启动" : RouteService.state,
            32,
            stateTone.bright,
            true);
    bigState.setMaxLines(1);
    bigState.setEllipsize(TextUtils.TruncateAt.END);
    info.addView(bigState);

    gap(info, 5);
    String detail =
        RouteService.detail.isEmpty()
            ? (store.current().isEmpty() ? "导入订阅以建立连接" : store.name(store.current()))
            : RouteService.detail;
    TextView profile =
        text(
            detail.replaceAll("https?://[^\\s]+", "[远程地址]"),
            13,
            stateTone == Tone.BAD ? theme.heroErrorInk : theme.inkOnHeroSub,
            false);
    profile.setMaxLines(3);
    profile.setEllipsize(TextUtils.TruncateAt.END);
    info.addView(profile);

    String shownId = running ? RouteService.liveId : store.current();
    if (!store.prefs.getString("url." + shownId, "").isEmpty()) {
      Quota q = Quota.parse(store.prefs.getString("quota." + shownId, ""));
      TextView quota = text("订阅" + q.display(), 13, Tone.quota(q).bright, true);
      gap(info, 4);
      info.addView(quota);
      quota.setOnClickListener(v -> go(1));
    }

    LinearLayout control = col();
    control.setGravity(Gravity.CENTER);
    control.setPadding(dp(12), 0, 0, 0);
    head.addView(control);

    FrameLayout orbFrame = new FrameLayout(this);
    View halo = new View(this);
    GradientDrawable haloBg = new GradientDrawable();
    haloBg.setShape(GradientDrawable.OVAL);
    haloBg.setColor(0x00000000);
    int haloStroke =
        running ? 0xaa6ff3cf : busy ? 0xbaffd17c : stateTone == Tone.BAD ? 0xaaff8da1 : 0x55a8d2ff;
    haloBg.setStroke(dp(2), haloStroke);
    halo.setBackground(haloBg);
    orbFrame.addView(halo, new FrameLayout.LayoutParams(dp(72), dp(72), Gravity.CENTER));

    ImageButton toggle = new ImageButton(this);
    toggle.setScaleType(ImageView.ScaleType.CENTER);
    toggle.setImageResource(R.drawable.power);
    GradientDrawable glass =
        new GradientDrawable(
            GradientDrawable.Orientation.TL_BR,
            running
                ? new int[] {0xf5e9fff8, 0xd99beed8, 0xb866c9c2}
                : new int[] {0xf5f2fdff, 0xd9b3e2fa, 0xb098bee8});
    glass.setShape(GradientDrawable.OVAL);
    glass.setStroke(dp(1.5f), 0xe6ffffff);
    toggle.setBackground(
        new RippleDrawable(ColorStateList.valueOf(0x455088c0), glass, null));
    toggle.setElevation(dp(4));
    String action = running ? "断开连接" : store.current().isEmpty() ? "导入配置" : "连接";
    toggle.setContentDescription(action);
    orbFrame.addView(toggle, new FrameLayout.LayoutParams(dp(60), dp(60), Gravity.CENTER));
    control.addView(orbFrame, dp(72), dp(72));

    haloView = halo;
    haloBusy = busy;
    haloActive = (busy || running);
    startPulseIfNeeded();

    gap(control, 5);
    TextView caption = text(action, 11, theme.inkOnHero, true);
    caption.setBackground(theme.pill(this, theme.heroChipBg, Color.TRANSPARENT, 99));
    pad(caption, 9, 2);
    control.addView(caption);

    View.OnClickListener activate =
        v -> {
          if (RouteService.active) service(false);
          else if (store.current().isEmpty()) go(1);
          else permission();
        };
    power = toggle;
    toggle.setOnClickListener(activate);
    caption.setOnClickListener(v -> toggle.performClick());
    toggle.setEnabled(!busy);

    if (hasPendingSettings()) {
      gap(hero, 10);
      hero.addView(button("应用更改并重新连接", 0xffe4f1ff, 0xff0f253d, this::permission));
    }

    // Surface Privacy DNS bootstrap deadlock/failure with one-tap recovery right on Home!
    boolean blockingFail =
        !running && RouteService.state.contains("失败") && RouteService.detail.contains("已阻断");
    if ((store.privacyDns() && !DohBootstrap.lastError.isEmpty() && !DohBootstrap.probing) || blockingFail) {
      gap(hero, 10);
      LinearLayout dohCard = col();
      dohCard.setBackground(theme.pill(this, theme.heroErrorBg, theme.heroErrorBorder, 14));
      pad(dohCard, 12, 10);
      String msg = !DohBootstrap.lastError.isEmpty() ? DohBootstrap.lastError : RouteService.detail;
      dohCard.addView(text(msg, 12, theme.heroErrorInk, true));
      gap(dohCard, 8);
      LinearLayout actions = row();
      String curProv = store.privacyProvider();
      if (DohBootstrap.error == DohBootstrap.Error.UNREACHABLE && !"ali".equals(curProv)) {
        weight(
            actions,
            button(
                "改用阿里 DoH",
                0xffe4f1ff,
                0xff0f253d,
                () -> {
                  store.setPrivacyProvider("ali");
                  permission();
                  render();
                }));
        actions.addView(new View(this), dp(8), 1);
      }
      if (store.privacyDns()) {
        weight(
            actions,
            button(
                "关闭隐私 DNS",
                0x38ffffff,
                WHITE,
                () -> {
                  store.prefs.edit().putBoolean("privateDns", false).apply();
                  permission();
                  render();
                }));
      }
      if (blockingFail) {
        if (actions.getChildCount() > 0) actions.addView(new View(this), dp(8), 1);
        weight(
            actions,
            button(
                "断开解除阻断",
                0x38ffffff,
                WHITE,
                () -> {
                  service(false);
                  render();
                }));
      }
      if (actions.getChildCount() > 0) dohCard.addView(actions);
      hero.addView(dohCard);
    }

    webResult = null;
    webBanner = null;
    if (running && RouteService.webCheck != null) {
      gap(hero, 12);
      webBanner = row();
      webBanner.setBackground(theme.pill(this, theme.heroChipBg, theme.heroChipStroke, 15));
      pad(webBanner, 12, 10);
      hero.addView(webBanner);

      webResult = text("", 12, theme.inkOnHero, true);
      webResult.setLineSpacing(dp(2), 1f);
      webResult.setPadding(0, 0, dp(10), 0);
      weight(webBanner, webResult);

      checkButton =
          button(
              "检测网页",
              0xffeaf3ff,
              0xff154ea3,
              () -> {
                VpnCheck check = RouteService.webCheck;
                if (check != null) {
                  check.start();
                  refreshMeter();
                }
              });
      checkButton.setMinHeight(dp(38));
      checkButton.setMinimumHeight(dp(38));
      pad(checkButton, 12, 6);
      checkButton.setContentDescription("通过当前 VPN 检测 Google 网页连接");
      webBanner.addView(checkButton);
    }

    // Real-time Speed Card
    LinearLayout meter = card();
    LinearLayout meterHead = row();
    weight(meterHead, text("实时网速", 16, theme.inkPrimary, true));
    volume = text("本次 0 B", 12, theme.inkMuted, false);
    volume.setFontFeatureSettings("tnum");
    meterHead.addView(volume);
    meter.addView(meterHead);

    gap(meter, 12);
    LinearLayout rates = row();
    meter.addView(rates);
    downSpeed = rate(rates, "↓  下载", Tone.BLUE);
    upSpeed = rate(rates, "↑  上传", Tone.VIOLET);

    chart = new SpeedChart(this, theme);
    gap(meter, 10);
    meter.addView(chart, -1, dp(64));

    gap(meter, 12);
    LinearLayout testing = row();
    meter.addView(testing);
    testResult = text("", 13, theme.inkSecondary, false);
    testResult.setPadding(0, 0, dp(10), 0);
    weight(testing, testResult);
    testButton = button("线路测试", theme.buttonSoftBg, theme.accentPrimary, this::testMenu);
    testing.addView(testButton);
    refreshMeter();

    // Routing Mode & Node Card
    LinearLayout routes = card();
    TextView modeHeading = text("代理模式", 16, theme.inkPrimary, true);
    routes.addView(modeHeading);
    gap(routes, 10);

    LinearLayout segment = row();
    segment.setBackground(theme.pill(this, theme.segmentBg, theme.cardStroke, 15));
    pad(segment, 3, 3);
    routes.addView(segment);

    String[] modes = {"rule", "global", "direct"}, labels = {"规则", "全局", "直连"};
    String mode = store.mode();
    for (int i = 0; i < modes.length; i++) {
      String m = modes[i];
      boolean on = m.equals(running && "auto".equals(mode) ? RouteService.liveMode : mode);
      Tone accent = m.equals("rule") ? Tone.BLUE : m.equals("global") ? Tone.VIOLET : Tone.GOOD;
      int activeBg = theme.dark ? accent.surface(true) : accent.ink;
      int activeInk = theme.dark ? accent.ink(true) : WHITE;
      Button choice =
          button(labels[i], on ? activeBg : Color.TRANSPARENT, on ? activeInk : theme.inkMuted, () -> changeMode(m));
      choice.setSelected(on);
      choice.setContentDescription(labels[i] + (on ? "，已选中" : ""));
      choice.setMinHeight(dp(38));
      choice.setMinimumHeight(dp(38));
      pad(choice, 8, 6);
      choice.setTextSize(14);
      if (on) choice.setElevation(dp(1));
      weight(segment, choice);
      if (i < 2) segment.addView(new View(this), dp(4), 1);
    }
    if (mode.equals("auto") && !store.current().isEmpty()) {
      TextView follow = text("当前随订阅模式", 12, theme.inkMuted, false);
      pad(follow, 0, 5);
      routes.addView(follow);
    }

    String id = store.current();
    boolean live = running && id.equals(RouteService.liveId);
    String group = live ? primaryGroup() : "";
    if ("global".equals(live ? RouteService.liveMode : mode)) group = "GLOBAL";
    String node = store.selections(id).get(group);
    if (live && !group.isEmpty()) {
      try {
        node = new JSONObject(Core.text(Core.group(Core.utf(group)))).optString("now");
      } catch (Exception ignored) {
      }
    }
    final String selected = group;
    String effectiveMode = live ? RouteService.liveMode : mode;
    if (!"direct".equals(effectiveMode))
      link(
          routes,
          "global".equals(effectiveMode) ? "全局节点" : "规则策略组",
          node == null || node.isEmpty()
              ? (id.isEmpty()
                  ? "导入配置后选择"
                  : live && !"global".equals(effectiveMode)
                      ? (RouteService.ruleTarget.isEmpty()
                          ? "按订阅规则分流 · 查看策略组"
                          : "兜底出口 · " + RouteService.ruleTarget)
                      : "选择节点或策略组")
              : ("rule".equals(effectiveMode) ? "兜底 · " : "") + group + "  ·  " + node,
          () -> {
            if (id.isEmpty()) {
              go(1);
              return;
            }
            if (!live) {
              offlineNodes();
              return;
            }
            if (selected.isEmpty()) showGroups();
            else showNodes(selected);
          });
    if (live && !effectiveMode.equals("direct")) {
      gap(routes, 4);
      LinearLayout buttons = row();
      routes.addView(buttons);
      weight(buttons, button("全部策略组", theme.buttonSoftBg, theme.accentPrimary, this::showGroups));
      buttons.addView(new View(this), dp(8), 1);
      weight(
          buttons,
          button(
              "批量测延迟",
              theme.buttonSoftBg,
              theme.accentPrimary,
              () -> {
                try {
                  LineTest.start(store, "", false, true);
                  refreshMeter();
                } catch (RuntimeException e) {
                  error(e);
                }
              }));
    }

    LinearLayout google = card();
    String target = store.prefs.getString("gemini." + store.current(), "");
    String geminiSource = store.prefs.getString("geminiSource." + id, "");
    if ("home".equals(geminiSource)) {
      String saved = target;
      target = store.residentialNodes().stream().filter(n -> n.id.equals(saved)).map(n -> n.name)
          .findFirst().orElse("住宅节点已失效，请重选");
    } else if (!geminiSource.isEmpty()) target += " · " + store.name(geminiSource);
    ProfileConfig.ChainConfig chain =
        id.isEmpty() ? ProfileConfig.ChainConfig.DEFAULT : store.chainConfig(id);
    List<ResidentialProxy.Node> resNodes = store.residentialNodes();
    String chainExitDisplay = "";
    boolean chainExitMissing = missingExit(chain);
    if (!id.isEmpty() && !chain.exit.isEmpty() && !chainExitMissing) {
      chainExitDisplay = chain.external() ? chain.exitProxyName + " · " + store.name(chain.exitProfileId)
          : store.resolveExitDisplayNameCached(id, resNodes, chain.exit);
    }
    String chainScopeLabel =
        "all".equals(chain.scope)
            ? "全部海外流量"
            : "select".equals(chain.scope) ? "加入策略组" : "仅 AI / Gemini";
    link(
        google,
        "ISP 静态住宅 IP",
        residentialSummary(id),
        this::showResidentialSheet);
    link(
        google,
        "链式代理",
        chainExitMissing
            ? (chain.strictNoFallback && chain.enabled ? "落地已失效 · 严格模式已阻断连接，请重选" : "落地已失效 · 链式已关闭，请重选")
            : chain.enabled && !chain.entry.isEmpty() && !chainExitDisplay.isEmpty()
                ? "已启用 · " + chain.entry + " → " + chainExitDisplay + "（" + chainScopeLabel
                    + (chain.strictNoFallback ? " · 防串IP" : "") + "）"
                : "选择中转与落地，可直接使用其他配置中的节点",
        this::showChainSheet);
    link(
        google,
        "Gemini 分流",
        chain.enabled && "gemini".equals(chain.scope) && !chain.entry.isEmpty() && !chainExitDisplay.isEmpty()
            ? "由链式代理接管 · " + chain.entry + " → " + chainExitDisplay
            : target.isEmpty()
                ? "跟随订阅规则"
                : (mode.equals("global") || mode.equals("direct") ? "切回规则模式可启用  ·  " : "指定出口  ·  ")
                    + target,
        this::googleRoute);
    if ((!target.isEmpty() || (chain.enabled && "gemini".equals(chain.scope)))
        && (mode.equals("rule") || mode.equals("auto")))
      link(google, "Google 专属轨迹", "查看 Gemini / Google App 命中记录", this::googleEvents);
    boolean liveConnOn = store.liveConnections();
    ConnectionLog.Summary connSum = RouteService.events.connections.summary();
    String connSub =
        !liveConnOn
            ? "默认静默 · 按需开启后可追踪规则命中、链式与 AI 分流"
            : !running
                ? "已开启 · 启动连接后开始记录实时轨迹"
                : !RouteService.appliedLiveConnections
                    ? "已开启 · 重新连接后生效"
                    : connSum.total == 0
                        ? "监控中 · 打开应用或刷新网页即可看到轨迹"
                        : "已记录 "
                            + connSum.total
                            + " 条 · 链式 "
                            + connSum.chained
                            + " · AI "
                            + connSum.ai
                            + (connSum.failed > 0 ? " · 异常 " + connSum.failed : "");
    link(google, "实时连接监控", connSub, this::showConnectionsSheet);
  }

  void showChainSheet() {
    String id = store.current();
    if (id.isEmpty()) {
      go(1);
      return;
    }
    if (!catalogReady(this::showChainSheet)) return;
    final List<ProfileConfig.ProfileExit> shared = otherExits(id);
    final String rawYaml;
    final List<ResidentialProxy.Node> residentialNodes = store.residentialNodes();
    final List<String> entryCandidates = new ArrayList<>();
    final List<String> exitCandidates = new ArrayList<>();
    final Set<String> residentialExitNames = new LinkedHashSet<>();
    final Map<String, String> resIdToName = new LinkedHashMap<>();
    final Map<String, String> resNameToId = new LinkedHashMap<>();
    try {
      rawYaml = store.raw(id);
      ProfileConfig.ProfileInspection inspected = ProfileConfig.inspectProfile(rawYaml, residentialNodes);
      resIdToName.putAll(inspected.resIdToName);
      for (Map.Entry<String, String> e : resIdToName.entrySet()) {
        residentialExitNames.add(e.getValue());
        resNameToId.put(e.getValue(), e.getKey());
      }
      exitCandidates.addAll(inspected.exitCandidates);
      entryCandidates.addAll(inspected.entryCandidates);
    } catch (Exception e) {
      error(e);
      return;
    }

    ProfileConfig.ChainConfig init = store.chainConfig(id);
    final boolean[] enabled = {init.enabled};
    final String[] entry = {init.entry};
    final String[] exit = {init.exit};
    final String[] sourceId = {init.exitProfileId};
    if (!init.strictNoFallback && missingExit(init)) enabled[0] = false;
    final String[] scope = {init.scope};
    final boolean[] optMux = {init.optimizeMux};
    final boolean[] failover = {init.failover};
    final boolean[] strictNoFallback = {init.strictNoFallback};
    final Set<String> presets = new LinkedHashSet<>(init.presets());
    if (presets.isEmpty()) presets.add("gemini");

    LinearLayout sheet = col();
    pad(sheet, 18, 12);

    View handle = new View(this);
    handle.setBackground(shape(theme.divider, 99));
    LinearLayout.LayoutParams hp = new LinearLayout.LayoutParams(dp(40), dp(4));
    hp.gravity = Gravity.CENTER_HORIZONTAL;
    sheet.addView(handle, hp);
    gap(sheet, 10);

    LinearLayout header = row();
    LinearLayout hCopy = col();
    hCopy.addView(text("链式代理（中转 + 纯净落地）", 18, theme.inkPrimary, true));
    gap(hCopy, 2);
    hCopy.addView(text("先走快线路中转，再连纯净落地，三步即可用好", 12, theme.inkMuted, false));
    weight(header, hCopy);
    TextView closeBtn = text("✕", 16, theme.inkMuted, true);
    closeBtn.setGravity(Gravity.CENTER);
    closeBtn.setBackground(theme.pill(this, theme.fieldSurface, theme.fieldStroke, 99));
    header.addView(closeBtn, dp(34), dp(34));
    sheet.addView(header);
    gap(sheet, 10);

    ScrollView sc = new ScrollView(this);
    LinearLayout content = col();
    sc.addView(content);
    sheet.addView(sc, new LinearLayout.LayoutParams(-1, 0, 1));

    // Step indicator pill
    TextView stepsHint = text("", 12, theme.accentPrimary, true);
    pad(stepsHint, 12, 8);
    stepsHint.setBackground(theme.pill(this, theme.accentPrimarySoft, theme.cardStroke, 12));
    content.addView(stepsHint);
    gap(content, 10);

    // Master switch
    LinearLayout enableRow = row();
    pad(enableRow, 12, 10);
    enableRow.setBackground(theme.pill(this, theme.fieldSurface, theme.fieldStroke, 14));
    LinearLayout enableCopy = col();
    enableCopy.addView(text("启用链式代理", 15, theme.inkPrimary, true));
    enableCopy.addView(text("内核原生 dialer-proxy 直连双跳，零二次回环", 12, theme.inkMuted, false));
    weight(enableRow, enableCopy);
    Switch enableSw = new Switch(this);
    enableSw.setChecked(enabled[0]);
    enableSw.setOnCheckedChangeListener((b, v) -> enabled[0] = v);
    enableRow.addView(enableSw);
    content.addView(enableRow);
    gap(content, 10);

    // Entry & Exit picker cards
    TextView entryVal = text("", 14, theme.inkPrimary, true);
    TextView exitVal = text("", 14, theme.inkPrimary, true);
    LinearLayout entryBox = col();
    pad(entryBox, 12, 10);
    entryBox.setBackground(theme.pill(this, theme.fieldSurface, theme.fieldStroke, 14));
    entryBox.addView(text("第 1 站 · 高速中转（负责快）", 12, theme.inkMuted, true));
    gap(entryBox, 3);
    entryBox.addView(entryVal);
    content.addView(entryBox);
    gap(content, 8);

    LinearLayout exitBox = col();
    pad(exitBox, 12, 10);
    exitBox.setBackground(theme.pill(this, theme.fieldSurface, theme.fieldStroke, 14));
    exitBox.addView(text("第 2 站 · 纯净落地（负责稳 / 解锁）", 12, theme.inkMuted, true));
    gap(exitBox, 3);
    exitBox.addView(exitVal);
    content.addView(exitBox);
    gap(content, 12);

    // Scope selector
    content.addView(text("使用场景", 13, theme.inkSecondary, true));
    gap(content, 6);
    LinearLayout scopeRow = row();
    String[] scopeKeys = {"gemini", "all", "select"};
    String[] scopeTitles = {"仅 AI / Gemini", "全部海外流量", "加入策略组"};
    TextView[] scopeBtns = new TextView[3];
    for (int i = 0; i < 3; i++) {
      TextView sb = text(scopeTitles[i], 12, theme.inkSecondary, true);
      sb.setGravity(Gravity.CENTER);
      pad(sb, 8, 9);
      scopeBtns[i] = sb;
      weight(scopeRow, sb);
      if (i < 2) scopeRow.addView(new View(this), dp(6), 1);
    }
    content.addView(scopeRow);
    gap(content, 10);

    // AI Multi-scene chips & custom domains
    LinearLayout aiWrap = col();
    aiWrap.addView(text("AI 多场景走链式（日常网页零掉速）", 12, theme.inkMuted, true));
    gap(aiWrap, 6);
    LinearLayout chipRow = row();
    String[] presetKeys = {"gemini", "chatgpt", "claude"};
    String[] presetTitles = {"Gemini", "ChatGPT", "Claude"};
    TextView[] presetBtns = new TextView[3];
    for (int i = 0; i < 3; i++) {
      TextView cb = text(presetTitles[i], 12, theme.inkSecondary, true);
      cb.setGravity(Gravity.CENTER);
      pad(cb, 10, 7);
      presetBtns[i] = cb;
      weight(chipRow, cb);
      if (i < 2) chipRow.addView(new View(this), dp(6), 1);
    }
    aiWrap.addView(chipRow);
    gap(aiWrap, 8);
    EditText customDomainsInput = input("自定义走链式域名（选填，逗号分隔）", init.customDomains, false);
    aiWrap.addView(customDomainsInput);
    content.addView(aiWrap);
    gap(content, 10);

    // Low-latency & failover toggles
    LinearLayout muxRow = row();
    pad(muxRow, 4, 6);
    LinearLayout muxCopy = col();
    muxCopy.addView(text("智能防卡顿优化（自动降延迟）", 14, theme.inkPrimary, true));
    muxCopy.addView(text("自动剥离内层 smux，避免双层多路复用卡顿", 12, theme.inkMuted, false));
    weight(muxRow, muxCopy);
    Switch muxSw = new Switch(this);
    muxSw.setChecked(optMux[0]);
    muxSw.setOnCheckedChangeListener((b, v) -> optMux[0] = v);
    muxRow.addView(muxSw);
    content.addView(muxRow);

    LinearLayout strictRow = row();
    pad(strictRow, 4, 6);
    LinearLayout strictCopy = col();
    strictCopy.addView(text("防串 IP 严格模式（住宅推荐）", 14, theme.inkPrimary, true));
    strictCopy.addView(text("落地断线直接阻断，绝不偷偷回退机房 IP 防风控", 12, theme.inkMuted, false));
    weight(strictRow, strictCopy);
    Switch strictSw = new Switch(this);
    strictSw.setChecked(strictNoFallback[0]);
    strictRow.addView(strictSw);
    content.addView(strictRow);

    LinearLayout failRow = row();
    pad(failRow, 4, 6);
    LinearLayout failCopy = col();
    failCopy.addView(text("自动容灾回退（不断网）", 14, theme.inkPrimary, true));
    TextView failDesc = text("落地节点波动时自动切回备用线路，恢复后自动切回", 12, theme.inkMuted, false);
    failCopy.addView(failDesc);
    weight(failRow, failCopy);
    Switch failSw = new Switch(this);
    failSw.setChecked(!strictNoFallback[0] && failover[0]);
    failSw.setEnabled(!strictNoFallback[0]);
    failRow.setAlpha(strictNoFallback[0] ? 0.52f : 1f);
    failSw.setOnCheckedChangeListener((b, v) -> {
      if (!strictNoFallback[0]) failover[0] = v;
    });
    failRow.addView(failSw);
    content.addView(failRow);
    gap(content, 8);

    Runnable syncFailoverUi = () -> {
      failRow.setAlpha(strictNoFallback[0] ? 0.52f : 1f);
      failSw.setEnabled(!strictNoFallback[0]);
      failSw.setChecked(!strictNoFallback[0] && failover[0]);
      failDesc.setText(strictNoFallback[0]
          ? "已启用防串 IP 严格模式：容灾回退自动暂停，绝不串回机房 IP"
          : "落地节点波动时自动切回备用线路，恢复后自动切回");
    };
    strictSw.setOnCheckedChangeListener((b, v) -> {
      strictNoFallback[0] = v;
      syncFailoverUi.run();
    });
    syncFailoverUi.run();

    Runnable refreshSheet =
        () -> {
          boolean missingExit = sourceId[0].isEmpty() ? exit[0].startsWith(ProfileConfig.MISSING_RESIDENTIAL)
              : shared.stream().noneMatch(e -> e.matches(sourceId[0], exit[0]));
          String resolvedExitLabel = missingExit ? "" : sourceId[0].isEmpty()
              ? resIdToName.getOrDefault(exit[0], exit[0]) : exit[0] + " · 来自配置 · " + store.name(sourceId[0]);
          entryVal.setText(entry[0].isEmpty() ? "点击选快节点（推荐香港/新加坡/日本）" : entry[0]);
          entryVal.setTextColor(entry[0].isEmpty() ? theme.inkMuted : theme.accentPrimary);
          exitVal.setText(
              missingExit
                  ? "落地已失效，请重新选择"
                  : resolvedExitLabel.isEmpty() ? "点击选纯净落地（推荐家宽/美国/AI 节点）" : resolvedExitLabel);
          exitVal.setTextColor(
              missingExit ? theme.badInk : resolvedExitLabel.isEmpty() ? theme.inkMuted : theme.accentViolet);
          stepsHint.setText(
              (resolvedExitLabel.isEmpty() ? "① 选纯净落地" : "✓ 已选落地")
                  + "  ›  "
                  + (entry[0].isEmpty() ? "② 选高速中转" : "✓ 已选中转")
                  + "  ›  "
                  + (enabled[0] && !entry[0].isEmpty() && !resolvedExitLabel.isEmpty() ? "✓ 保存即生效" : "③ 开启并保存"));
          for (int i = 0; i < 3; i++) {
            boolean on = scopeKeys[i].equals(scope[0]);
            scopeBtns[i].setTextColor(on ? (theme.dark ? 0xff09111f : WHITE) : theme.inkSecondary);
            scopeBtns[i].setBackground(
                theme.pill(
                    this,
                    on ? theme.accentPrimary : theme.fieldSurface,
                    on ? theme.accentPrimary : theme.fieldStroke,
                    12));
          }
          aiWrap.setVisibility("gemini".equals(scope[0]) ? View.VISIBLE : View.GONE);
          for (int i = 0; i < 3; i++) {
            boolean on = presets.contains(presetKeys[i]);
            presetBtns[i].setText((on ? "✓ " : "") + presetTitles[i]);
            presetBtns[i].setTextColor(on ? (theme.dark ? 0xff09111f : WHITE) : theme.inkSecondary);
            presetBtns[i].setBackground(
                theme.pill(
                    this,
                    on ? theme.accentViolet : theme.fieldSurface,
                    on ? theme.accentViolet : theme.fieldStroke,
                    99));
          }
        };

    for (int i = 0; i < 3; i++) {
      final String k = scopeKeys[i];
      scopeBtns[i].setOnClickListener(
          v -> {
            scope[0] = k;
            refreshSheet.run();
          });
      final String pk = presetKeys[i];
      presetBtns[i].setOnClickListener(
          v -> {
            if (presets.contains(pk)) {
              if (presets.size() <= 1) {
                Toast.makeText(this, "至少保留一个 AI 场景", Toast.LENGTH_SHORT).show();
                return;
              }
              presets.remove(pk);
            } else {
              presets.add(pk);
            }
            refreshSheet.run();
          });
    }

    entryBox.setOnClickListener(
        v -> {
          List<PickItem> items = new ArrayList<>();
          List<String> rawFiltered = new ArrayList<>();
          String currentExitDisplay = resIdToName.getOrDefault(exit[0], exit[0]);
          for (String n : entryCandidates) {
            if (sourceId[0].isEmpty() && n.equals(currentExitDisplay)) continue;
            rawFiltered.add(n);
          }
          List<String> filtered = ChainAdvisor.sortForEntry(rawFiltered);
          int sel = -1;
          for (int i = 0; i < filtered.size(); i++) {
            String n = filtered.get(i);
            if (n.equals(entry[0])) sel = i;
            boolean rec = ChainAdvisor.ROLE_ENTRY.equals(ChainAdvisor.recommendRole(n));
            items.add(
                new PickItem(n, n, rec ? "低延迟中转候选" : "", rec ? "推荐中转" : "", Tone.GOOD, i, rec));
          }
          pickRich(
              "选择第 1 站 · 高速中转",
              "推荐选离你近、延迟低的香港/新加坡/日本/专线节点",
              items,
              sel,
              false,
              null,
              idx -> {
                entry[0] = filtered.get(idx);
                refreshSheet.run();
              });
        });

    Button autoEntry = button("自动选择中转", theme.buttonSoftBg, theme.accentPrimary, () -> {
      Set<String> excluded = new HashSet<>(residentialExitNames);
      if (sourceId[0].isEmpty()) excluded.add(resIdToName.getOrDefault(exit[0], exit[0]));
      List<String> candidates = ChainAdvisor.automaticEntries(exitCandidates, excluded);
      if (candidates.isEmpty()) {
        hint("没有可用的中转候选，请手动选择策略组");
        return;
      }
      BenchRoute bench = id.equals(RouteService.liveId) ? RouteService.bench : null;
      String best = candidates.get(0);
      int fastest = Integer.MAX_VALUE;
      if (bench != null) for (String name : candidates) {
        String measured = bench.batchResults.get(name);
        if (measured == null || !measured.matches("[0-9]{1,6} ms")) continue;
        int delay = Integer.parseInt(measured.split(" ")[0]);
        if (delay > 0 && delay < fastest) { fastest = delay; best = name; }
      }
      entry[0] = best;
      refreshSheet.run();
      hint(fastest == Integer.MAX_VALUE ? "暂无测速记录，已按线路名称推荐中转" : "已按最近单跳延迟选择中转");
    });
    entryBox.addView(autoEntry);

    exitBox.setOnClickListener(
        v -> {
          List<PickItem> items = new ArrayList<>();
          List<String> rawFiltered = new ArrayList<>();
          for (String n : exitCandidates) {
            if (n.equals(entry[0])) continue;
            rawFiltered.add(n);
          }
          List<String> filtered = new ArrayList<>(ChainAdvisor.sortForExit(rawFiltered, residentialExitNames));
          int start = 0;
          while (start < filtered.size() && residentialExitNames.contains(filtered.get(start))) start++;
          final int sharedStart = start;
          for (ProfileConfig.ProfileExit e : shared) filtered.add(start++, e.name);
          String currentExitDisplay = sourceId[0].isEmpty() ? resIdToName.getOrDefault(exit[0], exit[0]) : exit[0];
          int sel = -1;
          for (int i = 0; i < filtered.size(); i++) {
            String n = filtered.get(i);
            ProfileConfig.ProfileExit src = i >= sharedStart && i < start ? shared.get(i - sharedStart) : null;
            if (n.equals(currentExitDisplay) && sourceId[0].equals(src == null ? "" : src.profileId)) sel = i;
            boolean isRes = src == null ? residentialExitNames.contains(n) : src.residential;
            boolean rec = isRes || ChainAdvisor.ROLE_EXIT.equals(ChainAdvisor.recommendRole(n));
            String detail = src != null ? "来自配置 · " + src.profileName + " · " + src.type.toUpperCase(Locale.ROOT)
                : isRes ? "独立 ISP 住宅库" : ChainAdvisor.isInformation(n) ? "订阅信息" : "当前订阅";
            items.add(new PickItem(n, n, detail, isRes ? "ISP 住宅" : rec ? "推荐落地" : "",
                isRes ? Tone.BLUE : Tone.VIOLET, i, rec));
          }
          pickRich(
              "选择第 2 站 · 纯净落地",
              "独立住宅库和其他配置的落地已置顶。可按节点或配置名搜索。",
              items, sel, false, null, idx -> {
                String pickedName = filtered.get(idx);
                int pos = idx - sharedStart;
                ProfileConfig.ProfileExit src = pos >= 0 && pos < shared.size() ? shared.get(pos) : null;
                sourceId[0] = src == null ? "" : src.profileId;
                exit[0] = src == null ? resNameToId.getOrDefault(pickedName, pickedName) : src.name;
                if ((src == null ? residentialExitNames.contains(pickedName) : src.residential) && !strictNoFallback[0]) {
                  strictNoFallback[0] = true;
                  strictSw.setChecked(true);
                  syncFailoverUi.run();
                  hint("已选用住宅落地，自动开启防串 IP 严格模式");
                }
                refreshSheet.run();
              });
        });

    refreshSheet.run();

    gap(sheet, 10);
    AlertDialog dlg = createAuroraSheet(sheet, 0.84f);
    closeBtn.setOnClickListener(v -> dlg.dismiss());

    Button saveBtn =
        button(
            RouteService.active ? "保存并重连生效" : "保存链式代理配置",
            theme.accentPrimary,
            theme.dark ? 0xff09111f : WHITE,
            () -> {
              String presetCsv = TextUtils.join(",", presets);
              String rawCustom = customDomainsInput.getText().toString().trim();
              String customDom = rawCustom;
              if (enabled[0]) {
                if (entry[0].isEmpty() || exit[0].isEmpty()) {
                  Toast.makeText(this, "开启前请先选好第 1 站中转和第 2 站落地", Toast.LENGTH_SHORT).show();
                  return;
                }
                if ("gemini".equals(scope[0])) {
                  ChainAdvisor.DomainResult parsedCustom = ChainAdvisor.normalizeCustomDomains(rawCustom);
                  if (!parsedCustom.invalid.isEmpty()) {
                    Toast.makeText(
                            this,
                            "有 " + parsedCustom.invalid.size() + " 项自定义域名格式无效，请检查（勿含空格、IP 或非法字符）",
                            Toast.LENGTH_LONG)
                        .show();
                    return;
                  }
                  customDom = TextUtils.join(", ", parsedCustom.valid);
                }
              }
              ProfileConfig.ChainConfig next =
                  new ProfileConfig.ChainConfig(
                      enabled[0], entry[0], exit[0], scope[0], optMux[0], failover[0],
                      presetCsv, customDom, strictNoFallback[0])
                      .withProfileExit(sourceId[0], sourceId[0].isEmpty() ? "" : exit[0]);
              try {
                if (next.enabled) {
                  ProfileConfig.renderProfile(
                      rawYaml,
                      store.ipv6(),
                      store.customDns(),
                      store.dns(),
                      store.policies(id),
                      store.geminiTarget(id, rawYaml, residentialNodes),
                      Collections.emptySet(),
                      "rule",
                      false,
                      "",
                      "",
                      (DohBootstrap.Endpoint) null,
                      "",
                      store.blockQuic(),
                      store.resolveChain(id, next, true),
                      "",
                      store.tcpConcurrent(),
                      store.unifiedDelay(),
                      store.liveConnections(),
                      residentialNodes,
                      store.residentialGuard());
                }
                store.setChainConfig(id, next);
                dlg.dismiss();
                if (RouteService.active) service(true);
                render();
                Toast.makeText(this, next.enabled ? "链式代理已保存" : "已关闭链式代理", Toast.LENGTH_SHORT).show();
              } catch (Exception e) {
                error(e);
              }
            });
    sheet.addView(saveBtn, new LinearLayout.LayoutParams(-1, -2));

    dlg.show();
    styleAuroraSheetWindow(dlg, 0.84f);
  }

  private void importResidentialYaml(String profileId, Uri uri) {
    io.execute(() -> {
      String result;
      try {
        String raw;
        if (uri != null) {
          try (InputStream in = getContentResolver().openInputStream(uri)) { raw = Store.read(in); }
        } else raw = store.raw(profileId);
        ResidentialProxy.BatchResult batch = ResidentialProxy.extractResidentialFromYaml(raw, null);
        List<ResidentialProxy.Node> added = store.addResidentialNodes(batch.nodes);
        if (batch.nodes.isEmpty()) result = batch.errors.get(0);
        else if (added.isEmpty()) result = store.residentialNodes().size() == 64 ? "住宅库已满，最多保存 64 个节点" : "这些节点已在独立住宅库中";
        else result = "已导入 " + added.size() + " 个住宅节点" +
            (batch.nodes.size() == added.size() && batch.errors.isEmpty() ? "" : "，已跳过重复、无效或超额节点");
      } catch (IOException | RuntimeException failure) {
        result = "无法读取住宅 YAML，请检查文件或来源配置";
      }
      String message = result;
      runOnUiThread(() -> {
        if (isDestroyed()) return;
        if (RouteService.active) justEdited = true;
        render();
        hint(message);
      });
    });
  }

  void showResidentialSheet() {
    if (!catalogReady(this::showResidentialSheet)) return;
    LinearLayout sheet = col();
    pad(sheet, 18, 12);

    View handle = new View(this);
    handle.setBackground(shape(theme.divider, 99));
    LinearLayout.LayoutParams hp = new LinearLayout.LayoutParams(dp(40), dp(4));
    hp.gravity = Gravity.CENTER_HORIZONTAL;
    sheet.addView(handle, hp);
    gap(sheet, 10);

    LinearLayout header = row();
    LinearLayout hCopy = col();
    hCopy.addView(text("ISP 静态住宅 IP（家宽落地库）", 18, theme.inkPrimary, true));
    gap(hCopy, 2);
    hCopy.addView(text("独立保存不随机场订阅覆盖，支持一键设为链式纯净落地", 12, theme.inkMuted, false));
    weight(header, hCopy);
    TextView closeBtn = text("✕", 16, theme.inkMuted, true);
    closeBtn.setGravity(Gravity.CENTER);
    closeBtn.setBackground(theme.pill(this, theme.fieldSurface, theme.fieldStroke, 99));
    header.addView(closeBtn, dp(34), dp(34));
    sheet.addView(header);
    gap(sheet, 10);

    LinearLayout actionsRow = row();
    AlertDialog dlg = createAuroraSheet(sheet, 0.86f);
    closeBtn.setOnClickListener(v -> dlg.dismiss());

    ScrollView sc = new ScrollView(this);
    LinearLayout listBox = col();
    sc.addView(listBox);

    final Runnable[] refreshList = new Runnable[1];
    refreshList[0] =
        () -> {
          listBox.removeAllViews();
          List<ResidentialProxy.Node> nodes = store.residentialNodes();
          String activeId = store.current();
          ProfileConfig.ChainConfig chain =
              activeId.isEmpty() ? ProfileConfig.ChainConfig.DEFAULT : store.chainConfig(activeId);
          Map<String, String> resolvedById = new LinkedHashMap<>();
          if (!activeId.isEmpty()) {
            try {
              ProfileConfig.buildResidentialProxies(
                  ProfileConfig.profile(store.raw(activeId)), nodes, resolvedById);
            } catch (Exception ignored) {
            }
          }
          if (nodes.isEmpty()) {
            LinearLayout empty = col();
            empty.setBackground(theme.pill(this, theme.fieldSurface, theme.fieldStroke, 16));
            pad(empty, 16, 20);
            empty.addView(text("还没有添加独立住宅 IP", 15, theme.inkPrimary, true));
            gap(empty, 4);
            empty.addView(
                text(
                    "从其他配置提取或导入本地 YAML。也可以粘贴 Clash 配置、代理地址或账号列表。",
                    12,
                    theme.inkMuted,
                    false));
            listBox.addView(empty);
            return;
          }
          for (int i = 0; i < nodes.size(); i++) {
            ResidentialProxy.Node n = nodes.get(i);
            String resolvedName = resolvedById.containsKey(n.id) ? resolvedById.get(n.id) : n.name;
            boolean isExit = !chain.external() && !activeId.isEmpty() && (n.id.equals(chain.exit) || resolvedName.equals(chain.exit));

            LinearLayout card = col();
            card.setBackground(
                theme.pill(
                    this,
                    isExit ? theme.accentPrimarySoft : theme.fieldSurface,
                    isExit ? theme.accentPrimary : theme.fieldStroke,
                    15));
            pad(card, 13, 11);

            LinearLayout top = row();
            TextView titleTv = text(n.name, 15, theme.inkPrimary, true);
            weight(top, titleTv);
            top.addView(
                badge(
                    n.ispTag.isEmpty() ? "静态住宅" : n.ispTag,
                    theme.infoSurface,
                    theme.infoBorder,
                    theme.infoInk));
            if (isExit) {
              top.addView(new View(this), dp(5), 1);
              top.addView(badge("当前落地", theme.goodSurface, theme.goodBorder, theme.goodInk));
            }
            card.addView(top);

            gap(card, 4);
            String protoInfo =
                n.protocol.toUpperCase(Locale.ROOT)
                    + ("socks5".equals(n.protocol) ? (n.udp ? " · UDP 开" : " · UDP 关") : " · 仅 TCP")
                    + "  ·  "
                    + ResidentialProxy.maskEndpoint(n.server, n.port);
            TextView metaTv = text(protoInfo, 12, theme.inkSecondary, false);
            metaTv.setTypeface(Typeface.MONOSPACE);
            card.addView(metaTv);

            if (!n.note.isEmpty()) {
              gap(card, 3);
              card.addView(text(n.note, 11, theme.inkMuted, false));
            }

            gap(card, 8);
            LinearLayout btnRow = row();
            Button useBtn =
                button(
                    isExit ? "去配置链式" : "设为链式落地",
                    isExit ? theme.buttonSoftBg : theme.accentPrimary,
                    isExit ? theme.accentPrimary : (theme.dark ? 0xff09111f : WHITE),
                    () -> {
                      if (activeId.isEmpty()) {
                        Toast.makeText(this, "请先在配置页导入一条机场订阅作为第 1 站中转", Toast.LENGTH_SHORT).show();
                        return;
                      }
                      ProfileConfig.ChainConfig updated =
                          new ProfileConfig.ChainConfig(
                              chain.enabled,
                              chain.entry,
                              n.id,
                              chain.scope,
                              chain.optimizeMux,
                              chain.failover,
                              chain.aiPresets,
                              chain.customDomains,
                              true);
                      store.setChainConfig(activeId, updated);
                      dlg.dismiss();
                      render();
                      Toast.makeText(this, "已设为链式落地并开启防串 IP 严格模式，请确认第 1 站中转", Toast.LENGTH_SHORT).show();
                      showChainSheet();
                    });
            useBtn.setTextSize(12);
            pad(useBtn, 10, 7);
            weight(btnRow, useBtn);

            btnRow.addView(new View(this), dp(8), 1);
            Button delBtn =
                button(
                    "删除",
                    theme.badSurface,
                    theme.badInk,
                    () -> {
                      store.deleteResidentialNode(n.id);
                      if (RouteService.active) changed();
                      render();
                      refreshList[0].run();
                      Toast.makeText(this, "已删除住宅节点", Toast.LENGTH_SHORT).show();
                    });
            delBtn.setTextSize(12);
            pad(delBtn, 12, 7);
            btnRow.addView(delBtn);
            card.addView(btnRow);

            listBox.addView(card);
            if (i < nodes.size() - 1) gap(listBox, 8);
          }
        };

    Button importBtn =
        button(
            "批量粘贴",
            theme.accentPrimary,
            theme.dark ? 0xff09111f : WHITE,
            () -> showImportResidentialDialog(() -> {
              render();
              refreshList[0].run();
            }));
    importBtn.setTextSize(13);
    pad(importBtn, 12, 9);
    weight(actionsRow, importBtn);
    actionsRow.addView(new View(this), dp(8), 1);
    weight(actionsRow, button("从本地 YAML 导入", theme.buttonSoftBg, theme.accentPrimary, () -> {
      dlg.dismiss();
      startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT)
          .addCategory(Intent.CATEGORY_OPENABLE).setType("*/*"), 13);
    }));
    sheet.addView(actionsRow);
    Map<String, String> sources = new LinkedHashMap<>();
    for (ProfileConfig.ProfileExit e : otherExits(store.current()))
      if (e.extractable()) sources.put(e.profileId, e.profileName);
    link(sheet, "从其他配置提取住宅 IP", sources.isEmpty() ? "暂无其他 SOCKS5 或 HTTP 配置"
        : sources.size() + " 份可提取配置 · 跳过重复节点", () -> {
      if (sources.isEmpty()) { hint("请先导入含住宅节点的配置"); return; }
      List<String> ids = new ArrayList<>(sources.keySet());
      dlg.dismiss();
      if (ids.size() == 1) importResidentialYaml(ids.get(0), null);
      else pick("选择来源配置", "提取其中的 SOCKS5 和 HTTP 住宅节点", ids, new ArrayList<>(sources.values()),
          -1, index -> importResidentialYaml(ids.get(index), null));
    });
    gap(sheet, 10);
    sheet.addView(sc, new LinearLayout.LayoutParams(-1, 0, 1));

    refreshList[0].run();
    dlg.show();
    styleAuroraSheetWindow(dlg, 0.86f);
  }

  private void showImportResidentialDialog(Runnable onImported) {
    LinearLayout box = col();
    pad(box, 18, 12);

    box.addView(text("默认协议（无前缀时生效）", 12, theme.inkSecondary, true));
    gap(box, 6);
    final String[] selectedProto = {"socks5"};
    String[] protos = {"socks5", "http", "https"};
    String[] protoLabels = {"SOCKS5", "HTTP", "HTTPS"};
    TextView[] protoBtns = new TextView[3];
    LinearLayout protoRow = row();
    for (int i = 0; i < 3; i++) {
      TextView pb = text(protoLabels[i], 12, theme.inkSecondary, true);
      pb.setGravity(Gravity.CENTER);
      pad(pb, 8, 8);
      protoBtns[i] = pb;
      weight(protoRow, pb);
      if (i < 2) protoRow.addView(new View(this), dp(6), 1);
    }
    box.addView(protoRow);
    gap(box, 10);

    box.addView(text("默认 ISP 标签", 12, theme.inkSecondary, true));
    gap(box, 6);
    final String[] selectedTag = {"双ISP家宽"};
    String[] tags = {"双ISP家宽", "静态住宅", "原生住宅"};
    TextView[] tagBtns = new TextView[3];
    LinearLayout tagRow = row();
    for (int i = 0; i < 3; i++) {
      TextView tb = text(tags[i], 12, theme.inkSecondary, true);
      tb.setGravity(Gravity.CENTER);
      pad(tb, 8, 8);
      tagBtns[i] = tb;
      weight(tagRow, tb);
      if (i < 2) tagRow.addView(new View(this), dp(6), 1);
    }
    box.addView(tagRow);
    gap(box, 10);

    Runnable syncChoices = () -> {
      for (int i = 0; i < 3; i++) {
        boolean pOn = protos[i].equals(selectedProto[0]);
        protoBtns[i].setTextColor(pOn ? (theme.dark ? 0xff09111f : WHITE) : theme.inkSecondary);
        protoBtns[i].setBackground(theme.pill(this, pOn ? theme.accentPrimary : theme.fieldSurface, pOn ? theme.accentPrimary : theme.fieldStroke, 10));
        boolean tOn = tags[i].equals(selectedTag[0]);
        tagBtns[i].setTextColor(tOn ? (theme.dark ? 0xff09111f : WHITE) : theme.inkSecondary);
        tagBtns[i].setBackground(theme.pill(this, tOn ? theme.accentViolet : theme.fieldSurface, tOn ? theme.accentViolet : theme.fieldStroke, 10));
      }
    };
    for (int i = 0; i < 3; i++) {
      final String p = protos[i], t = tags[i];
      protoBtns[i].setOnClickListener(v -> { selectedProto[0] = p; syncChoices.run(); });
      tagBtns[i].setOnClickListener(v -> { selectedTag[0] = t; syncChoices.run(); });
    }
    syncChoices.run();

    EditText pasteInput = input("可粘贴含 proxies 列表的 Clash YAML，或每行一条代理\nip:port:user:pass#美国家宽\nsocks5://user:pass@ip:port#静态住宅\nhttp://user:pass@ip:port", "", true);
    pasteInput.setSaveEnabled(false);
    pasteInput.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
    box.addView(pasteInput);

    ScrollView scrollBox = new ScrollView(this);
    scrollBox.addView(box);

    AlertDialog dialog =
        dialogBuilder()
            .setTitle("批量粘贴导入住宅 IP")
            .setView(scrollBox)
            .setPositiveButton("解析并保存", null)
            .setNegativeButton("取消", null)
            .create();
    dialog.setOnShowListener(
        d ->
            dialog
                .getButton(-1)
                .setOnClickListener(
                    v -> {
                      String text = pasteInput.getText().toString();
                      if (text.trim().isEmpty()) {
                        pasteInput.setError("请粘贴至少一条住宅 IP");
                        return;
                      }
                      ResidentialProxy.BatchResult parsed;
                      try {
                        parsed = ResidentialProxy.parseBatch(text, selectedProto[0], selectedTag[0]);
                      } catch (RuntimeException e) {
                        pasteInput.setError("输入格式无效或超过最大长度限制");
                        return;
                      }
                      if (parsed.nodes.isEmpty()) {
                        String msg = parsed.errors.isEmpty() ? "未识别到有效住宅 IP" : parsed.errors.get(0);
                        pasteInput.setError(msg);
                        return;
                      }
                      List<ResidentialProxy.Node> added = store.addResidentialNodes(parsed.nodes);
                      dialog.dismiss();
                      if (!added.isEmpty() && RouteService.active) changed();
                      if (onImported != null) onImported.run();
                      Toast.makeText(
                              this,
                              added.isEmpty() ? "节点已存在或住宅库已满" : parsed.errors.isEmpty()
                                  ? "成功导入 " + added.size() + " 条住宅 IP"
                                  : "导入 " + added.size() + " 条（跳过 " + parsed.errors.size() + " 条无效行）",
                              Toast.LENGTH_SHORT)
                          .show();
                    }));
    dialog.show();
  }

  void changeMode(String mode) {
    if (store.current().isEmpty()) {
      go(1);
      return;
    }
    if (mode.equals(store.mode())) return;
    if ("global".equals(mode)
        && RouteService.active
        && store.current().equals(RouteService.liveId)
        && !"global".equals(RouteService.liveMode)) {
      showNodes("GLOBAL", true);
      return;
    }
    store.prefs.edit().putString("mode." + store.current(), mode).apply();
    if (RouteService.active) service(true);
    render();
  }

  private TextView rate(LinearLayout parent, String title, Tone tone) {
    LinearLayout block = col();
    weight(parent, block);
    int inkColor = tone.ink(theme.dark);
    TextView label = text(title, 12, inkColor, true);
    label.setBackground(shape(tone.surface(theme.dark), 9));
    pad(label, 8, 3);
    block.addView(label, -2, -2);
    gap(block, 4);
    TextView value = text("0 B/s", 24, inkColor, true);
    value.setFontFeatureSettings("tnum");
    value.setMaxLines(1);
    value.setEllipsize(TextUtils.TruncateAt.END);
    block.addView(value);
    return value;
  }

  private void refreshMeter() {
    if (chart == null || downSpeed == null) return;
    long[][] s = RouteService.traffic.snapshot();
    int n = s[0].length;
    upSpeed.setText(Traffic.speed(n == 0 ? 0 : s[0][n - 1]));
    downSpeed.setText(Traffic.speed(n == 0 ? 0 : s[1][n - 1]));
    volume.setText("本次 " + Traffic.bytes(s[2][0]));
    chart.set(s);

    VpnCheck check = RouteService.webCheck;
    if (webResult != null && check != null) {
      String via = check.trace.result();
      String nodeHint = "";
      NodeDns.Failure nf = RouteService.nodeFailure;
      if (check.tone == Tone.BAD
          && !check.pending
          && nf != null
          && check.startedAtMs > 0
          && nf.atMs >= check.startedAtMs) {
        String advice = WebFailure.nodeDns(nf);
        if (!advice.isEmpty()) nodeHint = "\n" + advice;
      }
      webResult.setText(
          check.summary
              + (via.isEmpty()
                  ? (check.tone == Tone.BAD && !check.pending ? "\n未取得本次出口记录" : "")
                  : "\n本次出口 · " + via)
              + nodeHint);
      if (webBanner != null) {
        if (check.tone == Tone.BAD) {
          webBanner.setBackground(theme.pill(this, theme.heroErrorBg, theme.heroErrorBorder, 15));
          webResult.setTextColor(theme.heroErrorInk);
        } else if (check.tone == Tone.GOOD) {
          webBanner.setBackground(theme.pill(this, theme.heroGoodBg, theme.heroGoodBorder, 15));
          webResult.setTextColor(theme.heroGoodInk);
        } else {
          webBanner.setBackground(theme.pill(this, theme.heroChipBg, theme.heroChipStroke, 15));
          webResult.setTextColor(check.tone.bright);
        }
      } else {
        webResult.setTextColor(check.tone.bright);
      }
      checkButton.setEnabled(!check.pending);
      checkButton.setText(check.pending ? "检测中" : "检测网页");
    }
    if (testResult != null) {
      String result = LineTest.summary(store.prefs, store.current());
      String label = result.isEmpty() ? "测节点延迟和带宽" : result;
      if (!label.contentEquals(testResult.getText())) {
        testResult.setText(Tone.readings(label, theme.dark));
      }
      testButton.setText(LineTest.running() ? "取消测试" : "线路测试");
    }
  }

  void testMenu() {
    if (LineTest.running()) {
      LineTest.cancel();
      refreshMeter();
      return;
    }
    if (store.current().isEmpty()) {
      go(1);
      hint("先导入配置即可测试节点");
      return;
    }
    BenchRoute route = RouteService.bench;
    if (route == null || !RouteService.active || !store.current().equals(RouteService.liveId)) {
      dialogBuilder()
          .setTitle("连接后可测试线路")
          .setMessage("需要连接当前配置才能测量节点。")
          .setPositiveButton("连接", (d, i) -> permission())
          .setNegativeButton("取消", null)
          .show();
      return;
    }
    try {
      JSONArray members =
          new JSONObject(Core.text(Core.group(Core.utf(route.group)))).getJSONArray("proxies");
      List<String> names = new ArrayList<>();
      for (int i = 0; i < members.length(); i++) {
        JSONObject p = members.getJSONObject(i);
        if (!p.optBoolean("isGroup")) names.add(p.getString("name"));
      }
      String selected = store.prefs.getString("test.node." + store.current(), "");
      if (!names.contains(selected)) {
        String primary =
            "direct".equals(store.mode())
                ? "DIRECT"
                : "global".equals(RouteService.liveMode) ? "GLOBAL" : primaryGroup();
        Set<String> seen = new HashSet<>();
        while (!primary.isEmpty() && !names.contains(primary) && seen.add(primary)) {
          String data = Core.text(Core.group(Core.utf(primary)));
          if (data.isEmpty() || data.equals("null")) break;
          primary = new JSONObject(data).optString("now");
        }
        selected = names.contains(primary) ? primary : names.size() > 1 ? names.get(1) : "DIRECT";
      }
      testDialog(selected, names);
    } catch (Exception e) {
      error(e);
    }
  }

  void testDialog(String node, List<String> names) {
    BenchRoute bench = RouteService.bench;
    String measured = bench == null ? null : bench.batchResults.get(node);
    List<PickItem> nodeItems = buildNodeItemsFromNames(names, bench);

    LinearLayout sheet = col();
    pad(sheet, 20, 14);

    // Top handle
    View handle = new View(this);
    handle.setBackground(shape(theme.divider, 99));
    LinearLayout.LayoutParams hp = new LinearLayout.LayoutParams(dp(40), dp(4));
    hp.gravity = Gravity.CENTER_HORIZONTAL;
    sheet.addView(handle, hp);
    gap(sheet, 12);

    // Header
    LinearLayout header = row();
    LinearLayout hText = col();
    hText.addView(text("线路测试与诊断", 20, theme.inkPrimary, true));
    gap(hText, 2);
    hText.addView(text("独立测量节点质量，或与当前 VPN 同址对照", 12, theme.inkMuted, false));
    weight(header, hText);
    TextView closeBtn = text("✕", 16, theme.inkMuted, true);
    closeBtn.setGravity(Gravity.CENTER);
    closeBtn.setBackground(theme.pill(this, theme.fieldSurface, theme.fieldStroke, 99));
    header.addView(closeBtn, dp(34), dp(34));
    sheet.addView(header);
    gap(sheet, 14);

    AlertDialog dlg = createAuroraSheet(sheet, 0f);
    closeBtn.setOnClickListener(v -> dlg.dismiss());

    // Selected node card
    LinearLayout targetCard = row();
    targetCard.setBackground(theme.pill(this, theme.accentPrimarySoft, theme.accentPrimary, 16));
    pad(targetCard, 14, 12);
    LinearLayout targetInfo = col();
    targetInfo.addView(text("当前测试节点", 11, theme.accentPrimary, true));
    gap(targetInfo, 2);
    TextView nodeTitle = text(node, 16, theme.inkPrimary, true);
    nodeTitle.setMaxLines(2);
    nodeTitle.setEllipsize(TextUtils.TruncateAt.END);
    targetInfo.addView(nodeTitle);
    if (measured != null && !measured.isEmpty()) {
      gap(targetInfo, 3);
      TextView mView = text(measured, 12, theme.inkSecondary, true);
      mView.setText(Tone.readings(measured, theme.dark));
      targetInfo.addView(mView);
    }
    weight(targetCard, targetInfo);
    targetCard.addView(new View(this), dp(8), 1);
    TextView switchPill = text("更换节点 ›", 12, theme.accentPrimary, true);
    switchPill.setBackground(theme.pill(this, theme.cardSurface, theme.cardStroke, 99));
    pad(switchPill, 10, 6);
    targetCard.addView(switchPill);
    targetCard.setOnClickListener(
        v -> {
          dlg.dismiss();
          pickRich(
              "选择测试节点",
              "仅用于本次独立测试，不影响当前分流出口",
              nodeItems,
              names.indexOf(node),
              true,
              null,
              i -> testDialog(names.get(i), names));
        });
    sheet.addView(targetCard);
    gap(sheet, 12);

    // 3 visual action cards
    sheet.addView(
        actionCard(
            R.drawable.spark,
            Tone.BLUE,
            "快速测延迟",
            "发起 3 次 HTTPS 请求取中位数，几秒出结果",
            () -> {
              dlg.dismiss();
              beginTest(node, false);
            }));
    gap(sheet, 8);
    sheet.addView(
        actionCard(
            R.drawable.route_nodes,
            Tone.VIOLET,
            "完整测延迟与带宽",
            "经 Cloudflare 下载 4 MiB、上传 2 MiB 测真实吞吐",
            () -> {
              dlg.dismiss();
              beginTest(node, true);
            }));
    gap(sheet, 8);
    sheet.addView(
        actionCard(
            R.drawable.link,
            Tone.GOOD,
            "同址对测 Google HTTPS",
            "同时对比本节点独立访问与当前 VPN TUN，快速区分节点或分流问题",
            () -> {
              dlg.dismiss();
              try {
                VpnCheck probe = RouteService.webCheck;
                if (probe == null || probe.pending) {
                  hint("请等待当前网页检测完成");
                  return;
                }
                LineTest.start(store, node, false, true);
                probe.start();
                refreshMeter();
              } catch (RuntimeException e) {
                error(e);
              }
            }));
    gap(sheet, 10);
    sheet.addView(
        button(
            "批量测全部节点延迟",
            theme.buttonSoftBg,
            theme.accentPrimary,
            () -> {
              dlg.dismiss();
              try {
                LineTest.start(store, "", false, true);
                refreshMeter();
              } catch (RuntimeException e) {
                error(e);
              }
            }));
    gap(sheet, 6);
    dlg.show();
    styleAuroraSheetWindow(dlg, 0f);
  }

  private LinearLayout actionCard(
      int iconRes, Tone accent, String titleText, String descText, Runnable onClick) {
    LinearLayout card = row();
    card.setBackground(theme.pill(this, theme.fieldSurface, theme.fieldStroke, 15));
    pad(card, 13, 12);
    ImageView iv = new ImageView(this);
    android.graphics.drawable.Drawable d = getDrawable(iconRes).mutate();
    d.setTint(accent.ink(theme.dark));
    iv.setImageDrawable(d);
    iv.setScaleType(ImageView.ScaleType.CENTER);
    iv.setBackground(shape(accent.surface(theme.dark), 11));
    card.addView(iv, dp(38), dp(38));
    card.addView(new View(this), dp(12), 1);
    LinearLayout copy = col();
    copy.addView(text(titleText, 15, theme.inkPrimary, true));
    gap(copy, 2);
    TextView sub = text(descText, 12, theme.inkMuted, false);
    sub.setMaxLines(2);
    sub.setEllipsize(TextUtils.TruncateAt.END);
    copy.addView(sub);
    weight(card, copy);
    TextView arrow = text("›", 20, theme.chevron, false);
    pad(arrow, 6, 0);
    card.addView(arrow);
    card.setOnClickListener(v -> onClick.run());
    return card;
  }

  private List<PickItem> buildNodeItemsFromNames(List<String> names, BenchRoute bench) {
    List<PickItem> items = new ArrayList<>(names.size());
    for (String n : names) {
      String measured = bench == null ? null : bench.batchResults.get(n);
      items.add(nodeItemFromReading(n, -1, measured, false));
    }
    return items;
  }

  private PickItem nodeItemFromReading(String name, int delayMs, String measured, boolean isGroup) {
    String badgeText = "未测";
    Tone badgeTone = Tone.NEUTRAL;
    int sortMs = Integer.MAX_VALUE;
    boolean working = false;
    String sub = isGroup ? "策略组" : "";

    if (measured != null && !measured.isEmpty()) {
      java.util.regex.Matcher m = java.util.regex.Pattern.compile("(\\d+)\\s*ms").matcher(measured);
      if (m.find()) {
        try {
          int ms = Integer.parseInt(m.group(1));
          sortMs = ms;
          working = true;
          badgeText = ms + " ms";
          badgeTone = Tone.latency(ms);
        } catch (NumberFormatException ignored) {
        }
      }
      if (!working) {
        badgeText = measured.length() > 10 ? measured.substring(0, 10) : measured;
        badgeTone = Tone.BAD;
      } else if (measured.contains("↓") || measured.contains("↑")) {
        sub = measured;
      }
    } else if (delayMs > 0 && delayMs < 65535) {
      sortMs = delayMs;
      working = true;
      badgeText = delayMs + " ms";
      badgeTone = Tone.latency(delayMs);
    }
    return new PickItem(name, name, sub, badgeText, badgeTone, sortMs, working);
  }

  void beginTest(String node, boolean bandwidth) {
    try {
      LineTest.start(store, node, bandwidth);
      store.prefs.edit().putString("test.node." + store.current(), node).apply();
      refreshMeter();
    } catch (RuntimeException e) {
      error(e);
    }
  }

  void offlineNodes() {
    String id = store.current();
    io.execute(
        () -> {
          try {
            Map<String, Object> conf = ProfileConfig.profile(store.raw(id));
            Map<String, List<String>> members = new LinkedHashMap<>();
            List<String> global = new ArrayList<>();
            for (Object o : ProfileConfig.list(conf.get("proxies"))) {
              Object n = ProfileConfig.dict(o).get("name");
              if (n instanceof String) global.add((String) n);
            }
            for (Object o : ProfileConfig.list(conf.get("proxy-groups"))) {
              Map<String, Object> g = ProfileConfig.dict(o);
              if (!(g.get("name") instanceof String)) continue;
              String name = (String) g.get("name");
              global.add(name);
              if (!"select".equals(g.get("type"))) continue;
              List<String> nodes = new ArrayList<>();
              for (Object n : ProfileConfig.list(g.get("proxies")))
                if (n instanceof String) nodes.add((String) n);
              JSONArray cached =
                  new JSONArray(store.prefs.getString("members." + id + "." + name, "[]"));
              for (int i = 0; i < cached.length(); i++)
                if (!nodes.contains(cached.getString(i))) nodes.add(cached.getString(i));
              if (!nodes.isEmpty()) members.put(name, nodes);
            }
            if (!global.isEmpty()) members.putIfAbsent("GLOBAL", global);
            runOnUiThread(
                () -> {
                  if (isDestroyed() || !id.equals(store.current())) return;
                  if (members.isEmpty()) {
                    hint("连接一次并查看策略组，即可加载订阅提供的动态节点");
                    return;
                  }
                  List<String> groups = new ArrayList<>(members.keySet());
                  String last = store.prefs.getString("primary." + id, "");
                  java.util.function.Consumer<String> group =
                      name -> {
                        List<String> nodes = members.get(name);
                        pick(
                            name,
                            "下次连接时使用",
                            nodes,
                            nodes,
                            nodes.indexOf(store.selections(id).get(name)),
                            i -> {
                              if (RouteService.active && id.equals(RouteService.liveId)) {
                                showNodes(name);
                                return;
                              }
                              store
                                  .prefs
                                  .edit()
                                  .putString("node." + id + "." + name, nodes.get(i))
                                  .putString("primary." + id, name)
                                  .apply();
                              render();
                            });
                      };
                  if ("global".equals(store.mode()) && members.containsKey("GLOBAL"))
                    group.accept("GLOBAL");
                  else
                    pick(
                        "选择策略组",
                        "",
                        groups,
                        groups,
                        groups.indexOf(last),
                        i -> group.accept(groups.get(i)));
                });
          } catch (Exception e) {
            runOnUiThread(() -> error(e));
          }
        });
  }

  String primaryGroup() {
    try {
      JSONArray groups = new JSONArray(Core.text(Core.selectors()));
      String chosen = "global".equals(RouteService.liveMode) ? "GLOBAL" : RouteService.ruleTarget;
      for (int i = 0; i < groups.length(); i++)
        if (chosen.equals(groups.getString(i))) return chosen;
      return "";
    } catch (Exception e) {
      return "";
    }
  }

  void googleEvents() {
    String[] lines = RouteService.events.recent();
    AlertDialog.Builder dlg = dialogBuilder().setTitle("最近的 Google 连接");
    if (lines.length == 0) dlg.setMessage("暂无匹配记录。连接后重新打开 Gemini 并发送一条消息，再回来查看。");
    else dlg.setItems(lines, null);
    dlg.setPositiveButton("关闭", null).show();
  }

  private static String formatAge(long tsMs) {
    long diffSec = Math.max(0L, (System.currentTimeMillis() - tsMs) / 1000L);
    if (diffSec < 3) return "刚刚";
    if (diffSec < 60) return diffSec + "s 前";
    if (diffSec < 3600) return (diffSec / 60) + "m 前";
    return (diffSec / 3600) + "h 前";
  }

  void showConnectionsSheet() {
    LinearLayout sheet = col();
    pad(sheet, 18, 12);

    View handle = new View(this);
    handle.setBackground(shape(theme.divider, 99));
    LinearLayout.LayoutParams hp = new LinearLayout.LayoutParams(dp(40), dp(4));
    hp.gravity = Gravity.CENTER_HORIZONTAL;
    sheet.addView(handle, hp);
    gap(sheet, 10);

    LinearLayout header = row();
    LinearLayout hCopy = col();
    hCopy.addView(text("实时连接监控", 18, theme.inkPrimary, true));
    gap(hCopy, 2);
    hCopy.addView(text("按需开启内核轨迹上报 · 脱敏显示最近 80 条记录", 12, theme.inkMuted, false));
    weight(header, hCopy);

    TextView clearBtn = text("清空", 12, theme.inkSecondary, true);
    clearBtn.setGravity(Gravity.CENTER);
    clearBtn.setBackground(theme.pill(this, theme.fieldSurface, theme.fieldStroke, 99));
    pad(clearBtn, 12, 6);
    header.addView(clearBtn);
    header.addView(new View(this), dp(6), 1);

    TextView closeBtn = text("✕", 16, theme.inkMuted, true);
    closeBtn.setGravity(Gravity.CENTER);
    closeBtn.setBackground(theme.pill(this, theme.fieldSurface, theme.fieldStroke, 99));
    header.addView(closeBtn, dp(34), dp(34));
    sheet.addView(header);
    gap(sheet, 8);

    // Explicit opt-in toggle bar (transparent about kernel info log level)
    LinearLayout optInRow = row();
    optInRow.setBackground(theme.pill(this, theme.fieldSurface, theme.fieldStroke, 14));
    pad(optInRow, 12, 9);
    LinearLayout optInCopy = col();
    optInCopy.addView(text("启用实时连接轨迹", 14, theme.inkPrimary, true));
    optInCopy.addView(text("开启后将临时启用内核 info 级日志上报（关闭即恢复静默）", 11, theme.inkMuted, false));
    weight(optInRow, optInCopy);
    Switch optInSw = new Switch(this);
    optInSw.setChecked(store.liveConnections());
    optInRow.addView(optInSw);
    sheet.addView(optInRow);
    gap(sheet, 8);

    // 4-metric Aurora summary strip
    LinearLayout statRow = row();
    TextView[] statVals = new TextView[4];
    String[] statLabels = {"总计", "链式", "AI 流量", "异常"};
    int[] statColors = {theme.accentPrimary, theme.accentViolet, theme.infoInk, theme.badInk};
    for (int i = 0; i < 4; i++) {
      LinearLayout box = col();
      box.setGravity(Gravity.CENTER_HORIZONTAL);
      box.setBackground(theme.pill(this, theme.fieldSurface, theme.fieldStroke, 14));
      pad(box, 8, 8);
      TextView val = text("0", 17, statColors[i], true);
      TextView lbl = text(statLabels[i], 11, theme.inkMuted, false);
      box.addView(val);
      gap(box, 2);
      box.addView(lbl);
      statVals[i] = val;
      weight(statRow, box);
      if (i < 3) statRow.addView(new View(this), dp(6), 1);
    }
    sheet.addView(statRow);
    gap(sheet, 10);

    // Filter chips
    final String[] filterKey = {"all"};
    final String[] queryText = {""};
    String[] filterKeys = {"all", "chained", "ai", "direct", "failed"};
    String[] filterTitles = {"全部", "链式", "AI", "直连", "异常"};
    TextView[] filterBtns = new TextView[5];
    LinearLayout filterRow = row();
    for (int i = 0; i < 5; i++) {
      TextView fb = text(filterTitles[i], 12, theme.inkSecondary, true);
      fb.setGravity(Gravity.CENTER);
      pad(fb, 6, 7);
      filterBtns[i] = fb;
      weight(filterRow, fb);
      if (i < 4) filterRow.addView(new View(this), dp(5), 1);
    }
    sheet.addView(filterRow);
    gap(sheet, 8);

    // Search input
    EditText search = input("搜索域名 / 应用包名 / 节点 / 规则…", "", false);
    sheet.addView(search);
    gap(sheet, 8);

    ScrollView sc = new ScrollView(this);
    LinearLayout listBox = col();
    sc.addView(listBox);
    sheet.addView(sc, new LinearLayout.LayoutParams(-1, 0, 1));

    Runnable renderList =
        () -> {
          ConnectionLog.Summary s = RouteService.events.connections.summary();
          statVals[0].setText(String.valueOf(s.total));
          statVals[1].setText(String.valueOf(s.chained));
          statVals[2].setText(String.valueOf(s.ai));
          statVals[3].setText(String.valueOf(s.failed));
          for (int i = 0; i < 5; i++) {
            boolean on = filterKeys[i].equals(filterKey[0]);
            filterBtns[i].setTextColor(on ? (theme.dark ? 0xff09111f : WHITE) : theme.inkSecondary);
            filterBtns[i].setBackground(
                theme.pill(
                    this,
                    on ? theme.accentPrimary : theme.fieldSurface,
                    on ? theme.accentPrimary : theme.fieldStroke,
                    99));
          }

          listBox.removeAllViews();
          List<ConnectionLog.Entry> items =
              RouteService.events.connections.query(filterKey[0], queryText[0]);
          if (items.isEmpty()) {
            LinearLayout empty = col();
            empty.setGravity(Gravity.CENTER_HORIZONTAL);
            empty.setBackground(theme.pill(this, theme.fieldSurface, theme.fieldStroke, 16));
            pad(empty, 18, 24);
            boolean enabledOpt = store.liveConnections();
            String emptyTitle =
                !enabledOpt
                    ? "实时连接监控已关闭"
                    : !RouteService.active
                        ? "VPN 尚未启动"
                        : !RouteService.appliedLiveConnections
                            ? "需要重新连接后生效"
                            : "暂无匹配的实时连接";
            String emptySub =
                !enabledOpt
                    ? "为减少系统日志与电量消耗，默认保持静默。打开上方开关即可按需开启。"
                    : !RouteService.active
                        ? "请先在概览页启动连接，再查看实时连接轨迹。"
                        : !RouteService.appliedLiveConnections
                            ? "已开启监控开关，重新连接 VPN 后即开始记录实时轨迹。"
                            : "打开任意应用或刷新网页后，这里会自动刷新命中的规则与出口节点。";
            empty.addView(text(emptyTitle, 15, theme.inkPrimary, true));
            gap(empty, 4);
            empty.addView(text(emptySub, 12, theme.inkMuted, false));
            listBox.addView(empty);
            return;
          }
          for (int i = 0; i < items.size(); i++) {
            ConnectionLog.Entry e = items.get(i);
            LinearLayout itemCard = col();
            itemCard.setBackground(theme.pill(this, theme.fieldSurface, theme.fieldStroke, 14));
            pad(itemCard, 12, 10);

            LinearLayout top = row();
            TextView proto =
                badge(
                    e.protocol,
                    "UDP".equals(e.protocol) ? theme.warnSurface : theme.infoSurface,
                    "UDP".equals(e.protocol) ? theme.warnBorder : theme.infoBorder,
                    "UDP".equals(e.protocol) ? theme.warnInk : theme.infoInk);
            top.addView(proto);
            top.addView(new View(this), dp(6), 1);

            String hostLabel = e.port.isEmpty() ? e.host : e.host + ":" + e.port;
            TextView hostTv = text(hostLabel, 13, theme.inkPrimary, true);
            hostTv.setSingleLine(true);
            hostTv.setEllipsize(TextUtils.TruncateAt.END);
            weight(top, hostTv);

            top.addView(new View(this), dp(6), 1);
            top.addView(text(formatAge(e.timestampMs), 11, theme.inkMuted, false));
            itemCard.addView(top);

            gap(itemCard, 5);
            LinearLayout meta = row();
            StringBuilder routeText = new StringBuilder();
            if (!e.packageName.isEmpty()) routeText.append(e.packageName).append(" · ");
            if (!e.rule.isEmpty()) routeText.append(e.rule).append(" → ");
            routeText.append(e.chain.isEmpty() ? (e.exitNode.isEmpty() ? "未知出口" : e.exitNode) : e.chain);
            TextView routeTv = text(routeText.toString(), 12, theme.inkSecondary, false);
            routeTv.setSingleLine(true);
            routeTv.setEllipsize(TextUtils.TruncateAt.END);
            weight(meta, routeTv);

            if (e.chained) {
              meta.addView(new View(this), dp(4), 1);
              meta.addView(badge("链式", theme.accentVioletSoft, theme.cardStroke, theme.accentViolet));
            }
            if (e.ai) {
              meta.addView(new View(this), dp(4), 1);
              meta.addView(badge("AI", theme.accentPrimarySoft, theme.cardStroke, theme.accentPrimary));
            }
            if (e.direct) {
              meta.addView(new View(this), dp(4), 1);
              meta.addView(badge("直连", theme.goodSurface, theme.goodBorder, theme.goodInk));
            }
            if (e.failed) {
              meta.addView(new View(this), dp(4), 1);
              meta.addView(badge("异常", theme.badSurface, theme.badBorder, theme.badInk));
            }
            itemCard.addView(meta);

            if (e.failed && !e.error.isEmpty()) {
              gap(itemCard, 4);
              TextView errTv = text("失败原因：" + e.error, 11, theme.badInk, false);
              errTv.setMaxLines(2);
              errTv.setEllipsize(TextUtils.TruncateAt.END);
              itemCard.addView(errTv);
            }

            listBox.addView(itemCard);
            if (i < items.size() - 1) gap(listBox, 7);
          }
        };

    for (int i = 0; i < 5; i++) {
      final String fk = filterKeys[i];
      filterBtns[i].setOnClickListener(
          v -> {
            filterKey[0] = fk;
            renderList.run();
          });
    }
    search.addTextChangedListener(
        new android.text.TextWatcher() {
          public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
          public void onTextChanged(CharSequence s, int start, int before, int count) {}
          public void afterTextChanged(android.text.Editable s) {
            queryText[0] = s == null ? "" : s.toString().trim();
            renderList.run();
          }
        });

    AlertDialog dlg = createAuroraSheet(sheet, 0.88f);
    closeBtn.setOnClickListener(v -> dlg.dismiss());
    clearBtn.setOnClickListener(
        v -> {
          RouteService.events.connections.clear();
          renderList.run();
          render();
          Toast.makeText(this, "已清空连接记录", Toast.LENGTH_SHORT).show();
        });

    optInSw.setOnCheckedChangeListener(
        (btn, val) -> {
          store.setLiveConnections(val);
          if (!val) RouteService.events.stopTracking();
          if (RouteService.active) {
            service(true);
            Toast.makeText(this, val ? "已开启监控，正在重连生效" : "已立即停止采集，正在重连恢复静默", Toast.LENGTH_SHORT)
                .show();
          } else {
            Toast.makeText(this, val ? "已开启，下次连接时生效" : "已关闭实时连接监控", Toast.LENGTH_SHORT).show();
          }
          renderList.run();
          render();
        });

    final Runnable[] autoTick = new Runnable[1];
    autoTick[0] =
        () -> {
          if (!dlg.isShowing() || isDestroyed()) return;
          if (resumed) renderList.run();
          handler.postDelayed(autoTick[0], 1500);
        };
    dlg.setOnDismissListener(d -> handler.removeCallbacks(autoTick[0]));

    renderList.run();
    dlg.show();
    styleAuroraSheetWindow(dlg, 0.88f);
    handler.postDelayed(autoTick[0], 1500);
  }

  void googleRoute() {
    String id = store.current();
    if (id.isEmpty()) {
      go(1);
      return;
    }
    if (!catalogReady(this::googleRoute)) return;
    List<ProfileConfig.ProfileExit> shared = otherExits(id);
    io.execute(
        () -> {
          try {
            String raw = store.raw(id);
            List<String> choices = ProfileConfig.targets(ProfileConfig.profile(raw));
            choices.remove("REJECT");
            choices.remove("DIRECT");
            choices.add(0, "跟随订阅规则");
            Map<String, String> homes = ProfileConfig.residentialIdToName(raw, store.residentialNodes());
            List<String> labels = new ArrayList<>(choices);
            int localEnd = choices.size();
            for (Map.Entry<String, String> home : homes.entrySet()) {
              choices.add(home.getKey());
              labels.add(home.getValue() + " · 独立住宅库");
            }
            int sharedStart = choices.size();
            for (ProfileConfig.ProfileExit exit : shared) {
              choices.add(exit.name);
              labels.add(exit.name + " · 来自配置 · " + exit.profileName);
            }
            runOnUiThread(
                () -> {
                  if (isDestroyed() || !id.equals(store.current())) return;
                  String pref = "gemini." + id, current = store.prefs.getString(pref, "");
                  String source = store.prefs.getString("geminiSource." + id, "");
                  int selected = current.isEmpty() ? 0 : choices.subList(0, localEnd).indexOf(current);
                  if (!source.isEmpty()) {
                    selected = -1;
                    if ("home".equals(source)) {
                      int home = choices.subList(localEnd, sharedStart).indexOf(current);
                      if (home >= 0) selected = localEnd + home;
                    }
                    for (int j = 0; j < shared.size(); j++)
                      if (shared.get(j).matches(source, current)) selected = sharedStart + j;
                  }
                  pick(
                      "Gemini 分流",
                      "同时设置 Gemini 与 Google App 的出口，包括 Google App 的其他流量。选择出口将启用规则模式。",
                      choices,
                      labels,
                      selected,
                      i -> {
                        SharedPreferences.Editor settings =
                            store.prefs.edit().putString(pref, i == 0 ? "" : choices.get(i))
                                .putString("geminiSource." + id, i < localEnd ? "" : i < sharedStart ? "home"
                                    : shared.get(i - sharedStart).profileId);
                        if (i != 0) settings.putString("mode." + id, "rule");
                        settings.apply();
                        if (RouteService.active) {
                          service(true);
                          hint("已保存，正在重新连接");
                        } else hint("已保存，下次连接生效");
                        render();
                      });
                });
          } catch (Exception e) {
            runOnUiThread(() -> error(e));
          }
        });
  }

  interface Selection {
    void choose(int n);
  }

  private static final class PickItem {
    final String key, title, subtitle, badgeText;
    final Tone badgeTone;
    final int sortMs;
    final boolean working;

    PickItem(
        String key,
        String title,
        String subtitle,
        String badgeText,
        Tone badgeTone,
        int sortMs,
        boolean working) {
      this.key = key;
      this.title = title;
      this.subtitle = subtitle;
      this.badgeText = badgeText;
      this.badgeTone = badgeTone;
      this.sortMs = sortMs;
      this.working = working;
    }
  }

  private static final class PickRowHolder {
    LinearLayout card;
    View bar;
    TextView title, sub, badge;
  }

  private AlertDialog createAuroraSheet(LinearLayout sheet, float heightFraction) {
    GradientDrawable bg = new GradientDrawable();
    bg.setShape(GradientDrawable.RECTANGLE);
    float r = dp(24);
    bg.setCornerRadii(new float[] {r, r, r, r, 0, 0, 0, 0});
    bg.setColor(theme.cardSurface);
    bg.setStroke(Math.max(1, dp(1)), theme.cardStroke);
    sheet.setBackground(bg);
    return dialogBuilder().setView(sheet).create();
  }

  private void styleAuroraSheetWindow(AlertDialog dlg, float heightFraction) {
    Window w = dlg.getWindow();
    if (w == null) return;
    w.setBackgroundDrawable(new android.graphics.drawable.ColorDrawable(Color.TRANSPARENT));
    w.setGravity(Gravity.BOTTOM);
    int h =
        heightFraction > 0f
            ? (int) (getResources().getDisplayMetrics().heightPixels * heightFraction)
            : WindowManager.LayoutParams.WRAP_CONTENT;
    w.setLayout(WindowManager.LayoutParams.MATCH_PARENT, h);
    w.setSoftInputMode(
        WindowManager.LayoutParams.SOFT_INPUT_STATE_ALWAYS_HIDDEN
            | WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE);
  }

  void pick(
      String title,
      String note,
      List<String> keys,
      List<String> labels,
      int selected,
      Selection action) {
    List<PickItem> items = new ArrayList<>(keys.size());
    for (int i = 0; i < keys.size(); i++) {
      String lbl = labels.get(i);
      items.add(new PickItem(keys.get(i), lbl, "", "", Tone.NEUTRAL, Integer.MAX_VALUE, false));
    }
    pickRich(title, note, items, selected, false, null, action);
  }

  private void pickRich(
      String title,
      String note,
      List<PickItem> initialItems,
      int selectedIndex,
      boolean enableNodeFilters,
      java.util.function.Supplier<List<PickItem>> liveRefresher,
      Selection action) {
    final List<PickItem> allItems = new ArrayList<>(initialItems);
    final List<Integer> visibleIndexes = new ArrayList<>();
    final boolean[] onlyWorking = {false};
    final boolean[] sortByLatency = {false};

    LinearLayout sheet = col();
    pad(sheet, 18, 12);

    // Drag handle
    View handle = new View(this);
    handle.setBackground(shape(theme.divider, 99));
    LinearLayout.LayoutParams hp = new LinearLayout.LayoutParams(dp(40), dp(4));
    hp.gravity = Gravity.CENTER_HORIZONTAL;
    sheet.addView(handle, hp);
    gap(sheet, 10);

    // Header row
    LinearLayout header = row();
    LinearLayout headerCopy = col();
    TextView titleView = text(title, 19, theme.inkPrimary, true);
    titleView.setMaxLines(1);
    titleView.setEllipsize(TextUtils.TruncateAt.END);
    headerCopy.addView(titleView);
    if (!note.isEmpty()) {
      gap(headerCopy, 2);
      headerCopy.addView(text(note, 12, theme.inkMuted, false));
    }
    weight(header, headerCopy);

    final Button batchBtn;
    if (liveRefresher != null && RouteService.active) {
      batchBtn =
          button(
              LineTest.running() ? "取消测速" : "测延迟",
              theme.buttonSoftBg,
              theme.accentPrimary,
              () -> {
                if (LineTest.running()) {
                  LineTest.cancel();
                } else {
                  try {
                    LineTest.start(store, "", false, true);
                  } catch (RuntimeException e) {
                    error(e);
                  }
                }
              });
      batchBtn.setTextSize(12);
      batchBtn.setMinHeight(dp(34));
      batchBtn.setMinimumHeight(dp(34));
      pad(batchBtn, 10, 4);
      header.addView(batchBtn);
      header.addView(new View(this), dp(8), 1);
    } else {
      batchBtn = null;
    }

    TextView closeBtn = text("✕", 16, theme.inkMuted, true);
    closeBtn.setGravity(Gravity.CENTER);
    closeBtn.setBackground(theme.pill(this, theme.fieldSurface, theme.fieldStroke, 99));
    header.addView(closeBtn, dp(34), dp(34));
    sheet.addView(header);
    gap(sheet, 10);

    Button chainShortcut = null;
    if (enableNodeFilters || "全部策略组".equals(title)) {
      String id = store.current();
      ProfileConfig.ChainConfig cfg = store.chainConfig(id);
      String state = missingExit(cfg) ? "落地已失效，请重选" : "配置链式代理";
      if (!missingExit(cfg) && cfg.enabled) {
        String label = cfg.exit;
        if (!cfg.external()) for (ResidentialProxy.Node home : store.residentialNodes())
          if (home.id.equals(cfg.exit)) label = home.name;
        state = cfg.entry + " → " + label;
      }
      chainShortcut = button(residentialSummary(id) + "\n" + state, theme.buttonSoftBg, theme.accentPrimary, () -> {});
      chainShortcut.setTextSize(13);
      chainShortcut.setMaxLines(3);
      chainShortcut.setEllipsize(TextUtils.TruncateAt.END);
      sheet.addView(chainShortcut, new LinearLayout.LayoutParams(-1, -2));
      gap(sheet, 8);
    }
    EditText search = input("搜索节点或策略组", "", false);
    sheet.addView(search);

    final TextView[] filterPills = new TextView[3];
    if (enableNodeFilters) {
      gap(sheet, 8);
      LinearLayout filterRow = row();
      String[] fNames = {"全部", "仅看可用", "按延迟排序"};
      for (int i = 0; i < 3; i++) {
        TextView fp = text(fNames[i], 12, theme.inkSecondary, true);
        pad(fp, 12, 6);
        filterPills[i] = fp;
        filterRow.addView(fp);
        if (i < 2) filterRow.addView(new View(this), dp(8), 1);
      }
      sheet.addView(filterRow);
    }

    gap(sheet, 8);
    TextView countView = text("", 11, theme.inkMuted, false);
    sheet.addView(countView);
    gap(sheet, 4);

    ListView list = new ListView(this);
    list.setDividerHeight(0);
    list.setSelector(android.R.color.transparent);
    sheet.addView(list, new LinearLayout.LayoutParams(-1, 0, 1));

    BaseAdapter adapter =
        new BaseAdapter() {
          public int getCount() {
            return visibleIndexes.size();
          }

          public Object getItem(int pos) {
            return allItems.get(visibleIndexes.get(pos));
          }

          public long getItemId(int pos) {
            return visibleIndexes.get(pos);
          }

          public View getView(int pos, View old, ViewGroup parent) {
            PickRowHolder h;
            View v = old;
            if (v == null || !(v.getTag() instanceof PickRowHolder)) {
              LinearLayout wrap = col();
              pad(wrap, 0, 4);
              LinearLayout card = row();
              pad(card, 12, 12);
              View bar = new View(MainActivity.this);
              card.addView(bar, dp(3), dp(26));
              card.addView(new View(MainActivity.this), dp(10), 1);
              LinearLayout textCol = col();
              TextView tvTitle = text("", 15, theme.inkPrimary, true);
              tvTitle.setMaxLines(2);
              tvTitle.setEllipsize(TextUtils.TruncateAt.END);
              TextView tvSub = text("", 12, theme.inkMuted, false);
              tvSub.setMaxLines(1);
              tvSub.setEllipsize(TextUtils.TruncateAt.END);
              textCol.addView(tvTitle);
              textCol.addView(tvSub);
              weight(card, textCol);
              card.addView(new View(MainActivity.this), dp(8), 1);
              TextView tvBadge = text("", 12, theme.inkPrimary, true);
              tvBadge.setFontFeatureSettings("tnum");
              tvBadge.setMaxLines(1);
              pad(tvBadge, 9, 4);
              card.addView(tvBadge);
              wrap.addView(card);

              h = new PickRowHolder();
              h.card = card;
              h.bar = bar;
              h.title = tvTitle;
              h.sub = tvSub;
              h.badge = tvBadge;
              wrap.setTag(h);
              v = wrap;
            } else {
              h = (PickRowHolder) v.getTag();
            }

            int idx = visibleIndexes.get(pos);
            PickItem item = allItems.get(idx);
            boolean isSelected = (idx == selectedIndex);

            h.card.setBackground(
                theme.pill(
                    MainActivity.this,
                    isSelected ? theme.accentPrimarySoft : theme.fieldSurface,
                    isSelected ? theme.accentPrimary : theme.fieldStroke,
                    14));
            h.bar.setBackground(shape(isSelected ? theme.accentPrimary : Color.TRANSPARENT, 99));
            h.title.setText((isSelected ? "✓  " : "") + item.title);
            h.title.setTextColor(isSelected ? theme.accentPrimary : theme.inkPrimary);
            if (item.subtitle != null && !item.subtitle.isEmpty()) {
              h.sub.setVisibility(View.VISIBLE);
              h.sub.setText(Tone.readings(item.subtitle, theme.dark));
            } else {
              h.sub.setVisibility(View.GONE);
            }
            if (item.badgeText != null && !item.badgeText.isEmpty()) {
              h.badge.setVisibility(View.VISIBLE);
              h.badge.setText(item.badgeText);
              h.badge.setTextColor(item.badgeTone.ink(theme.dark));
              h.badge.setBackground(shape(item.badgeTone.surface(theme.dark), 99));
            } else {
              h.badge.setVisibility(View.GONE);
            }
            return v;
          }
        };
    list.setAdapter(adapter);

    Runnable updatePillStyles =
        () -> {
          if (!enableNodeFilters) return;
          boolean[] states = {!onlyWorking[0] && !sortByLatency[0], onlyWorking[0], sortByLatency[0]};
          for (int i = 0; i < 3; i++) {
            boolean on = states[i];
            filterPills[i].setTextColor(on ? (theme.dark ? 0xff09111f : WHITE) : theme.inkSecondary);
            filterPills[i].setBackground(
                theme.pill(
                    this,
                    on ? theme.accentPrimary : theme.fieldSurface,
                    on ? theme.accentPrimary : theme.fieldStroke,
                    99));
          }
        };

    Runnable filter =
        () -> {
          visibleIndexes.clear();
          String q = search.getText().toString().trim().toLowerCase(Locale.ROOT);
          int workingCount = 0;
          for (int i = 0; i < allItems.size(); i++) {
            PickItem item = allItems.get(i);
            if (item.working) workingCount++;
            if (onlyWorking[0] && !item.working) continue;
            if (q.isEmpty()
                || item.key.toLowerCase(Locale.ROOT).contains(q)
                || item.title.toLowerCase(Locale.ROOT).contains(q)
                || item.subtitle.toLowerCase(Locale.ROOT).contains(q)) {
              visibleIndexes.add(i);
            }
          }
          if (sortByLatency[0]) {
            visibleIndexes.sort(
                (a, b) -> {
                  int cmp = Integer.compare(allItems.get(a).sortMs, allItems.get(b).sortMs);
                  return cmp != 0 ? cmp : Integer.compare(a, b);
                });
          }
          if (enableNodeFilters) {
            visibleIndexes.sort(Comparator.comparing(i -> ChainAdvisor.isInformation(allItems.get(i).title)));
            countView.setText(
                "共 "
                    + visibleIndexes.size()
                    + " 项"
                    + (workingCount > 0 ? "  ·  " + workingCount + " 个已测通" : ""));
          } else {
            countView.setText("共 " + visibleIndexes.size() + " 项");
          }
          updatePillStyles.run();
          adapter.notifyDataSetChanged();
        };

    if (enableNodeFilters) {
      filterPills[0].setOnClickListener(
          v -> {
            onlyWorking[0] = false;
            sortByLatency[0] = false;
            filter.run();
          });
      filterPills[1].setOnClickListener(
          v -> {
            onlyWorking[0] = !onlyWorking[0];
            filter.run();
          });
      filterPills[2].setOnClickListener(
          v -> {
            sortByLatency[0] = !sortByLatency[0];
            filter.run();
          });
    }

    filter.run();
    search.addTextChangedListener(
        new android.text.TextWatcher() {
          public void beforeTextChanged(CharSequence s, int a, int b, int c) {}

          public void onTextChanged(CharSequence s, int a, int b, int c) {
            filter.run();
          }

          public void afterTextChanged(android.text.Editable e) {}
        });

    AlertDialog dlg = createAuroraSheet(sheet, 0.78f);
    if (chainShortcut != null) chainShortcut.setOnClickListener(v -> { dlg.dismiss(); showChainSheet(); });
    closeBtn.setOnClickListener(v -> dlg.dismiss());
    sheet.setFocusableInTouchMode(true);
    sheet.requestFocus();

    final Runnable[] liveTicker = new Runnable[1];
    if (liveRefresher != null) {
      liveTicker[0] =
          () -> {
            if (!dlg.isShowing() || isDestroyed()) return;
            try {
              List<PickItem> refreshed = liveRefresher.get();
              if (refreshed != null && refreshed.size() == allItems.size()) {
                allItems.clear();
                allItems.addAll(refreshed);
                filter.run();
              }
            } catch (Exception ignored) {
            }
            if (batchBtn != null) {
              batchBtn.setText(LineTest.running() ? "取消测速" : "测延迟");
            }
            handler.postDelayed(liveTicker[0], 1000L);
          };
      dlg.setOnDismissListener(
          d -> {
            if (liveTicker[0] != null) handler.removeCallbacks(liveTicker[0]);
          });
    }

    dlg.show();
    styleAuroraSheetWindow(dlg, 0.78f);
    if (liveTicker[0] != null) handler.postDelayed(liveTicker[0], 1000L);

    list.setOnItemClickListener(
        (p, v, position, row) -> {
          if (position < 0 || position >= visibleIndexes.size()) return;
          int index = visibleIndexes.get(position);
          dlg.dismiss();
          action.choose(index);
        });
  }

  void permission() {
    Intent grant = VpnService.prepare(this);
    if (grant != null) startActivityForResult(grant, 11);
    else service(true);
  }

  void service(boolean start) {
    justEdited = false;
    Intent i =
        new Intent(this, RouteService.class)
            .setAction(start ? RouteService.START : RouteService.STOP);
    startForegroundService(i);
    if (power != null) power.setEnabled(false);
    if (start
        && Build.VERSION.SDK_INT >= 33
        && checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS)
            != android.content.pm.PackageManager.PERMISSION_GRANTED
        && !store.prefs.getBoolean("askedNotification", false)) {
      store.prefs.edit().putBoolean("askedNotification", true).apply();
      requestPermissions(new String[] {android.Manifest.permission.POST_NOTIFICATIONS}, 19);
    }
  }

  void showGroups() {
    try {
      JSONArray a = new JSONArray(Core.text(Core.groups()));
      List<String> groups = new ArrayList<>(a.length());
      List<PickItem> items = new ArrayList<>(a.length());
      for (int i = 0; i < a.length(); i++) {
        String g = a.getString(i);
        groups.add(g);
        String now = "";
        String type = "";
        int count = 0;
        try {
          JSONObject info = new JSONObject(Core.text(Core.group(Core.utf(g))));
          now = info.optString("now");
          type = info.optString("type");
          JSONArray members = info.optJSONArray("proxies");
          if (members != null) count = members.length();
        } catch (Exception ignored) {
        }
        boolean manual = "Selector".equalsIgnoreCase(type);
        String sub = now.isEmpty() ? (count + " 个候选") : ("当前 · " + now);
        items.add(
            new PickItem(
                g,
                g,
                sub,
                manual ? "手动选择" : "自动策略",
                manual ? Tone.BLUE : Tone.VIOLET,
                i,
                false));
      }
      if (groups.isEmpty()) {
        hint("当前配置没有可显示的策略组。");
        return;
      }
      String primary = primaryGroup();
      pickRich(
          "全部策略组",
          "点按进入查看或切换组内节点",
          items,
          groups.indexOf(primary),
          false,
          null,
          i -> showNodes(groups.get(i)));
    } catch (Exception e) {
      error(e);
    }
  }

  void showNodes(String group) {
    showNodes(group, false);
  }

  private List<PickItem> readLiveNodeItems(String group, String[] names, boolean[] isGroups) {
    BenchRoute bench = RouteService.bench;
    Map<String, Integer> delays = new HashMap<>();
    try {
      JSONObject res = new JSONObject(Core.text(Core.group(Core.utf(group))));
      JSONArray arr = res.optJSONArray("proxies");
      if (arr != null) {
        for (int i = 0; i < arr.length(); i++) {
          JSONObject p = arr.getJSONObject(i);
          delays.put(p.getString("name"), p.optInt("delay"));
        }
      }
    } catch (Exception ignored) {
    }
    List<PickItem> items = new ArrayList<>(names.length);
    for (int i = 0; i < names.length; i++) {
      String n = names[i];
      String measured = bench == null ? null : bench.batchResults.get(n);
      int ms = delays.containsKey(n) ? delays.get(n) : 0;
      items.add(nodeItemFromReading(n, ms, measured, isGroups[i]));
    }
    return items;
  }

  void showNodes(String group, boolean switchToGlobal) {
    final String profileId = RouteService.liveId;
    try {
      JSONObject result = new JSONObject(Core.text(Core.group(Core.utf(group))));
      JSONArray a = result.getJSONArray("proxies");
      BenchRoute bench = RouteService.bench;
      JSONArray visible = new JSONArray();
      for (int i = 0; i < a.length(); i++)
        if (bench == null || !bench.group.equals(a.getJSONObject(i).optString("name")))
          visible.put(a.get(i));
      a = visible;
      final String[] names = new String[a.length()];
      final boolean[] isGroups = new boolean[a.length()];
      int checked = -1;
      for (int i = 0; i < names.length; i++) {
        JSONObject p = a.getJSONObject(i);
        names[i] = p.getString("name");
        isGroups[i] = p.optBoolean("isGroup");
        if (names[i].equals(result.optString("now"))) checked = i;
      }
      store
          .prefs
          .edit()
          .putString(
              "members." + RouteService.liveId + "." + group,
              new JSONArray(Arrays.asList(names)).toString())
          .apply();
      boolean manual = "Selector".equalsIgnoreCase(result.optString("type"));
      List<PickItem> items = readLiveNodeItems(group, names, isGroups);
      pickRich(
          switchToGlobal ? "选择全局出口" : group + (manual ? "" : " · 自动策略"),
          switchToGlobal
              ? "选择后将通过这个出口转发全局代理流量"
              : (manual ? "点按切换节点，右上角可一键测延迟并按延迟排序" : "此策略组由内核自动择优"),
          items,
          checked,
          true,
          () -> readLiveNodeItems(group, names, isGroups),
          i -> {
            if (!profileId.equals(store.current())
                || !profileId.equals(RouteService.liveId)
                || !RouteService.active) {
              hint("当前配置已改变，请重新选择");
              return;
            }
            if (!manual) {
              hint("这个策略组由内核自动选择节点");
              return;
            }
            if ("GLOBAL".equals(group) && RouteService.isGlobalSwitchBlocked(names[i])) {
              hint("已启用严格防串 IP 全局链式代理，禁止改选其他节点；请先关闭严格模式");
              return;
            }
            if (switchToGlobal) {
              store
                  .prefs
                  .edit()
                  .putString("node." + profileId + ".GLOBAL", RouteService.encodeChainSelection(names[i]))
                  .putString("mode." + profileId, "global")
                  .apply();
              service(true);
              render();
              return;
            }
            if (RouteService.active && Core.selectVerified(group, names[i])) {
              VpnCheck check = RouteService.webCheck;
              if (check != null) check.reset();
              store
                  .prefs
                  .edit()
                  .putString("node." + RouteService.liveId + "." + group, RouteService.encodeChainSelection(names[i]))
                  .putString("primary." + RouteService.liveId, group)
                  .apply();
              hint("已切换至 " + names[i]);
              render();
            } else {
              hint("内核未切换到该节点，请重新打开列表检查");
            }
          });
    } catch (Exception e) {
      error(e);
    }
  }

  void profiles() {
    LinearLayout c = card();
    link(c, "导入订阅", "使用 HTTPS 订阅地址", this::subscription);
    link(
        c,
        "导入本地 YAML",
        "从手机文件中选择 Clash / Mihomo 配置",
        () -> {
          Intent pick =
              new Intent(Intent.ACTION_OPEN_DOCUMENT)
                  .addCategory(Intent.CATEGORY_OPENABLE)
                  .setType("*/*");
          startActivityForResult(pick, 12);
        });
    title("已保存配置");
    List<Map.Entry<String, String>> list = new ArrayList<>(store.byPrefix("name.").entrySet());
    if (list.isEmpty()) {
      LinearLayout empty = card();
      empty.addView(text("还没有配置", 15, theme.inkMuted, false));
    }
    for (Map.Entry<String, String> e : list) {
      String id = e.getKey(), name = e.getValue();
      boolean activeProfile = id.equals(store.current());
      LinearLayout choice = card();
      LinearLayout header = row();
      LinearLayout leftInfo = col();
      leftInfo.addView(text(name, 17, theme.inkPrimary, true));
      gap(leftInfo, 2);
      leftInfo.addView(text(activeProfile ? "当前使用" : "点按切换到此配置", 12, theme.inkMuted, false));
      weight(header, leftInfo);
      if (activeProfile) {
        header.addView(badge("使用中", theme.goodSurface, theme.goodBorder, theme.goodInk));
      }
      header.setOnClickListener(
          v -> {
            store.prefs.edit().putString("active", id).apply();
            changed();
            render();
          });
      choice.addView(header);
      gap(choice, 10);
      int homes = 0;
      boolean extractable = false;
      for (ProfileConfig.ProfileExit e2 : exitCatalog) {
        if (!e2.profileId.equals(id) || !e2.residential) continue;
        homes++;
        extractable |= e2.extractable();
      }
      if (homes > 0) {
        choice.addView(badge("含住宅落地 · " + homes, theme.goodSurface, theme.goodBorder, theme.goodInk));
        gap(choice, 6);
        choice.addView(text("无需切换到此配置，在其他订阅的链式代理中可直接选用。", 13, theme.inkSecondary, false));
        if (extractable) choice.addView(button("提取到住宅 IP 库", theme.buttonSoftBg, theme.accentPrimary,
            () -> importResidentialYaml(id, null)));
        gap(choice, 10);
      }

      String url = store.prefs.getString("url." + id, "");
      if (!url.isEmpty()) {
        Quota q = Quota.parse(store.prefs.getString("quota." + id, ""));
        long updated = store.prefs.getLong("quotaTime." + id, 0);
        Tone quotaTone = Tone.quota(q);
        choice.addView(text(q.display(), 20, quotaTone.ink(theme.dark), true));
        if (!q.details().isEmpty()) {
          gap(choice, 2);
          choice.addView(text(q.details(), 13, theme.inkMuted, false));
        }
        if (q.remaining() >= 0) {
          ProgressBar usage =
              new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
          usage.setProgressTintList(ColorStateList.valueOf(quotaTone.ink(theme.dark)));
          usage.setProgressBackgroundTintList(ColorStateList.valueOf(quotaTone.surface(theme.dark)));
          usage.setMax(1000);
          usage.setProgress((int) (1000.0 * Math.min(q.total, q.used()) / q.total));
          usage.setContentDescription("已用流量比例");
          gap(choice, 7);
          choice.addView(usage, -1, dp(6));
        }
        gap(choice, 6);
        choice.addView(
            text(
                updated == 0
                    ? "更新订阅可读取服务商额度"
                    : "上次更新  " + android.text.format.DateFormat.format("MM-dd HH:mm", updated),
                12,
                theme.inkMuted,
                false));
        gap(choice, 10);
        LinearLayout actions = row();
        weight(
            actions,
            button(
                "更新订阅与额度",
                theme.buttonSoftBg,
                theme.accentPrimary,
                () -> importUrl(id, name, url)));
        actions.addView(new View(this), dp(8), 1);
        actions.addView(
            button("编辑备注", Color.TRANSPARENT, theme.inkSecondary, () -> renameProfile(id)));
        choice.addView(actions);
      } else {
        choice.addView(text("本地配置 · 未提供订阅额度", 13, theme.inkMuted, false));
        gap(choice, 6);
        choice.addView(
            button("编辑备注", theme.buttonSoftBg, theme.accentPrimary, () -> renameProfile(id)));
      }
    }
  }

  EditText input(String hint, String def, boolean multi) {
    EditText e = new EditText(this);
    e.setTextSize(15);
    e.setHint(hint);
    e.setText(def);
    e.setTextColor(theme.inkPrimary);
    e.setHintTextColor(theme.inkMuted);
    e.setBackground(theme.pill(this, theme.fieldSurface, theme.fieldStroke, 13));
    pad(e, 14, 11);
    e.setSingleLine(!multi);
    if (multi) {
      e.setGravity(Gravity.TOP);
      e.setMinLines(6);
      e.setMaxLines(15);
    }
    return e;
  }

  void renameProfile(String id) {
    LinearLayout field = col();
    pad(field, 22, 10);
    EditText note = input("输入备注", store.name(id), false);
    note.selectAll();
    field.addView(note);
    dialogBuilder()
        .setTitle("编辑备注")
        .setView(field)
        .setPositiveButton(
            "保存",
            (d, i) -> {
              String value = note.getText().toString().trim();
              if (value.isEmpty()) value = store.nextName(id);
              store.prefs.edit().putString("name." + id, value)
                  .putLong("profileRevision", store.prefs.getLong("profileRevision", 0) + 1).apply();
              if (RouteService.active && id.equals(RouteService.liveId))
                RouteService.detail = value;
              render();
            })
        .setNegativeButton("取消", null)
        .show();
  }

  void subscription() {
    LinearLayout fields = col();
    pad(fields, 20, 10);
    EditText name = input("备注（可选）", "", false), url = input("https://…", "", false);
    url.setInputType(17);
    fields.addView(name);
    gap(fields, 10);
    fields.addView(url);
    AlertDialog dialog =
        dialogBuilder()
            .setTitle("导入订阅")
            .setView(fields)
            .setPositiveButton("导入", null)
            .setNegativeButton("取消", null)
            .create();
    dialog.setOnShowListener(
        d ->
            dialog
                .getButton(-1)
                .setOnClickListener(
                    v -> {
                      String address = url.getText().toString().trim();
                      if (!address.startsWith("https://")) {
                        url.setError("请输入 HTTPS 订阅地址");
                        return;
                      }
                      String title = name.getText().toString().trim();
                      dialog.dismiss();
                      importUrl(null, title, address);
                    }));
    dialog.show();
  }

  interface Job {
    void run() throws Exception;
  }

  private void syncWorkUi() {
    if (isDestroyed()) return;
    boolean running;
    String msg;
    boolean done;
    Throwable err;
    synchronized (workLock) {
      running = workRunning;
      msg = workMessage;
      done = workDonePending;
      err = workErrorPending;
      if (!running) {
        workDonePending = false;
        workErrorPending = null;
      }
    }
    if (running) {
      if (activeWorkDialog == null || !activeWorkDialog.isShowing()) {
        ProgressBar bar = new ProgressBar(this);
        LinearLayout box = row();
        pad(box, 22, 18);
        box.addView(bar, dp(32), dp(32));
        TextView note = text(msg, 15, theme.inkPrimary, false);
        pad(note, 14, 0);
        box.addView(note);
        activeWorkDialog = dialogBuilder().setView(box).setCancelable(false).show();
      }
    } else {
      dismissWorkDialog();
      if (done) {
        changed();
        render();
      } else if (err != null) {
        error(err);
      }
    }
  }

  void work(String msg, Job job) {
    synchronized (workLock) {
      if (workRunning) {
        hint("已有导入任务正在进行…");
        syncWorkUi();
        return;
      }
      workRunning = true;
      workMessage = msg;
      workDonePending = false;
      workErrorPending = null;
    }
    syncWorkUi();
    workPool.execute(
        () -> {
          Throwable failure = null;
          try {
            job.run();
          } catch (Throwable e) {
            failure = e;
          }
          final Throwable finalErr = failure;
          synchronized (workLock) {
            workRunning = false;
            workDonePending = (finalErr == null);
            workErrorPending = finalErr;
          }
          MainActivity host = activeHost;
          if (host != null && !host.isDestroyed()) {
            host.runOnUiThread(host::syncWorkUi);
          }
        });
  }

  void importUrl(String id, String title, String url) {
    work("正在读取订阅…", () -> store.fetch(id, title, url));
  }

  void changed() {
    appProfile = null;
    justEdited = true;
    hint(RouteService.active ? "已保存，重新连接后生效。" : "已保存");
  }

  @Override
  protected void onActivityResult(int code, int result, Intent data) {
    super.onActivityResult(code, result, data);
    if (result != RESULT_OK) {
      if (code == 11) hint("需要允许 VPN 连接才能启动 TUN。");
      return;
    }
    if (code == 11) {
      service(true);
      return;
    }
    if (code == 13 && data != null && data.getData() != null) {
      importResidentialYaml("", data.getData());
      return;
    }
    if (code != 12 || data == null || data.getData() == null) return;
    Uri uri = data.getData();
    work(
        "正在检查 YAML…",
        () -> {
          String title = "本地配置";
          try (Cursor c =
              getContentResolver()
                  .query(uri, new String[] {OpenableColumns.DISPLAY_NAME}, null, null, null)) {
            if (c != null && c.moveToFirst()) title = c.getString(0);
          }
          try (InputStream in = getContentResolver().openInputStream(uri)) {
            store.save(null, title, "", Store.read(in));
          }
        });
  }

  void chooseDnsTarget() {
    String id = store.current();
    if (id.isEmpty()) {
      go(1);
      return;
    }
    io.execute(
        () -> {
          try {
            List<String> names = ProfileConfig.targets(ProfileConfig.profile(store.raw(id)));
            names.removeIf(n -> n.equals("DIRECT") || !ProfileConfig.dnsTargetAllowed(n));
            names.add(0, "加密直连");
            runOnUiThread(
                () -> {
                  if (isDestroyed() || !store.current().equals(id)) return;
                  String pref = "dnsTarget." + id, cur = store.prefs.getString(pref, "");
                  pick(
                      "隐私 DNS 出口",
                      "普通域名的 DoH 可经指定节点发送。首次解析节点自身域名时，使用加密直连。",
                      names,
                      names,
                      cur.isEmpty() ? 0 : names.indexOf(cur),
                      i -> {
                        store.prefs.edit().putString(pref, i == 0 ? "" : names.get(i)).apply();
                        if (RouteService.active) service(true);
                        render();
                      });
                });
          } catch (Exception e) {
            runOnUiThread(() -> error(e));
          }
        });
  }

  void settings() {
    title("内核性能引擎");
    LinearLayout perf = card();
    toggle(
        perf,
        "TCP 并发连接",
        "默认开启。同时竞争多个 IP / 双栈建连，显著降低移动网络与网页首包延迟。",
        "tcpConcurrent",
        store.tcpConcurrent(),
        false,
        null);
    toggle(
        perf,
        "统一延迟测量",
        "默认开启。去除建连握手差异，测速与线路优选更贴合真实访问体验。",
        "unifiedDelay",
        store.unifiedDelay(),
        false,
        null);
    toggle(
        perf,
        "实时连接监控",
        "默认关闭。开启后需重连以启用内核 info 级轨迹上报，关闭即刻停止应用内采集并清空记录。",
        "liveConnections",
        store.liveConnections(),
        false,
        null);
    gap(perf, 4);
    LinearLayout perfBadges = row();
    perfBadges.addView(badge("TCP 并发 + 统一延迟", theme.goodSurface, theme.goodBorder, theme.goodInk));
    perfBadges.addView(new View(this), dp(6), 1);
    perfBadges.addView(badge("Wi-Fi 门户 Fake-IP 豁免", theme.infoSurface, theme.infoBorder, theme.infoInk));
    perf.addView(perfBadges);

    title("传输与路由");
    LinearLayout c = card();
    toggle(
        c,
        "使用 gVisor 协议栈",
        "默认使用 MIPS 转发。修改后重新连接生效。",
        "legacyStack",
        store.prefs.getBoolean("legacyStack", false),
        false,
        null);
    toggle(
        c,
        "严格路由",
        "接管默认路由和局域网。隐私 DNS 开启时也会接管局域网。",
        "strict",
        store.strict(),
        false,
        null);
    toggle(
        c,
        "启用 IPv6",
        "关闭时由系统阻断 VPN 应用的 IPv6 流量，避免真实 IPv6 出口泄漏。",
        "ipv6",
        store.ipv6(),
        false,
        null);
    toggle(
        c,
        "阻断 QUIC（UDP 443）",
        "默认开启。迫使 Gemini、Google 等 App 回落到稳定的 TCP 通道，解决网页可用但 App 加载失败的问题。",
        "blockQuic",
        store.blockQuic(),
        false,
        null);
    toggle(
        c,
        "住宅 IP 防泄漏（阻断 WebRTC / STUN）",
        "默认开启。启用链式代理或配置住宅落地时优先拦截 UDP 3478/5349/19302 探测端口，防止 WebRTC 暴露真实归属地。",
        "residentialGuard",
        store.residentialGuard(),
        false,
        null);

    title("DNS 与隐私防护");
    LinearLayout dns = card();
    boolean priv = store.privacyDns();
    boolean privLive = priv && (!RouteService.active || RouteService.appliedPrivacyDns);
    String lockTag = privLive ? "已接管" : "重连生效";
    toggle(
        dns,
        "DNS 劫持",
        priv
            ? (privLive
                ? "隐私 DNS 开启时强制接管 TUN 内 TCP / UDP 53 查询。"
                : "隐私 DNS 重连生效后将强制开启 DNS 劫持。")
            : "将进入 TUN 的 TCP / UDP 53 端口查询交给内置解析器。",
        "dnsHijack",
        priv || store.hijackDns(),
        priv,
        lockTag,
        "隐私 DNS 开启期间必须保持 DNS 劫持");
    toggle(
        dns,
        "隐私 DNS（DoH）",
        "通过加密 HTTPS 解析网站和节点域名，接管普通 DNS，绝不静默回退系统明文 DNS。",
        "privateDns",
        priv,
        false,
        null,
        null);

    if (priv) {
      gap(dns, 6);
      TextView provLabel = text("加密 DNS 服务商", 14, theme.inkSecondary, true);
      dns.addView(provLabel);
      gap(dns, 6);

      LinearLayout provSeg = row();
      provSeg.setBackground(theme.pill(this, theme.segmentBg, theme.cardStroke, 14));
      pad(provSeg, 3, 3);
      dns.addView(provSeg);

      String curProv = store.privacyProvider();
      String[] provKeys = {"auto", "ali", "cf"};
      String[] provTitles = {"自动优选", "阿里公共 DNS", "Cloudflare"};
      for (int i = 0; i < provKeys.length; i++) {
        final String key = provKeys[i];
        boolean on = key.equals(curProv);
        Button b =
            button(
                (on ? "✓ " : "") + provTitles[i],
                on ? theme.accentPrimary : Color.TRANSPARENT,
                on ? (theme.dark ? 0xff09111f : WHITE) : theme.inkMuted,
                () -> {
                  if (key.equals(store.privacyProvider())) return;
                  store.setPrivacyProvider(key);
                  changed();
                  render();
                });
        b.setSelected(on);
        b.setContentDescription(provTitles[i] + (on ? "，已选中" : ""));
        b.setTextSize(13);
        b.setMinHeight(dp(48));
        b.setMinimumHeight(dp(48));
        pad(b, 6, 8);
        weight(provSeg, b);
        if (i < 2) provSeg.addView(new View(this), dp(4), 1);
      }

      if ("cf".equals(curProv)) {
        gap(dns, 8);
        LinearLayout warnBox = col();
        warnBox.setBackground(theme.pill(this, theme.warnSurface, theme.warnBorder, 12));
        pad(warnBox, 12, 9);
        warnBox.addView(
            text(
                "提示：国内移动或宽带网络直连 Cloudflare DoH 容易超时导致所有节点解析失败，建议选用「自动优选」或「阿里公共 DNS」。",
                12,
                theme.warnInk,
                false));
        dns.addView(warnBox);
      }

      if (DohBootstrap.probing || !DohBootstrap.lastProvider.isEmpty() || !DohBootstrap.lastError.isEmpty()) {
        gap(dns, 8);
        boolean hasErr = !DohBootstrap.lastError.isEmpty() && !DohBootstrap.probing;
        String statusCopy =
            DohBootstrap.probing
                ? "正在探测可用的加密 DNS 端点…"
                : hasErr
                    ? DohBootstrap.lastError
                    : "当前加密引导已就绪 · "
                        + ("ali".equals(DohBootstrap.lastProvider) ? "阿里公共 DNS" : "Cloudflare");
        LinearLayout st = col();
        st.setBackground(
            theme.pill(
                this,
                hasErr ? theme.badSurface : DohBootstrap.probing ? theme.infoSurface : theme.goodSurface,
                hasErr ? theme.badBorder : DohBootstrap.probing ? theme.infoBorder : theme.goodBorder,
                12));
        pad(st, 12, 8);
        st.addView(
            text(
                statusCopy,
                12,
                hasErr ? theme.badInk : DohBootstrap.probing ? theme.infoInk : theme.goodInk,
                true));
        dns.addView(st);
      }

      gap(dns, 4);
      String target = store.prefs.getString("dnsTarget." + store.current(), "");
      link(dns, "隐私 DNS 出口", target.isEmpty() ? "加密直连" : target, this::chooseDnsTarget);
    }

    toggle(
        dns,
        "用手机网络解析节点域名",
        priv
            ? (privLive
                ? "已由隐私 DNS 接管（关闭隐私 DNS 后恢复此设置）。"
                : "隐私 DNS 重连生效后将接管节点解析（关闭隐私 DNS 后恢复）。")
            : "通过当前 Wi-Fi 或移动网络查找节点地址。关闭后跟随配置。手动覆写的节点 DNS 优先。",
        "phoneNodeDns",
        store.prefs.getBoolean("phoneNodeDns", true),
        priv,
        lockTag,
        "当前已开启隐私 DNS，节点域名统一走加密 DoH");
    toggle(
        dns,
        "DNS 覆写",
        priv
            ? (privLive
                ? "已由隐私 DNS 接管（原有 YAML 覆写已保留）。"
                : "隐私 DNS 重连生效后将接管自定义覆写（原有 YAML 已保留）。")
            : "替换订阅的 DNS 配置。隐私 DNS 优先于自定义配置。",
        "dnsOn",
        store.customDns(),
        priv,
        lockTag,
        "隐私 DNS 优先于自定义 DNS 覆写");
    link(dns, "编辑 DNS", "支持 nameserver、fallback 和分域解析", this::dnsEditor);

    if (RouteService.active) {
      gap(body, 2);
      body.addView(
          button(
              "应用设置并重新连接",
              theme.accentPrimary,
              theme.dark ? 0xff09111f : WHITE,
              this::permission));
      gap(body, 10);
    }

    title("外观与诊断");
    LinearLayout appearance = card();
    appearance.addView(text("界面主题", 15, theme.inkPrimary, true));
    gap(appearance, 8);
    LinearLayout themeSeg = row();
    themeSeg.setBackground(theme.pill(this, theme.segmentBg, theme.cardStroke, 14));
    pad(themeSeg, 3, 3);
    appearance.addView(themeSeg);

    int curTheme = store.themeMode();
    String[] themeLabels = {"跟随系统", "极光浅昼", "极夜峡湾"};
    for (int i = 0; i < themeLabels.length; i++) {
      final int modeIdx = i;
      boolean on = (curTheme == i);
      Button tb =
          button(
              (on ? "✓ " : "") + themeLabels[i],
              on ? theme.accentPrimary : Color.TRANSPARENT,
              on ? (theme.dark ? 0xff09111f : WHITE) : theme.inkMuted,
              () -> {
                if (store.themeMode() == modeIdx) return;
                store.setThemeMode(modeIdx);
                render();
              });
      tb.setSelected(on);
      tb.setContentDescription(themeLabels[i] + (on ? "，已选中" : ""));
      tb.setTextSize(13);
      tb.setMinHeight(dp(48));
      tb.setMinimumHeight(dp(48));
      pad(tb, 6, 8);
      weight(themeSeg, tb);
      if (i < 2) themeSeg.addView(new View(this), dp(4), 1);
    }

    gap(appearance, 10);
    link(
        appearance,
        "复制脱敏诊断信息",
        "不含订阅地址、节点域名与密钥，便于排障反馈",
        this::showDiagnosticsDialog);

    gap(appearance, 4);
    String abi = Build.SUPPORTED_ABIS != null && Build.SUPPORTED_ABIS.length > 0 ? Build.SUPPORTED_ABIS[0] : "arm64";
    appearance.addView(
        text(
            "Lunelle Route 1.3.6  ·  Android " + Build.VERSION.RELEASE + " (API " + Build.VERSION.SDK_INT + ")  ·  " + abi,
            12,
            theme.inkMuted,
            false));
  }

  private void showDiagnosticsDialog() {
    String report = RouteService.exportDiagnostics(store);
    ClipboardManager cm = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
    if (cm != null) {
      cm.setPrimaryClip(ClipData.newPlainText("Lunelle Route 诊断信息", report));
      hint("已复制脱敏诊断信息到剪贴板");
    }
    TextView bodyView = text(report, 12, theme.inkPrimary, false);
    bodyView.setTypeface(Typeface.MONOSPACE);
    bodyView.setTextIsSelectable(true);
    pad(bodyView, 20, 14);
    ScrollView sv = new ScrollView(this);
    sv.addView(bodyView);
    dialogBuilder()
        .setTitle("脱敏诊断信息（已复制）")
        .setView(sv)
        .setPositiveButton("关闭", null)
        .show();
  }

  void toggle(
      LinearLayout parent,
      String title,
      String desc,
      String key,
      boolean checked,
      boolean locked,
      String lockedReason) {
    toggle(parent, title, desc, key, checked, locked, "已接管", lockedReason);
  }

  void toggle(
      LinearLayout parent,
      String title,
      String desc,
      String key,
      boolean checked,
      boolean locked,
      String lockBadgeText,
      String lockedReason) {
    LinearLayout item = row();
    pad(item, 0, 9);
    item.setAlpha(locked ? 0.56f : 1f);
    LinearLayout copy = col();
    LinearLayout titleRow = row();
    titleRow.addView(text(title, 16, theme.inkPrimary, true));
    if (locked && lockBadgeText != null && !lockBadgeText.isEmpty()) {
      titleRow.addView(new View(this), dp(6), 1);
      titleRow.addView(badge(lockBadgeText, theme.infoSurface, theme.infoBorder, theme.infoInk));
    }
    copy.addView(titleRow);
    TextView sub = text(desc, 13, theme.inkMuted, false);
    sub.setPadding(0, dp(3), dp(12), 0);
    copy.addView(sub);
    weight(item, copy);
    Switch sw = new Switch(this);
    sw.setContentDescription(title);
    sw.setEnabled(!locked);
    sw.setChecked(checked);
    ColorStateList trackTint =
        new ColorStateList(
            new int[][] {new int[] {android.R.attr.state_checked}, new int[0]},
            new int[] {theme.accentPrimary, theme.dark ? 0xff2b405f : 0xffcfdceb});
    ColorStateList thumbTint =
        new ColorStateList(
            new int[][] {new int[] {android.R.attr.state_checked}, new int[0]},
            new int[] {WHITE, theme.dark ? 0xffd7e5f7 : WHITE});
    sw.setTrackTintList(trackTint);
    sw.setThumbTintList(thumbTint);
    sw.setOnCheckedChangeListener(
        (btn, val) -> {
          store.prefs.edit().putBoolean(key, val).apply();
          if (key.equals("liveConnections") && !val) {
            RouteService.events.stopTracking();
          }
          if (key.equals("tcpConcurrent") || key.equals("unifiedDelay") || key.equals("liveConnections")) {
            render();
            return;
          }
          changed();
          if (key.equals("privateDns") || key.equals("strict") || key.equals("dnsOn")) render();
        });
    item.addView(sw);
    item.setOnClickListener(
        v -> {
          if (sw.isEnabled()) sw.toggle();
          else if (lockedReason != null && !lockedReason.isEmpty()) hint(lockedReason);
        });
    parent.addView(item);
  }

  void dnsEditor() {
    LinearLayout box = col();
    pad(box, 18, 8);
    EditText edit = input("", store.dns(), true);
    edit.setTypeface(Typeface.MONOSPACE);
    edit.setTextSize(13);
    box.addView(edit);
    AlertDialog dlg =
        dialogBuilder()
            .setTitle("DNS 覆写 · YAML")
            .setView(box)
            .setPositiveButton("保存", null)
            .setNegativeButton("取消", null)
            .create();
    dlg.setOnShowListener(
        d ->
            dlg.getButton(-1)
                .setOnClickListener(
                    v -> {
                      try {
                        String s = edit.getText().toString();
                        ProfileConfig.dns(s);
                        store.prefs.edit().putString("dns", s).apply();
                        changed();
                        dlg.dismiss();
                      } catch (Exception e) {
                        edit.setError(e.getMessage());
                      }
                    }));
    dlg.show();
  }

  void applications() {
    String id = store.current();
    if (id.isEmpty()) {
      LinearLayout c = card();
      link(c, "请先导入配置", "分流目标来自当前配置。", () -> go(1));
      return;
    }
    if (allApps == null || !id.equals(appProfile)) {
      body.addView(text("读取应用与策略组…", 15, theme.inkMuted, false));
      if (!loadingApps) {
        loadingApps = true;
        io.execute(
            () -> {
              try {
                List<Store.App> apps = store.apps();
                List<String> names = ProfileConfig.targets(ProfileConfig.profile(store.raw(id)));
                runOnUiThread(
                    () -> {
                      loadingApps = false;
                      if (isDestroyed()) return;
                      allApps = apps;
                      targets = names;
                      appProfile = id;
                      if (tab == 2) render();
                    });
              } catch (Exception e) {
                runOnUiThread(
                    () -> {
                      loadingApps = false;
                      if (!isDestroyed()) error(e);
                    });
              }
            });
      }
      return;
    }
    body.addView(text("未指定的应用遵循「" + store.name(id) + "」的规则。", 13, theme.inkMuted, false));
    gap(body, 8);
    EditText search = input("搜索应用名称或包名", "", false);
    search.setSingleLine(true);
    body.addView(search);
    gap(body, 6);
    ListView lv = new ListView(this);
    lv.setDividerHeight(0);
    lv.setSelector(android.R.color.transparent);
    body.addView(lv, new LinearLayout.LayoutParams(-1, 0, 1));
    AppList adapter = new AppList(id);
    lv.setAdapter(adapter);
    search.addTextChangedListener(
        new android.text.TextWatcher() {
          public void beforeTextChanged(CharSequence s, int a, int c, int n) {}

          public void onTextChanged(CharSequence s, int a, int b, int c) {
            final String query = s.toString();
            if (pendingAppFilter != null) handler.removeCallbacks(pendingAppFilter);
            pendingAppFilter = () -> adapter.filter(query);
            handler.postDelayed(pendingAppFilter, 120L);
          }

          public void afterTextChanged(android.text.Editable e) {}
        });
    lv.setOnItemClickListener((p, v, n, pos) -> chooseApp(id, adapter.filtered.get(n), adapter));
  }

  private static final class AppRowHolder {
    LinearLayout card;
    TextView title, pkg, chip;
  }

  final class AppList extends BaseAdapter {
    final String id;
    final List<Store.App> filtered = new ArrayList<>();
    Map<String, String> rules;

    AppList(String id) {
      this.id = id;
      filter("");
    }

    void filter(String s) {
      s = s.toLowerCase(Locale.ROOT);
      rules = store.policies(id);
      filtered.clear();
      for (Store.App a : allApps)
        if (!a.pkg.equals(getPackageName())
            && (a.label.toLowerCase(Locale.ROOT).contains(s)
                || a.pkg.toLowerCase(Locale.ROOT).contains(s))) filtered.add(a);
      filtered.sort(Comparator.comparing((Store.App a) -> !rules.containsKey(a.key)));
      notifyDataSetChanged();
    }

    public int getCount() {
      return filtered.size();
    }

    public Object getItem(int i) {
      return filtered.get(i);
    }

    public long getItemId(int i) {
      return i;
    }

    public View getView(int i, View old, ViewGroup parent) {
      AppRowHolder holder;
      View view = old;
      if (view == null || !(view.getTag() instanceof AppRowHolder)) {
        LinearLayout wrap = col();
        pad(wrap, 1, 4);
        LinearLayout item = row();
        pad(item, 14, 12);
        item.setBackground(theme.roundedCard(MainActivity.this, 14));
        LinearLayout labels = col();
        TextView titleView = text("", 15, theme.inkPrimary, true);
        titleView.setMaxLines(1);
        titleView.setEllipsize(TextUtils.TruncateAt.END);
        TextView pkgView = text("", 11, theme.inkMuted, false);
        pkgView.setMaxLines(1);
        pkgView.setEllipsize(TextUtils.TruncateAt.END);
        labels.addView(titleView);
        labels.addView(pkgView);
        weight(item, labels);
        item.addView(new View(MainActivity.this), dp(8), 1);
        TextView chipView = text("", 12, theme.inkPrimary, true);
        chipView.setMaxWidth(dp(108));
        chipView.setMaxLines(1);
        chipView.setEllipsize(TextUtils.TruncateAt.END);
        pad(chipView, 9, 4);
        item.addView(chipView);
        wrap.addView(item);

        holder = new AppRowHolder();
        holder.card = item;
        holder.title = titleView;
        holder.pkg = pkgView;
        holder.chip = chipView;
        wrap.setTag(holder);
        view = wrap;
      } else {
        holder = (AppRowHolder) view.getTag();
      }

      Store.App a = filtered.get(i);
      holder.title.setText(a.label);
      holder.pkg.setText(a.pkg);
      String policy = rules.get(a.key);
      Tone color =
          policy == null
              ? Tone.NEUTRAL
              : "DIRECT".equals(policy)
                  ? Tone.GOOD
                  : "REJECT".equals(policy) ? Tone.BAD : Tone.VIOLET;
      holder.chip.setText(label(policy));
      holder.chip.setTextColor(color.ink(theme.dark));
      holder.chip.setBackground(shape(color.surface(theme.dark), 9));
      return view;
    }
  }

  String label(String s) {
    return s == null ? "跟随规则" : "DIRECT".equals(s) ? "直连" : "REJECT".equals(s) ? "阻断" : s;
  }

  void chooseApp(String id, Store.App app, AppList adapter) {
    ArrayList<String> options = new ArrayList<>();
    options.add(null);
    options.addAll(targets);
    String[] labels = new String[options.size()];
    for (int i = 0; i < labels.length; i++) labels[i] = label(options.get(i));
    long shared = allApps.stream().filter(a -> a.uid == app.uid).count();
    String pref = "policy." + id + "." + app.key;
    dialogBuilder()
        .setTitle(app.label + (shared > 1 ? " · 同 UID 应用共用策略" : ""))
        .setSingleChoiceItems(
            labels,
            options.indexOf(store.prefs.getString(pref, null)),
            (d, i) -> {
              SharedPreferences.Editor e = store.prefs.edit();
              if (i == 0) e.remove(pref);
              else e.putString(pref, options.get(i));
              e.apply();
              justEdited = true;
              adapter.rules = store.policies(id);
              adapter.notifyDataSetChanged();
              hint(RouteService.active ? "已保存，重新连接后生效。" : "已保存");
              d.dismiss();
            })
        .setNegativeButton("取消", null)
        .show();
  }
}
