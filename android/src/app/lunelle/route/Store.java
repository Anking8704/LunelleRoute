package app.lunelle.route;

import android.content.*;
import android.content.pm.*;
import android.util.AtomicFile;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import javax.net.ssl.HttpsURLConnection;

final class Store {
  final Context context;
  final SharedPreferences prefs;
  final File profiles;

  Store(Context c) {
    context = c.getApplicationContext();
    prefs = context.getSharedPreferences("route", 0);
    profiles = new File(context.getFilesDir(), "profiles");
    profiles.mkdirs();
    migrateProvider(prefs);
    migrateNotes();
  }

  String nextName(String exceptId) {
    Map<String, String> saved = byPrefix("name.");
    saved.remove(exceptId);
    Set<String> names = new HashSet<>(saved.values());
    String name = "我的订阅";
    for (int n = 2; names.contains(name); n++) name = "我的订阅 " + n;
    return name;
  }

  private void migrateNotes() {
    synchronized (Store.class) {
      if (prefs.getBoolean("genericNotes1", false)) return;
      for (Map.Entry<String, String> entry : byPrefix("name.").entrySet()) {
        String id = entry.getKey(), note = entry.getValue().trim();
        if (prefs.getString("url." + id, "").isEmpty()) continue;
        if (legacyNote(note)) {
          prefs.edit().putString("name." + id, nextName(id)).apply();
        }
      }
      prefs.edit().putBoolean("genericNotes1", true).apply();
    }
  }

  static boolean legacyNote(String note) {
    try {
      byte[] digest = java.security.MessageDigest.getInstance("SHA-256")
          .digest(note.getBytes(StandardCharsets.UTF_8));
      StringBuilder hex = new StringBuilder(64);
      for (byte b : digest) hex.append(Integer.toHexString(0x100 | (b & 255)).substring(1));
      return Arrays.asList(
          "ce083a720ecbc5879e5adfddb3b5f2b65d8bc7fe66b32b2273d0b601cbcb0c2f",
          "e6c0ebccfec2091483ed44e7356f0fadc925dd415cb945288f1862af5e9a8be1",
          "652b8f6085c11f4fd67489b3576a5ee51fa2eb56f9c04675672539f2d48c4c44")
          .contains(hex.toString());
    } catch (java.security.NoSuchAlgorithmException impossible) {
      throw new AssertionError(impossible);
    }
  }

  int themeMode() {
    int mode = prefs.getInt("themeMode", 0);
    return mode == 1 || mode == 2 ? mode : 0;
  }

  void setThemeMode(int mode) {
    if (mode < 0 || mode > 2) throw new IllegalArgumentException("未知主题");
    prefs.edit().putInt("themeMode", mode).apply();
  }

  String privacyProvider() {
    return providerFrom(prefs.getAll());
  }

  static synchronized void migrateProvider(SharedPreferences prefs) {
    if (!prefs.contains("privacyProvider"))
      prefs.edit().putString("privacyProvider", providerFrom(prefs.getAll())).apply();
  }

  static String providerFrom(Map<String, ?> values) {
    Object name = values.get("privacyProvider");
    if (Arrays.asList("ali", "cf", "auto").contains(name)) return (String) name;
    // 1.2.5 used aliPrivateDns. Older exports also used aliDns.
    for (String key : Arrays.asList("aliPrivateDns", "aliDns")) {
      Object value = values.get(key);
      if (value instanceof Boolean) return (Boolean) value ? "ali" : "cf";
    }
    if (values.containsKey("active") || values.containsKey("genericNotes1")
        || values.containsKey("privateDns")) return "cf";
    for (String key : values.keySet()) if (key.startsWith("name.")) return "cf";
    return "auto";
  }

  void setPrivacyProvider(String provider) {
    if (!Arrays.asList("auto", "ali", "cf").contains(provider))
      throw new IllegalArgumentException("未知隐私 DNS 供应商");
    prefs.edit().putString("privacyProvider", provider).apply();
  }

  String current() {
    return prefs.getString("active", "");
  }

  File dir(String id) {
    if (!id.matches("[0-9a-f-]{36}")) throw new IllegalArgumentException("请先导入配置。");
    return new File(profiles, id);
  }

  String name(String id) {
    return prefs.getString("name." + id, "未选择配置");
  }

  boolean ipv6() {
    return prefs.getBoolean("ipv6", false);
  }

  boolean strict() {
    return prefs.getBoolean("strict", true);
  }

  boolean blockQuic() {
    return prefs.getBoolean("blockQuic", true);
  }

  boolean tcpConcurrent() {
    return prefs.getBoolean("tcpConcurrent", true);
  }

  void setTcpConcurrent(boolean on) {
    prefs.edit().putBoolean("tcpConcurrent", on).apply();
  }

  boolean unifiedDelay() {
    return prefs.getBoolean("unifiedDelay", true);
  }

  void setUnifiedDelay(boolean on) {
    prefs.edit().putBoolean("unifiedDelay", on).apply();
  }

  boolean liveConnections() {
    return prefs.getBoolean("liveConnections", false);
  }

  void setLiveConnections(boolean on) {
    prefs.edit().putBoolean("liveConnections", on).apply();
  }

  String mode() {
    return prefs.getString("mode." + current(), "auto");
  }

  boolean privacyDns() {
    return prefs.getBoolean("privateDns", false);
  }

  boolean hijackDns() {
    return prefs.getBoolean("dnsHijack", strict() || customDns());
  }

  boolean customDns() {
    return prefs.getBoolean("dnsOn", false);
  }

  String dns() {
    return prefs.getString("dns", ProfileConfig.DEFAULT_DNS);
  }

  ProfileConfig.ChainConfig chainConfig(String id) {
    return readChainConfig(prefs.getAll(), id);
  }

  static ProfileConfig.ChainConfig readChainConfig(Map<String, ?> settings, String id) {
    String prefix = "chain." + id + ".";
    ProfileConfig.ChainConfig defaults = ProfileConfig.ChainConfig.DEFAULT;
    return new ProfileConfig.ChainConfig(
        chainFlag(settings, prefix + "enabled", defaults.enabled),
        chainText(settings, prefix + "entry", defaults.entry),
        chainText(settings, prefix + "exit", defaults.exit),
        chainText(settings, prefix + "scope", defaults.scope),
        chainFlag(settings, prefix + "optimizeMux", defaults.optimizeMux),
        chainFlag(settings, prefix + "failover", defaults.failover),
        chainText(settings, prefix + "aiPresets", defaults.aiPresets),
        chainText(settings, prefix + "customDomains", defaults.customDomains));
  }

  private static boolean chainFlag(Map<String, ?> settings, String key, boolean fallback) {
    Object value = settings.get(key);
    return value instanceof Boolean ? (Boolean) value : fallback;
  }

  private static String chainText(Map<String, ?> settings, String key, String fallback) {
    Object value = settings.get(key);
    return value instanceof String ? (String) value : fallback;
  }

  void setChainConfig(String id, ProfileConfig.ChainConfig chain) {
    dir(id);
    if (!Arrays.asList("gemini", "all", "select").contains(chain.scope))
      throw new IllegalArgumentException("无效的链式代理范围。");
    String prefix = "chain." + id + ".";
    prefs.edit()
        .putBoolean(prefix + "enabled", chain.enabled)
        .putString(prefix + "entry", chain.entry)
        .putString(prefix + "exit", chain.exit)
        .putString(prefix + "scope", chain.scope)
        .putBoolean(prefix + "optimizeMux", chain.optimizeMux)
        .putBoolean(prefix + "failover", chain.failover)
        .putString(prefix + "aiPresets", chain.aiPresets)
        .putString(prefix + "customDomains", chain.customDomains)
        .apply();
  }

  Map<String, String> policies(String id) {
    return byPrefix("policy." + id + ".");
  }

  Map<String, String> selections(String id) {
    return byPrefix("node." + id + ".");
  }

  Map<String, String> byPrefix(String p) {
    Map<String, String> out = new TreeMap<>();
    for (Map.Entry<String, ?> e : prefs.getAll().entrySet())
      if (e.getKey().startsWith(p) && e.getValue() instanceof String)
        out.put(e.getKey().substring(p.length()), (String) e.getValue());
    return out;
  }

  String raw(String id) throws IOException {
    try (InputStream in = new AtomicFile(new File(dir(id), "import.yaml")).openRead()) {
      return read(in);
    }
  }

  static String read(InputStream in) throws IOException {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    byte[] buf = new byte[16384];
    int n;
    while ((n = in.read(buf)) != -1) {
      if (out.size() + n > 8 * 1024 * 1024) throw new IOException("配置超过 8 MiB。");
      out.write(buf, 0, n);
    }
    return new String(out.toByteArray(), StandardCharsets.UTF_8);
  }

  static void write(File file, String contents) throws IOException {
    AtomicFile atom = new AtomicFile(file);
    FileOutputStream stream = atom.startWrite();
    try {
      stream.write(contents.getBytes(StandardCharsets.UTF_8));
      atom.finishWrite(stream);
    } catch (IOException e) {
      atom.failWrite(stream);
      throw e;
    }
  }

  String save(String existing, String title, String url, String text) throws IOException {
    ProfileConfig.profile(text);
    String id = existing == null ? UUID.randomUUID().toString() : existing;
    if (title.trim().isEmpty()) title = nextName(id);
    File f = dir(id);
    f.mkdirs();
    write(new File(f, "import.yaml"), text);
    SharedPreferences.Editor edit = prefs.edit();
    if (existing == null) edit.putString("active", id);
    edit.putString("name." + id, title).putString("url." + id, url).apply();
    return id;
  }

  void deleteProfile(String id) throws IOException {
    File directory = dir(id);
    AtomicFile source = new AtomicFile(new File(directory, "import.yaml"));
    source.delete();
    if (source.getBaseFile().exists()) throw new IOException("无法删除配置文件。");
    // Leave any unrelated files in the directory alone.
    directory.delete();
    SharedPreferences.Editor edit = prefs.edit();
    for (String key : Arrays.asList("name.", "url.", "mode.", "gemini.", "dnsTarget.", "quota.",
        "quotaTime.", "primary.", "test.node.")) edit.remove(key + id);
    for (String key : prefs.getAll().keySet())
      if (key.startsWith("policy." + id + ".") || key.startsWith("node." + id + ".")
          || key.startsWith("chain." + id + ".")) edit.remove(key);
    if (id.equals(current())) edit.remove("active");
    edit.apply();
  }

  void fetch(String existing, String title, String url) throws IOException {
    URL target = new URL(url);
    for (int i = 0; i < 6; i++) {
      if (!"https".equalsIgnoreCase(target.getProtocol())) throw new IOException("订阅地址需要使用 HTTPS。");
      HttpsURLConnection c = (HttpsURLConnection) target.openConnection();
      try {
        c.setInstanceFollowRedirects(false);
        c.setConnectTimeout(15000);
        c.setReadTimeout(25000);
        c.setRequestProperty("User-Agent", "Clash.Meta/LunelleRoute-1.2 (Android)");
        int status = c.getResponseCode();
        if (status >= 300 && status < 400) {
          String loc = c.getHeaderField("Location");
          if (loc == null) throw new IOException("订阅重定向缺少地址。");
          target = new URL(target, loc);
          continue;
        }
        if (status != 200) throw new IOException("订阅服务器返回 HTTP " + status);
        try (InputStream in = c.getInputStream()) {
          String header = c.getHeaderField("subscription-userinfo");
          String id = save(existing, title, url, read(in));
          prefs
              .edit()
              .putString("quota." + id, header != null && header.length() <= 4096 ? header : "")
              .putLong("quotaTime." + id, System.currentTimeMillis())
              .apply();
          return;
        }
      } finally {
        c.disconnect();
      }
    }
    throw new IOException("订阅重定向次数过多。");
  }

  static final class App {
    final String label, pkg, key;
    final int uid;

    App(String l, String p, String k, int u) {
      label = l;
      pkg = p;
      key = k;
      uid = u;
    }
  }

  List<App> apps() {
    PackageManager pm = context.getPackageManager();
    List<ApplicationInfo> installed = pm.getInstalledApplications(0);
    Map<Integer, String> first = new HashMap<>();
    for (ApplicationInfo a : installed) {
      String prev = first.get(a.uid);
      if (prev == null || a.packageName.compareTo(prev) < 0) first.put(a.uid, a.packageName);
    }
    List<App> apps = new ArrayList<>();
    for (ApplicationInfo a : installed)
      apps.add(new App(a.loadLabel(pm).toString(), a.packageName, first.get(a.uid), a.uid));
    apps.sort(Comparator.comparing(a -> a.label, String.CASE_INSENSITIVE_ORDER));
    return apps;
  }
}
