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
  private static final String RESIDENTIAL_NODES = "residentialNodes";
  private static final int MAX_RESIDENTIAL_NODES = 64;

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

  private static final Set<String> LEGACY_HASHES =
      Collections.unmodifiableSet(
          new HashSet<>(
              Arrays.asList(
                  "ce083a720ecbc5879e5adfddb3b5f2b65d8bc7fe66b32b2273d0b601cbcb0c2f",
                  "e6c0ebccfec2091483ed44e7356f0fadc925dd415cb945288f1862af5e9a8be1",
                  "652b8f6085c11f4fd67489b3576a5ee51fa2eb56f9c04675672539f2d48c4c44")));
  private static final char[] HEX_DIGITS = "0123456789abcdef".toCharArray();
  private static final ThreadLocal<java.security.MessageDigest> SHA256 =
      ThreadLocal.withInitial(
          () -> {
            try {
              return java.security.MessageDigest.getInstance("SHA-256");
            } catch (java.security.NoSuchAlgorithmException impossible) {
              throw new AssertionError(impossible);
            }
          });

  static boolean legacyNote(String note) {
    java.security.MessageDigest md = SHA256.get();
    md.reset();
    byte[] digest = md.digest(note.getBytes(StandardCharsets.UTF_8));
    char[] hex = new char[64];
    for (int i = 0; i < digest.length; i++) {
      int v = digest[i] & 0xff;
      hex[i * 2] = HEX_DIGITS[v >>> 4];
      hex[i * 2 + 1] = HEX_DIGITS[v & 0x0f];
    }
    return LEGACY_HASHES.contains(new String(hex));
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

  List<ResidentialProxy.Node> residentialNodes() {
    return residentialNodes(prefs);
  }

  private static List<ResidentialProxy.Node> residentialNodes(SharedPreferences prefs) {
    try {
      List<ResidentialProxy.Node> nodes = ResidentialProxy.deserializeList(prefs.getString(RESIDENTIAL_NODES, ""));
      return nodes.subList(0, Math.min(nodes.size(), MAX_RESIDENTIAL_NODES));
    } catch (IllegalArgumentException | ClassCastException invalid) {
      return Collections.emptyList();
    }
  }

  void setResidentialNodes(List<ResidentialProxy.Node> nodes) {
    List<ResidentialProxy.Node> kept = new ArrayList<>();
    if (nodes != null) {
      for (ResidentialProxy.Node node : nodes) {
        if (node != null) kept.add(node);
        if (kept.size() == MAX_RESIDENTIAL_NODES) break;
      }
    }
    synchronized (prefs) {
      prefs.edit().putString(RESIDENTIAL_NODES, ResidentialProxy.serializeList(kept)).apply();
    }
  }

  List<ResidentialProxy.Node> addResidentialNodes(List<ResidentialProxy.Node> incoming) {
    if (incoming == null || incoming.isEmpty()) return Collections.emptyList();
    synchronized (prefs) {
      List<ResidentialProxy.Node> nodes = new ArrayList<>(residentialNodes()), added = new ArrayList<>();
      Set<String> names = new HashSet<>(), ids = new HashSet<>();
      for (ResidentialProxy.Node node : nodes) {
        names.add(node.name.trim());
        ids.add(node.id);
      }
      for (ResidentialProxy.Node node : ResidentialProxy.uniqueNodes(incoming, nodes)) {
        if (nodes.size() == MAX_RESIDENTIAL_NODES) break;
        if (node == null) continue;
        String base = node.name.trim(), name = base;
        for (int suffix = 2; !names.add(name); suffix++) name = base + " " + suffix;
        String id = node.id;
        while (!ids.add(id)) id = UUID.randomUUID().toString();
        ResidentialProxy.Node saved = name.equals(node.name) && id.equals(node.id) ? node
            : new ResidentialProxy.Node(id, name, node.protocol, node.server, node.port, node.username,
                node.password, node.udp, node.tls, node.skipCertVerify, node.ispTag, node.note);
        nodes.add(saved);
        added.add(saved);
      }
      if (!added.isEmpty()) setResidentialNodes(nodes);
      return added;
    }
  }

  void deleteResidentialNode(String id) {
    java.util.function.Consumer<String> activeDeletion;
    synchronized (prefs) {
      deleteResidentialNode(prefs, id, this::raw, new File(context.getFilesDir(), "clash"),
          RouteService.currentRuntimeConfig);
      activeDeletion = RouteService.onResidentialDeleted;
    }
    if (activeDeletion != null) activeDeletion.accept(id);
  }

  interface ProfileSource { String read(String id) throws IOException; }

  static void deleteResidentialNode(SharedPreferences prefs, String id, ProfileSource source,
      File clashDir, File activeConfig) {
    List<ResidentialProxy.Node> previous = residentialNodes(prefs);
    List<ResidentialProxy.Node> remaining = new ArrayList<>(previous);
    if (!remaining.removeIf(node -> node.id.equals(id))) return;
    SharedPreferences.Editor edit = prefs.edit()
        .putString(RESIDENTIAL_NODES, ResidentialProxy.serializeList(remaining));
    Map<String, ?> settings = prefs.getAll();
    for (Map.Entry<String, ?> setting : settings.entrySet()) {
      String key = setting.getKey();
      if (key.startsWith("gemini.") && id.equals(setting.getValue())) {
        String sourceKey = "geminiSource." + key.substring("gemini.".length());
        if ("home".equals(settings.get(sourceKey))) edit.remove(key).remove(sourceKey);
      }
      if (!key.startsWith("chain.") || !key.endsWith(".exit") || !(setting.getValue() instanceof String))
        continue;
      String exit = (String) setting.getValue();
      if (exit.isEmpty()) continue;
      String prefix = key.substring(0, key.length() - "exit".length());
      if (!chainText(settings, prefix + "exitProfileId", "").isEmpty()) continue;
      String profileId = prefix.substring("chain.".length(), prefix.length() - 1);
      String identity = exit;
      if (previous.stream().noneMatch(node -> node.id.equals(exit))) {
        try {
          identity = residentialExitId(source.read(profileId), previous, exit);
        } catch (IOException | RuntimeException unreadable) {
          for (ResidentialProxy.Node node : previous)
            if (exit.equals(node.name)) { identity = node.id; break; }
        }
      }
      if (id.equals(identity)) {
        if (chainFlag(settings, prefix + "enabled", false) && chainFlag(settings, prefix + "strictNoFallback", false))
          edit.putString(key, ProfileConfig.MISSING_RESIDENTIAL + id);
        else edit.putBoolean(prefix + "enabled", false);
      } else if (!identity.equals(exit)) {
        // Surviving exits keep their identity even if deduplicated names shift.
        edit.putString(key, identity);
      }
    }
    edit.apply();
    purgeStoppedConfigs(clashDir, activeConfig);
  }

  private static void purgeStoppedConfigs(File clashDir, File activeConfig) {
    File[] profiles = clashDir.listFiles(File::isDirectory);
    if (profiles == null) return;
    for (File profile : profiles) {
      File config = new File(profile, "config.yaml");
      if (!config.equals(activeConfig)) deleteRuntimeConfig(config);
    }
  }

  static void deleteRuntimeConfig(File config) {
    config.delete();
    new File(config.getPath() + ".new").delete();
    new File(config.getPath() + ".bak").delete();
  }

  private static String residentialExitId(String raw, List<ResidentialProxy.Node> nodes, String exit) {
    String id = ProfileConfig.residentialExitId(ProfileConfig.residentialIdToName(raw, nodes), exit);
    return id.isEmpty() ? exit : id;
  }

  boolean residentialGuard() {
    return prefs.getBoolean("residentialGuard", true);
  }

  void setResidentialGuard(boolean on) {
    prefs.edit().putBoolean("residentialGuard", on).apply();
  }

  // Non-credential display metadata caches keyed by file length/mtime (never stores raw YAML or credentials).
  private final Map<String, String> catalogEntryStamps = new HashMap<>();
  private final Map<String, List<ProfileConfig.ProfileExit>> catalogEntryItems = new HashMap<>();
  private String lastExitDisplayKey = "";
  private String lastExitDisplayVal = "";

  private String fileStamp(String id) {
    try {
      File f = new File(dir(id), "import.yaml");
      return f.exists() ? prefs.getLong("profileRevision", 0) + "|" + f.length() + "|" + f.lastModified() : "";
    } catch (IllegalArgumentException invalid) {
      return "";
    }
  }

  synchronized String resolveExitDisplayNameCached(
      String id, List<ResidentialProxy.Node> nodes, String savedExit) {
    if (id == null || id.isEmpty() || savedExit == null || savedExit.isEmpty()) return "";
    if (nodes == null || nodes.isEmpty()) return savedExit;
    StringBuilder key = new StringBuilder(96);
    key.append(id).append('#').append(fileStamp(id)).append('#').append(savedExit).append('#');
    for (ResidentialProxy.Node n : nodes) key.append(n.id).append('=').append(n.name).append(';');
    String k = key.toString();
    if (k.equals(lastExitDisplayKey)) return lastExitDisplayVal;
    String resolved;
    try {
      resolved = ProfileConfig.resolveExitDisplayName(raw(id), nodes, savedExit);
    } catch (Exception ignored) {
      resolved = savedExit;
    }
    lastExitDisplayKey = k;
    lastExitDisplayVal = resolved;
    return resolved;
  }

  synchronized List<ProfileConfig.ProfileExit> catalog() {
    Map<String, String> profiles = byPrefix("name.");
    catalogEntryStamps.keySet().retainAll(profiles.keySet());
    catalogEntryItems.keySet().retainAll(profiles.keySet());
    List<ProfileConfig.ProfileExit> result = new ArrayList<>();
    for (Map.Entry<String, String> p : profiles.entrySet()) {
      String id = p.getKey(), name = p.getValue();
      String stamp = fileStamp(id) + "|" + name;
      List<ProfileConfig.ProfileExit> cached =
          stamp.equals(catalogEntryStamps.get(id)) ? catalogEntryItems.get(id) : null;
      if (cached == null) {
        try {
          cached = ProfileConfig.profileExits(id, name, raw(id));
          catalogEntryStamps.put(id, stamp);
          catalogEntryItems.put(id, cached);
        } catch (IOException | RuntimeException damaged) {
          catalogEntryStamps.remove(id);
          catalogEntryItems.remove(id);
          continue;
        }
      }
      result.addAll(cached);
    }
    result.sort(Comparator.comparing(e -> !e.residential));
    return result;
  }

  static List<ProfileConfig.ProfileExit> catalog(Map<String, String> profiles, ProfileSource source) {
    List<ProfileConfig.ProfileExit> result = new ArrayList<>();
    for (Map.Entry<String, String> p : profiles.entrySet()) {
      try {
        result.addAll(ProfileConfig.profileExits(p.getKey(), p.getValue(), source.read(p.getKey())));
      } catch (IOException | RuntimeException damaged) {
        // Other saved profiles are independent.
      }
    }
    result.sort(Comparator.comparing(e -> !e.residential));
    return result;
  }

  ProfileConfig.ProfileExit resolveExit(String activeId, String sourceId, String node) {
    if (sourceId.isEmpty() || sourceId.equals(activeId) || !prefs.contains("name." + sourceId)) return null;
    try { return ProfileConfig.resolveProfileExit(sourceId, node, raw(sourceId)); }
    catch (IOException | RuntimeException missing) { return null; }
  }

  String geminiTarget(String id, String raw, List<ResidentialProxy.Node> nodes) {
    String saved = prefs.getString("gemini." + id, "");
    if (!"home".equals(prefs.getString("geminiSource." + id, ""))) return saved;
    String resolved = ProfileConfig.residentialIdToName(raw, nodes).get(saved);
    if (resolved == null) throw new IllegalArgumentException("Gemini 住宅出口已失效，请重新选择。");
    return resolved;
  }

  ProfileConfig.ChainConfig resolveChain(String id, ProfileConfig.ChainConfig cfg, boolean includeGemini) {
    ProfileConfig.ProfileExit selected = cfg.enabled ? resolveExit(id, cfg.exitProfileId, cfg.exitProxyName) : null;
    ProfileConfig.ProfileExit gemini = null;
    String source = prefs.getString("geminiSource." + id, "");
    if (includeGemini && !source.isEmpty() && !"home".equals(source)) {
      gemini = resolveExit(id, source, prefs.getString("gemini." + id, ""));
      if (gemini == null) throw new IllegalArgumentException("Gemini 跨配置出口已失效，请重新选择。");
    }
    return cfg.resolve(selected, gemini);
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
        chainText(settings, prefix + "customDomains", defaults.customDomains),
        chainFlag(settings, prefix + "strictNoFallback", defaults.strictNoFallback))
        .withProfileExit(chainText(settings, prefix + "exitProfileId", ""),
            chainText(settings, prefix + "exitProxyName", ""));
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
    synchronized (prefs) {
      String exit = chain.exit;
      List<ResidentialProxy.Node> nodes = residentialNodes();
      if (chain.enabled && chain.external() && resolveExit(id, chain.exitProfileId, chain.exitProxyName) == null)
        throw new IllegalArgumentException(ProfileConfig.PROFILE_EXIT_DELETED);
      if (!chain.external() && !exit.isEmpty() && !nodes.isEmpty()) {
        try { exit = residentialExitId(raw(id), nodes, exit); }
        catch (IOException | RuntimeException unreadable) {
          // The stored identity remains usable when the subscription is repaired.
        }
      }
      prefs.edit()
          .putBoolean(prefix + "enabled", chain.enabled)
          .putString(prefix + "entry", chain.entry)
          .putString(prefix + "exit", exit)
          .putString(prefix + "exitProfileId", chain.exitProfileId)
          .putString(prefix + "exitProxyName", chain.exitProxyName)
          .putString(prefix + "scope", chain.scope)
          .putBoolean(prefix + "optimizeMux", chain.optimizeMux)
          .putBoolean(prefix + "failover", chain.failover)
          .putString(prefix + "aiPresets", chain.aiPresets)
          .putString(prefix + "customDomains", chain.customDomains)
          .putBoolean(prefix + "strictNoFallback", chain.strictNoFallback)
          .apply();
    }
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
    synchronized (prefs) {
      if (existing != null) {
        SharedPreferences.Editor identities = prefs.edit();
        preserveResidentialSelections(id, identities);
        identities.apply();
      }
      write(new File(f, "import.yaml"), text);
      SharedPreferences.Editor edit = prefs.edit();
      if (existing == null) edit.putString("active", id);
      if (existing != null) updateSources(prefs.getAll(), edit, id, text);
      edit.putLong("profileRevision", prefs.getLong("profileRevision", 0) + 1)
          .putString("name." + id, title).putString("url." + id, url).apply();
    }
    if (existing != null) notifySourceChanged(id);
    return id;
  }

  static void updateSources(Map<String, ?> settings, SharedPreferences.Editor edit, String id, String text) {
    Set<String> present = new HashSet<>();
    if (text != null) {
      for (ProfileConfig.ProfileExit exit : ProfileConfig.profileExits(id, "", text)) present.add(exit.name);
    }
    for (Map.Entry<String, ?> e : settings.entrySet()) {
      if (!id.equals(e.getValue())) continue;
      String key = e.getKey();
      if (key.startsWith("chain.") && key.endsWith(".exitProfileId")) {
        String prefix = key.substring(0, key.length() - "exitProfileId".length());
        if (!present.contains(settings.get(prefix + "exitProxyName")) &&
            !chainFlag(settings, prefix + "strictNoFallback", false)) edit.putBoolean(prefix + "enabled", false);
      } else if (key.startsWith("geminiSource.")) {
        String target = "gemini." + key.substring("geminiSource.".length());
        if (!present.contains(settings.get(target))) edit.remove(key).remove(target);
      }
    }
  }

  private static void notifySourceChanged(String id) {
    java.util.function.Consumer<String> changed = RouteService.onProfileChanged;
    if (changed != null) changed.accept(id);
  }

  private void preserveResidentialSelections(String id, SharedPreferences.Editor edit) {
    ProfileConfig.ChainConfig chain = chainConfig(id);
    if (chain.exit.isEmpty() || chain.exit.startsWith(ProfileConfig.MISSING_RESIDENTIAL)) return;
    List<ResidentialProxy.Node> residential = residentialNodes();
    try {
      String previous = raw(id);
      if (!chain.external() && !residential.isEmpty()) {
        String identity = residentialExitId(previous, residential, chain.exit);
        if (!identity.equals(chain.exit)) edit.putString("chain." + id + ".exit", identity);
      }
      if (!chain.enabled || !"select".equals(chain.scope)) return;
      Map<String, String> selections = selections(id);
      if (selections.values().stream().noneMatch(value -> value.startsWith("链式落地") || value.startsWith("链式容灾")))
        return;
      String oldTarget = prefs.getString("chainSelectionTarget." + id, "");
      if (oldTarget.isEmpty()) oldTarget = ProfileConfig.selectChainTarget(
          previous, residential, chain, prefs.getString("primary." + id, ""));
      for (Map.Entry<String, String> selection : selections.entrySet())
        if (oldTarget.equals(selection.getValue()))
          edit.putString("node." + id + "." + selection.getKey(), RouteService.CHAIN_SELECTION);
    } catch (IOException | RuntimeException unreadable) {
      // A valid replacement can still repair an unreadable subscription.
    }
  }

  void deleteProfile(String id) throws IOException {
    synchronized (prefs) {
      removeProfile(id);
    }
    notifySourceChanged(id);
  }

  private void removeProfile(String id) throws IOException {
    File directory = dir(id);
    AtomicFile source = new AtomicFile(new File(directory, "import.yaml"));
    source.delete();
    if (source.getBaseFile().exists()) throw new IOException("无法删除配置文件。");
    // Leave any unrelated files in the directory alone.
    directory.delete();
    SharedPreferences.Editor edit = prefs.edit();
    updateSources(prefs.getAll(), edit, id, null);
    purgeStoppedConfigs(new File(context.getFilesDir(), "clash"), RouteService.currentRuntimeConfig);
    edit.putLong("profileRevision", prefs.getLong("profileRevision", 0) + 1);
    for (String key : Arrays.asList("name.", "url.", "mode.", "gemini.", "geminiSource.", "dnsTarget.", "quota.",
        "quotaTime.", "primary.", "test.node.", "chainSelectionTarget.")) edit.remove(key + id);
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

  private static volatile List<App> cachedApps;
  private static volatile long cachedAppsAtMs;
  private static final long APPS_CACHE_TTL_MS = 60_000L;

  static void invalidateAppsCache() {
    cachedApps = null;
    cachedAppsAtMs = 0L;
  }

  List<App> apps() {
    List<App> snap = cachedApps;
    long now = android.os.SystemClock.elapsedRealtime();
    if (snap != null && now - cachedAppsAtMs < APPS_CACHE_TTL_MS) return snap;
    PackageManager pm = context.getPackageManager();
    List<ApplicationInfo> installed = pm.getInstalledApplications(0);
    Map<Integer, String> first = new HashMap<>();
    for (ApplicationInfo a : installed) {
      String prev = first.get(a.uid);
      if (prev == null || a.packageName.compareTo(prev) < 0) first.put(a.uid, a.packageName);
    }
    List<App> apps = new ArrayList<>(installed.size());
    for (ApplicationInfo a : installed)
      apps.add(new App(a.loadLabel(pm).toString(), a.packageName, first.get(a.uid), a.uid));
    apps.sort(Comparator.comparing(a -> a.label, String.CASE_INSENSITIVE_ORDER));
    List<App> immutable = Collections.unmodifiableList(apps);
    cachedApps = immutable;
    cachedAppsAtMs = now;
    return immutable;
  }
}
