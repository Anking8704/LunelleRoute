package app.lunelle.route;

import java.io.StringReader;
import java.io.StringWriter;
import java.net.IDN;
import java.util.*;
import org.yaml.snakeyaml.*;
import org.yaml.snakeyaml.constructor.SafeConstructor;
import org.yaml.snakeyaml.nodes.*;
import org.yaml.snakeyaml.representer.Representer;
import org.yaml.snakeyaml.resolver.Resolver;

/** Builds a private runtime copy. The imported YAML is never overwritten by local settings. */
final class ProfileConfig {
  static final String DEFAULT_DNS =
      "nameserver:\n"
          + "  - https://dns.alidns.com/dns-query\n"
          + "  - https://doh.pub/dns-query\n"
          + "default-nameserver:\n"
          + "  - 223.5.5.5\n"
          + "  - 119.29.29.29\n"
          + "enhanced-mode: fake-ip\n";

  // Public-only exclusions for Privacy DoH mode: never include LAN/local names (*.lan/*.local/WORKGROUP)
  // so internal device hostnames are never forwarded to public DoH resolvers.
  private static final List<String> ANDROID_PRIVATE_FAKE_IP_FILTER =
      Collections.unmodifiableList(Arrays.asList(
          "+.stun.*.*", "+.stun.*.*.*", "+.stun.*.*.*.*", "+.stun.*.*.*.*.*",
          "time.*.com", "time.*.gov", "time.*.edu.cn", "time.*.apple.com",
          "ntp.*.com", "+.ntp.org.cn", "*.msftncsi.com", "*.msftconnecttest.com",
          "connect.rom.miui.com", "conn1.oppomobile.com", "wifi.vivo.com.cn",
          "connectivitycheck.platform.hicloud.com"));

  private static final List<String> ANDROID_DEFAULT_FAKE_IP_FILTER =
      Collections.unmodifiableList(Arrays.asList(
          "*.lan", "*.local", "+.localdomain", "WORKGROUP",
          "+.stun.*.*", "+.stun.*.*.*", "+.stun.*.*.*.*", "+.stun.*.*.*.*.*",
          "time.*.com", "time.*.gov", "time.*.edu.cn", "time.*.apple.com",
          "ntp.*.com", "+.ntp.org.cn", "*.msftncsi.com", "*.msftconnecttest.com",
          "connect.rom.miui.com", "conn1.oppomobile.com", "wifi.vivo.com.cn",
          "connectivitycheck.platform.hicloud.com"));

  private static LoaderOptions loaderOptions() {
    LoaderOptions opts = new LoaderOptions();
    opts.setAllowDuplicateKeys(false);
    opts.setCodePointLimit(8 * 1024 * 1024);
    return opts;
  }

  private static Yaml reader(DumperOptions output) {
    return reader(output, false);
  }

  private static Yaml reader(DumperOptions output, boolean lexical) {
    LoaderOptions loader = loaderOptions();
    Resolver resolver =
        new Resolver() {
          @Override
          public Tag resolve(NodeId kind, String value, boolean implicit) {
            Tag tag = super.resolve(kind, value, implicit);
            if (lexical && kind == NodeId.scalar && !Tag.MERGE.equals(tag)) return Tag.STR;
            if (Tag.BOOL.equals(tag)
                && !"true".equalsIgnoreCase(value)
                && !"false".equalsIgnoreCase(value)) return Tag.STR;
            if ((Tag.INT.equals(tag) || Tag.FLOAT.equals(tag)) && value.indexOf(':') >= 0)
              return Tag.STR;
            return tag;
          }
        };
    return new Yaml(new SafeConstructor(loader), new Representer(output), output, loader, resolver);
  }

  static Map<String, Object> lexicalMapping(String text) {
    if (text == null || text.length() > 8 * 1024 * 1024) throw new IllegalArgumentException("配置超过 8 MiB。");
    return dict(reader(new DumperOptions(), true).load(text));
  }

  private static final class DirectConstructor extends SafeConstructor {
    DirectConstructor(LoaderOptions loader) {
      super(loader);
    }

    Object constructRoot(Node node) {
      return constructDocument(node);
    }
  }

  private static final class ParsedProfile {
    final MappingNode root;
    final Map<String, Object> conf;

    ParsedProfile(MappingNode root, Map<String, Object> conf) {
      this.root = root;
      this.conf = conf;
    }
  }

  private static ParsedProfile parseProfileOnce(String raw) {
    // SafeConstructor flattens merge keys (<<) in-place on the AST; reuse the composed root
    // only on the common anchor/merge-free path so &anchors/*aliases survive emitRuntime verbatim.
    boolean hasAnchorsOrMerge = raw.indexOf('&') >= 0 || raw.indexOf("<<") >= 0;
    LoaderOptions loader = loaderOptions();
    DumperOptions opts = new DumperOptions();
    Node node;
    Object value;
    try {
      node = reader(opts, false).compose(new StringReader(raw));
      if (!(node instanceof MappingNode)) throw new IllegalArgumentException("需要 YAML 键值配置。");
      value = new DirectConstructor(loader).constructRoot(node);
    } catch (org.yaml.snakeyaml.error.YAMLException malformed) {
      throw new IllegalArgumentException("YAML 格式无效，请检查缩进和引号。");
    }
    if (!(value instanceof Map)) throw new IllegalArgumentException("需要 YAML 键值配置。");
    Map<String, Object> m = dict(value);
    if (list(m.get("proxies")).isEmpty() && dict(m.get("proxy-providers")).isEmpty())
      throw new IllegalArgumentException(
          "请选择含 proxies 或 proxy-providers 的 Clash / Mihomo YAML 配置。");
    if (list(m.get("rules")).isEmpty()) supplyDefaultRoute(m);
    return new ParsedProfile(hasAnchorsOrMerge ? null : (MappingNode) node, m);
  }

  static Map<String, Object> mapping(String text) {
    Object value;
    try { value = reader(new DumperOptions()).load(text); }
    catch (org.yaml.snakeyaml.error.YAMLException malformed) {
      throw new IllegalArgumentException("YAML 格式无效，请检查缩进和引号。");
    }
    if (!(value instanceof Map)) throw new IllegalArgumentException("需要 YAML 键值配置。");
    return dict(value);
  }

  static Map<String, Object> dict(Object v) {
    Map<String, Object> result = new LinkedHashMap<>();
    if (v instanceof Map)
      for (Map.Entry<?, ?> e : ((Map<?, ?>) v).entrySet()) {
        if (!(e.getKey() instanceof String)) throw new IllegalArgumentException("YAML 键名必须为文字。");
        result.put((String) e.getKey(), e.getValue());
      }
    return result;
  }

  static List<?> list(Object v) {
    return v instanceof List ? (List<?>) v : Collections.emptyList();
  }

  static Map<String, Object> profile(String raw) {
    Map<String, Object> m = mapping(raw);
    if (list(m.get("proxies")).isEmpty() && dict(m.get("proxy-providers")).isEmpty())
      throw new IllegalArgumentException(
          "请选择含 proxies 或 proxy-providers 的 Clash / Mihomo YAML 配置。");
    if (list(m.get("rules")).isEmpty()) supplyDefaultRoute(m);
    return m;
  }

  /**
   * Node lists are valid subscriptions. Give them an explicit match instead of Mihomo's implicit
   * DIRECT.
   */
  private static void supplyDefaultRoute(Map<String, Object> config) {
    List<Object> groups = new ArrayList<>(list(config.get("proxy-groups")));
    List<String> visible = new ArrayList<>();
    for (Object entry : groups) {
      Map<String, Object> group = dict(entry);
      Object name = group.get("name");
      if (name instanceof String
          && !((String) name).isEmpty()
          && !((String) name).contains(",")
          && !Boolean.TRUE.equals(group.get("hidden"))
          && !"GLOBAL".equals(name)) {
        visible.add((String) name);
      }
    }
    if (visible.size() == 1) {
      config.put("rules", Collections.singletonList("MATCH," + visible.get(0)));
      return;
    }
    List<String> nodes = new ArrayList<>();
    for (Object item : list(config.get("proxies"))) {
      Map<String, Object> p = dict(item);
      Object name = p.get("name");
      if (name instanceof String
          && !Arrays.asList("direct", "reject", "pass", "dns").contains(p.get("type")))
        nodes.add((String) name);
    }
    List<String> providers = new ArrayList<>(dict(config.get("proxy-providers")).keySet());
    if (nodes.isEmpty() && providers.isEmpty()) return;
    Set<String> taken = new HashSet<>(targets(config));
    String name = "代理节点";
    for (int suffix = 2; taken.contains(name); suffix++) name = "代理节点 " + suffix;
    Map<String, Object> selector = new LinkedHashMap<>();
    selector.put("name", name);
    selector.put("type", "select");
    if (!nodes.isEmpty()) selector.put("proxies", nodes);
    if (!providers.isEmpty()) selector.put("use", providers);
    groups.add(0, selector);
    config.put("proxy-groups", groups);
    config.put("rules", Collections.singletonList("MATCH," + name));
  }

  static String catchAllTarget(Map<String, Object> config) {
    for (Object item : list(config.get("rules"))) {
      if (!(item instanceof String)) continue;
      String[] fields = ((String) item).split(",", -1);
      if (fields.length == 2
          && ("MATCH".equalsIgnoreCase(fields[0].trim())
              || "FINAL".equalsIgnoreCase(fields[0].trim()))) return fields[1].trim();
    }
    return "";
  }

  static List<String> targets(Map<String, Object> m) {
    Set<String> out = new LinkedHashSet<>(Arrays.asList("DIRECT", "REJECT"));
    for (String key : new String[] {"proxy-groups", "proxies"})
      for (Object item : list(m.get(key))) {
        Object name = dict(item).get("name");
        if (name instanceof String && !((String) name).contains(",")) out.add((String) name);
      }
    return new ArrayList<>(out);
  }

  static Map<String, Object> dns(String raw) {
    Map<String, Object> m = mapping(raw);
    if (m.size() == 1 && m.get("dns") instanceof Map) m = dict(m.get("dns"));
    if (list(m.get("nameserver")).isEmpty())
      throw new IllegalArgumentException("DNS 覆写需要至少一个 nameserver。");
    return m;
  }

  static String render(
      String raw, boolean ipv6, boolean override, String customDns, Map<String, String> apps) {
    return render(raw, ipv6, override, customDns, apps, "", Collections.emptySet());
  }

  static final String GOOGLE = "com.google.android.googlequicksearchbox",
      GEMINI = "com.google.android.apps.bard";
  private static final List<String> GEMINI_DOMAINS = Arrays.asList(
      "gemini.google.com", "bard.google.com", "generativelanguage.googleapis.com",
      "alkalimakersuite-pa.clients6.google.com", "proactivebackend-pa.googleapis.com",
      "robinfrontend-pa.googleapis.com", "assistant-s3-pa.googleapis.com", "geller-pa.googleapis.com",
      "aistudio.google.com", "makersuite.google.com", "ai.google.dev", "deepmind.google", "deepmind.com");
  private static final List<String> CHATGPT_DOMAINS = Arrays.asList("chatgpt.com", "chat.openai.com",
      "api.openai.com", "auth0.openai.com", "oaistatic.com", "oaiusercontent.com");
  private static final List<String> CLAUDE_DOMAINS = Arrays.asList("claude.ai", "api.anthropic.com", "anthropic.com");
  private static final String REJECT_QUIC = "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT";
  private static final String REJECT_UDP = "NETWORK,UDP,REJECT";
  private static final Set<String> STUN_BLOCK_SET =
      Collections.unmodifiableSet(new HashSet<>(ResidentialProxy.STUN_BLOCK_RULES));
  static final String MISSING_RESIDENTIAL = "__MISSING_RESIDENTIAL__:";
  static final String RESIDENTIAL_DELETED =
      "严格防串 IP 链路的住宅落地已被删除，为防止串回机房 IP 已阻断连接；请重选住宅落地或关闭防串 IP 严格模式。";

  static final String PROFILE_EXIT_DELETED =
      "跨配置落地已失效，来源配置或节点已删除、改名或依赖其他前置代理。请重选落地。";

  // Catalog rows have no transport. Only a connection/validation lookup retains the selected
  // mapping and its original SnakeYAML node, never the source's groups, rules or listeners.
  static final class ProfileExit {
    final String profileId, profileName, name, type;
    final boolean residential;
    final Map<String, Object> proxy;
    final Node source;

    ProfileExit(String id, String profileName, String name, String type, Map<String, Object> proxy, Node source) {
      this.profileId = id;
      this.profileName = profileName;
      this.name = name;
      this.type = type;
      this.residential = ChainAdvisor.isResidential(name, type);
      this.proxy = proxy;
      this.source = source;
    }

    boolean matches(String id, String nodeName) {
      return profileId.equals(id) && name.equals(nodeName);
    }

    boolean extractable() { return ResidentialProxy.PROTOCOLS.contains(type); }
  }

  static List<ProfileExit> profileExits(String id, String title, String raw) {
    return scanExits(id, title, raw, null);
  }

  static ProfileExit resolveProfileExit(String id, String name, String raw) {
    if (id.isEmpty() || name.isEmpty()) return null;
    List<ProfileExit> found = scanExits(id, "", raw, name);
    return found.size() == 1 ? found.get(0) : null;
  }

  // Inline payloads without overrides have self-contained names and transports.
  // Never resolve a remote provider or silently discard a provider's dialer/rename.
  private static Map<String, List<?>> staticProxyLists(Map<String, Object> config) {
    Map<String, List<?>> groups = new LinkedHashMap<>();
    groups.put(null, list(config.get("proxies")));
    for (Map.Entry<String, Object> entry : dict(config.get("proxy-providers")).entrySet()) {
      Map<String, Object> provider = dict(entry.getValue());
      if ("inline".equals(provider.get("type")) && provider.get("override") == null)
        groups.put(entry.getKey(), list(provider.get("payload")));
    }
    return groups;
  }

  static List<Object> staticProfileProxies(Map<String, Object> config) {
    List<Object> proxies = new ArrayList<>();
    for (List<?> group : staticProxyLists(config).values()) proxies.addAll(group);
    return proxies;
  }

  private static Node transportSource(String raw, Map<String, Object> config, int index) {
    Node doc = reader(new DumperOptions()).compose(new StringReader(raw));
    for (Map.Entry<String, List<?>> group : staticProxyLists(config).entrySet()) {
      if (index < group.getValue().size()) {
        Node parent = doc;
        if (group.getKey() != null) {
          Node providers = originalValue(doc, "proxy-providers", Collections.newSetFromMap(new IdentityHashMap<>()));
          parent = originalValue(providers, group.getKey(), Collections.newSetFromMap(new IdentityHashMap<>()));
        }
        Node seq = originalValue(parent, group.getKey() == null ? "proxies" : "payload",
            Collections.newSetFromMap(new IdentityHashMap<>()));
        return ((SequenceNode) seq).getValue().get(index);
      }
      index -= group.getValue().size();
    }
    throw new IllegalArgumentException(PROFILE_EXIT_DELETED);
  }

  private static List<ProfileExit> scanExits(String id, String title, String raw, String wanted) {
    try {
      Map<String, Object> config = lexicalMapping(raw);
      List<?> proxies = staticProfileProxies(config);
      Set<String> names = new HashSet<>(BUILTIN_POLICIES), duplicates = new HashSet<>();
      names.add("GLOBAL");
      addNames(names, list(config.get("proxy-groups")));
      for (Object item : proxies) {
        Object name = dict(item).get("name");
        if (name instanceof String && !names.add((String) name)) duplicates.add((String) name);
      }
      List<ProfileExit> result = new ArrayList<>();
      for (int i = 0; i < proxies.size(); i++) {
        Map<String, Object> p = dict(proxies.get(i));
        if (!(p.get("name") instanceof String) || !(p.get("type") instanceof String)) continue;
        String name = (String) p.get("name"), type = (String) p.get("type");
        if (wanted != null && !wanted.equals(name)) continue;
        if (name.trim().isEmpty() || name.matches("(?s).*\\p{Cntrl}.*") || duplicates.contains(name)
            || ChainAdvisor.isInformation(name) || (!CHAIN_PROXY_TYPES.contains(type) && !"https".equals(type))) continue;
        if (!Arrays.asList("wireguard", "tailscale", "zerotier", "easytier", "openvpn").contains(type)) {
          if (!(p.get("server") instanceof String) || ((String) p.get("server")).trim().isEmpty()) continue;
          String port = String.valueOf(p.get("port"));
          if (!p.containsKey("ports") && (!port.matches("[0-9]{1,5}") || Integer.parseInt(port) < 1
              || Integer.parseInt(port) > 65535)) continue;
        }
        Object dialer = p.remove("dialer-proxy");
        if (dialer != null && !"".equals(dialer) && !"DIRECT".equals(dialer)) continue;
        Node source = null;
        if (wanted != null) {
          source = transportSource(raw, config, i);
          if ("https".equals(type)) {
            p.put("type", "http");
            p.put("tls", true);
          }
        }
        result.add(new ProfileExit(id, title, name, type, wanted == null ? null : p, source));
      }
      return result;
    } catch (RuntimeException damaged) {
      return Collections.emptyList();
    }
  }

  static final class ChainConfig {
    static final ChainConfig DEFAULT = new ChainConfig(false, "", "", "gemini", true, true, "gemini", "");
    final boolean enabled, optimizeMux, failover, strictNoFallback;
    final String entry, exit, scope, aiPresets, customDomains, exitProfileId, exitProxyName;
    final ProfileExit selectedExit, geminiExit;

    ChainConfig(boolean enabled, String entry, String exit, String scope, boolean optimizeMux,
        boolean failover, String aiPresets, String customDomains) {
      this(enabled, entry, exit, scope, optimizeMux, failover, aiPresets, customDomains, false);
    }

    ChainConfig(boolean enabled, String entry, String exit, String scope, boolean optimizeMux,
        boolean failover, String aiPresets, String customDomains, boolean strictNoFallback) {
      this(enabled, entry, exit, scope, optimizeMux, failover, aiPresets, customDomains, strictNoFallback,
          "", "", null, null);
    }

    private ChainConfig(boolean enabled, String entry, String exit, String scope, boolean optimizeMux,
        boolean failover, String aiPresets, String customDomains, boolean strictNoFallback,
        String profileId, String proxyName, ProfileExit selectedExit, ProfileExit geminiExit) {
      this.exitProfileId = profileId;
      this.exitProxyName = proxyName;
      this.selectedExit = selectedExit;
      this.geminiExit = geminiExit;
      this.enabled = enabled;
      this.entry = entry;
      this.exit = exit;
      this.scope = scope;
      this.optimizeMux = optimizeMux;
      this.failover = failover;
      this.aiPresets = aiPresets;
      this.customDomains = customDomains;
      this.strictNoFallback = strictNoFallback;
    }

    ChainConfig withProfileExit(String profileId, String name) {
      return new ChainConfig(enabled, entry, profileId.isEmpty() ? exit : name, scope, optimizeMux, failover,
          aiPresets, customDomains, strictNoFallback, profileId, name, null, null);
    }

    boolean external() { return !exitProfileId.isEmpty(); }

    boolean missingProfile() {
      return external() && (selectedExit == null || selectedExit.source == null ||
          !selectedExit.matches(exitProfileId, exitProxyName));
    }

    ChainConfig resolve(ProfileExit selected, ProfileExit gemini) {
      boolean valid = !external() || (selected != null && selected.source != null &&
          selected.matches(exitProfileId, exitProxyName));
      return new ChainConfig(enabled && (valid || strictNoFallback), entry, exit, scope, optimizeMux, failover,
          aiPresets, customDomains, strictNoFallback, exitProfileId, exitProxyName, valid ? selected : null, gemini);
    }

    String missingMessage() { return external() ? PROFILE_EXIT_DELETED : RESIDENTIAL_DELETED; }

    Set<String> presets() {
      Set<String> result = new HashSet<>();
      for (String preset : aiPresets.split(",")) result.add(preset.trim().toLowerCase(Locale.ROOT));
      return result;
    }

    Set<String> domains(Set<String> presets) {
      Set<String> hosts = new LinkedHashSet<>();
      if (presets.contains("gemini")) hosts.addAll(GEMINI_DOMAINS);
      if (presets.contains("chatgpt")) hosts.addAll(CHATGPT_DOMAINS);
      if (presets.contains("claude")) hosts.addAll(CLAUDE_DOMAINS);
      if (customDomains != null && !customDomains.trim().isEmpty()) {
        ChainAdvisor.DomainResult parsed = ChainAdvisor.normalizeCustomDomains(customDomains);
        if (!parsed.invalid.isEmpty()) {
          throw new IllegalArgumentException("链式代理自定义域名无效。");
        }
        hosts.addAll(parsed.valid);
      }
      return hosts;
    }
  }

  static final class Rendered {
    final String yaml, globalChainTarget, chainNodeName, selectChainTarget, residentialExitId;
    final Set<String> selectChainGroups, excludedEntries;
    final boolean isResidentialExit;
    final boolean residentialGuard, guardedGlobal;
    final String globalDefaultTarget, globalPreferredTarget;
    final String effectiveMode, catchAllTarget;

    Rendered(String yaml, String globalChainTarget, String chainNodeName,
        String selectChainTarget, Set<String> selectChainGroups, String residentialExitId,
        boolean residentialGuard, boolean guardedGlobal,
        String globalDefaultTarget, String globalPreferredTarget, Set<String> excludedEntries,
        boolean isResidentialExit, String effectiveMode, String catchAllTarget) {
      this.excludedEntries = Collections.unmodifiableSet(new LinkedHashSet<>(excludedEntries));
      this.isResidentialExit = isResidentialExit;
      this.yaml = yaml;
      this.globalChainTarget = globalChainTarget;
      this.chainNodeName = chainNodeName;
      this.selectChainTarget = selectChainTarget;
      this.selectChainGroups = selectChainGroups;
      this.residentialExitId = residentialExitId;
      this.residentialGuard = residentialGuard;
      this.guardedGlobal = guardedGlobal;
      this.globalDefaultTarget = globalDefaultTarget;
      this.globalPreferredTarget = globalPreferredTarget;
      this.effectiveMode = effectiveMode;
      this.catchAllTarget = catchAllTarget;
    }
  }

  static String render(
      String raw,
      boolean ipv6,
      boolean override,
      String customDns,
      Map<String, String> apps,
      String googleTarget,
      Set<String> googleOwners) {
    return render(raw, ipv6, override, customDns, apps, googleTarget, googleOwners, "auto", false);
  }

  static String render(
      String raw,
      boolean ipv6,
      boolean override,
      String customDns,
      Map<String, String> apps,
      String googleTarget,
      Set<String> googleOwners,
      String mode,
      boolean privacy) {
    return render(
        raw, ipv6, override, customDns, apps, googleTarget, googleOwners, mode, privacy, "");
  }

  static String render(
      String raw,
      boolean ipv6,
      boolean override,
      String customDns,
      Map<String, String> apps,
      String googleTarget,
      Set<String> googleOwners,
      String mode,
      boolean privacy,
      String dnsTarget) {
    return render(
        raw,
        ipv6,
        override,
        customDns,
        apps,
        googleTarget,
        googleOwners,
        mode,
        privacy,
        dnsTarget,
        "",
        false);
  }

  static String render(
      String raw,
      boolean ipv6,
      boolean override,
      String customDns,
      Map<String, String> apps,
      String googleTarget,
      Set<String> googleOwners,
      String mode,
      boolean privacy,
      String dnsTarget,
      String nodeEndpoint,
      boolean aliDns) {
    return render(raw, ipv6, override, customDns, apps, googleTarget, googleOwners, mode, privacy,
        dnsTarget, nodeEndpoint, DohBootstrap.ipv4Urls(aliDns ? "ali" : "cf"), "");
  }

  static String render(String raw, boolean ipv6, boolean override, String customDns,
      Map<String, String> apps, String googleTarget, Set<String> googleOwners, String mode,
      boolean privacy, String dnsTarget, String nodeEndpoint, DohBootstrap.Endpoint selected) {
    return render(raw, ipv6, override, customDns, apps, googleTarget, googleOwners, mode, privacy,
        dnsTarget, nodeEndpoint, selected, "");
  }

  static String render(String raw, boolean ipv6, boolean override, String customDns,
      Map<String, String> apps, String googleTarget, Set<String> googleOwners, String mode,
      boolean privacy, String dnsTarget, String nodeEndpoint, DohBootstrap.Endpoint selected,
      String systemEndpoint) {
    return render(raw, ipv6, override, customDns, apps, googleTarget, googleOwners, mode, privacy,
        dnsTarget, nodeEndpoint, selected, systemEndpoint, true);
  }

  static String render(String raw, boolean ipv6, boolean override, String customDns,
      Map<String, String> apps, String googleTarget, Set<String> googleOwners, String mode,
      boolean privacy, String dnsTarget, String nodeEndpoint, DohBootstrap.Endpoint selected,
      String systemEndpoint, boolean blockQuic) {
    return render(raw, ipv6, override, customDns, apps, googleTarget, googleOwners, mode, privacy,
        dnsTarget, nodeEndpoint, selected, systemEndpoint, blockQuic, ChainConfig.DEFAULT, "");
  }

  static String render(String raw, boolean ipv6, boolean override, String customDns,
      Map<String, String> apps, String googleTarget, Set<String> googleOwners, String mode,
      boolean privacy, String dnsTarget, String nodeEndpoint, DohBootstrap.Endpoint selected,
      String systemEndpoint, boolean blockQuic, ChainConfig chain, String primary) {
    return renderProfile(raw, ipv6, override, customDns, apps, googleTarget, googleOwners, mode,
        privacy, dnsTarget, nodeEndpoint, selected, systemEndpoint, blockQuic, chain, primary).yaml;
  }

  static String render(String raw, boolean ipv6, boolean override, String customDns,
      Map<String, String> apps, String googleTarget, Set<String> googleOwners, String mode,
      boolean privacy, String dnsTarget, String nodeEndpoint, DohBootstrap.Endpoint selected,
      String systemEndpoint, boolean blockQuic, ChainConfig chain, String primary,
      List<ResidentialProxy.Node> residentialNodes, boolean residentialGuard) {
    return renderProfile(raw, ipv6, override, customDns, apps, googleTarget, googleOwners, mode,
        privacy, dnsTarget, nodeEndpoint, selected, systemEndpoint, blockQuic, chain, primary,
        true, true, false, residentialNodes, residentialGuard).yaml;
  }

  static Rendered renderProfile(String raw, boolean ipv6, boolean override, String customDns,
      Map<String, String> apps, String googleTarget, Set<String> googleOwners, String mode,
      boolean privacy, String dnsTarget, String nodeEndpoint, DohBootstrap.Endpoint selected,
      String systemEndpoint, boolean blockQuic, ChainConfig chain, String primary) {
    return renderProfile(raw, ipv6, override, customDns, apps, googleTarget, googleOwners, mode,
        privacy, dnsTarget, nodeEndpoint, selected, systemEndpoint, blockQuic, chain, primary, true, true);
  }

  static Rendered renderProfile(String raw, boolean ipv6, boolean override, String customDns,
      Map<String, String> apps, String googleTarget, Set<String> googleOwners, String mode,
      boolean privacy, String dnsTarget, String nodeEndpoint, DohBootstrap.Endpoint selected,
      String systemEndpoint, boolean blockQuic, ChainConfig chain, String primary,
      boolean tcpConcurrent, boolean unifiedDelay) {
    return renderProfile(raw, ipv6, override, customDns, apps, googleTarget, googleOwners, mode,
        privacy, dnsTarget, nodeEndpoint, selected, systemEndpoint, blockQuic, chain, primary,
        tcpConcurrent, unifiedDelay, false);
  }

  static Rendered renderProfile(String raw, boolean ipv6, boolean override, String customDns,
      Map<String, String> apps, String googleTarget, Set<String> googleOwners, String mode,
      boolean privacy, String dnsTarget, String nodeEndpoint, DohBootstrap.Endpoint selected,
      String systemEndpoint, boolean blockQuic, ChainConfig chain, String primary,
      boolean tcpConcurrent, boolean unifiedDelay, boolean liveConnections) {
    return renderProfile(raw, ipv6, override, customDns, apps, googleTarget, googleOwners, mode,
        privacy, dnsTarget, nodeEndpoint, selected, systemEndpoint, blockQuic, chain, primary,
        tcpConcurrent, unifiedDelay, liveConnections, Collections.emptyList(), false);
  }

  static Rendered renderProfile(String raw, boolean ipv6, boolean override, String customDns,
      Map<String, String> apps, String googleTarget, Set<String> googleOwners, String mode,
      boolean privacy, String dnsTarget, String nodeEndpoint, DohBootstrap.Endpoint selected,
      String systemEndpoint, boolean blockQuic, ChainConfig chain, String primary,
      boolean tcpConcurrent, boolean unifiedDelay, boolean liveConnections,
      List<ResidentialProxy.Node> residentialNodes, boolean residentialGuard) {
    return renderProfile(raw, ipv6, override, customDns, apps, googleTarget, googleOwners, mode,
        privacy, dnsTarget, nodeEndpoint, selected, systemEndpoint, blockQuic, chain, primary,
        tcpConcurrent, unifiedDelay, liveConnections, residentialNodes, residentialGuard, null);
  }

  static Rendered renderProfile(String raw, boolean ipv6, boolean override, String customDns,
      Map<String, String> apps, String googleTarget, Set<String> googleOwners, String mode,
      boolean privacy, String dnsTarget, String nodeEndpoint, DohBootstrap.Endpoint selected,
      String systemEndpoint, boolean blockQuic, ChainConfig chain, String primary,
      boolean tcpConcurrent, boolean unifiedDelay, boolean liveConnections,
      List<ResidentialProxy.Node> residentialNodes, boolean residentialGuard, BenchRoute bench) {
    if (privacy && selected == null) throw new IllegalArgumentException("隐私 DNS 尚未就绪");
    return renderProfile(raw, ipv6, override, customDns, apps, googleTarget, googleOwners, mode, privacy,
        dnsTarget, nodeEndpoint, selected == null ? Collections.emptyList()
            : DohBootstrap.runtimeUrls(selected), systemEndpoint, blockQuic, chain, primary,
        tcpConcurrent, unifiedDelay, liveConnections, residentialNodes, residentialGuard, bench);
  }

  private static String render(String raw, boolean ipv6, boolean override, String customDns,
      Map<String, String> apps, String googleTarget, Set<String> googleOwners, String mode,
      boolean privacy, String dnsTarget, String nodeEndpoint, List<String> encryptedEndpoints,
      String systemEndpoint) {
    return renderProfile(raw, ipv6, override, customDns, apps, googleTarget, googleOwners, mode, privacy,
        dnsTarget, nodeEndpoint, encryptedEndpoints, systemEndpoint, true, ChainConfig.DEFAULT, "",
        true, true, false, Collections.emptyList(), false, null).yaml;
  }

  private static Rendered renderProfile(String raw, boolean ipv6, boolean override, String customDns,
      Map<String, String> apps, String googleTarget, Set<String> googleOwners, String mode,
      boolean privacy, String dnsTarget, String nodeEndpoint, List<String> encryptedEndpoints,
      String systemEndpoint, boolean blockQuic, ChainConfig chain, String primary,
      boolean tcpConcurrent, boolean unifiedDelay, boolean liveConnections,
      List<ResidentialProxy.Node> residentialNodes, boolean residentialGuard, BenchRoute bench) {
    if (!Arrays.asList("auto", "global", "rule", "direct").contains(mode))
      throw new IllegalArgumentException("未知代理模式");
    boolean useRules = mode.equals("auto") || mode.equals("rule");
    ParsedProfile parsed = parseProfileOnce(raw);
    Map<String, Object> conf = parsed.conf;
    Map<String, String> residentialNames = new LinkedHashMap<>();
    List<Map<String, Object>> residentialProxies = buildResidentialProxies(conf, residentialNodes, residentialNames);
    if (strictResidentialMissing(chain)) throw new IllegalArgumentException(chain.missingMessage());
    boolean external = chain.enabled && chain.external() && !chain.missingProfile();
    Set<String> excluded = new LinkedHashSet<>(residentialNames.values());
    ProfileExit direct = useRules ? chain.geminiExit : null;
    if (direct != null) {
      if (direct.source == null || !direct.name.equals(googleTarget))
        throw new IllegalArgumentException("Gemini 跨配置出口已失效，请重新选择。");
      Set<String> taken = reservedNames(conf);
      taken.addAll(excluded);
      googleTarget = chainName("跨配置落地", taken);
      excluded.add(googleTarget);
      Map<String, Object> node = new LinkedHashMap<>(direct.proxy);
      node.put("name", googleTarget);
      residentialProxies = new ArrayList<>(residentialProxies);
      residentialProxies.add(node);
    }
    appendResidentialProxies(conf, residentialProxies);
    excludeResidentialFromAutomaticGroups(conf, excluded);
    conf.put("tcp-concurrent", tcpConcurrent);
    conf.put("unified-delay", unifiedDelay);
    // Only elevate log-level to info when the user explicitly opted into live connection tracking
    // or the Google routing preset; default to warning so normal connections never spam Android logcat.
    boolean infoLogs = liveConnections || (useRules && !googleTarget.isEmpty());
    // Native connection and dial errors can contain the residential endpoint or its display name.
    conf.put("log-level", !external && residentialProxies.isEmpty() ? (infoLogs ? "info" : "warning") : "silent");
    if (privacy
        && !dnsTarget.isEmpty()
        && (!targets(conf).contains(dnsTarget) || !dnsTargetAllowed(dnsTarget)))
      throw new IllegalArgumentException("隐私 DNS 出口已失效，请在网络设置中重新选择。");
    boolean missingResidential = chain.external() ? chain.missingProfile() : chain.exit.startsWith(MISSING_RESIDENTIAL);
    ChainRoute chainRoute = chain.enabled && !missingResidential
        ? addChain(conf, chain, residentialNames.getOrDefault(chain.exit, chain.exit), primary, excluded) : null;
    boolean chainAll = useRules && chainRoute != null && "all".equals(chain.scope);
    Set<String> local = chainAll ? localPolicies(conf) : Collections.emptySet();
    boolean chainAi = useRules && chainRoute != null && "gemini".equals(chain.scope);
    Set<String> chainHosts = chainAi ? chain.domains(chain.presets()) : Collections.emptySet();
    boolean strictAi = chainAi && chain.strictNoFallback;
    boolean noFallback = chainRoute != null && (chain.strictNoFallback || !chain.failover);
    boolean rejectChainUdp = noFallback && !chainRoute.supportsUdp;
    Map<String, String> effective = useRules ? new TreeMap<>(apps) : new TreeMap<>();
    if (useRules && !googleTarget.isEmpty() && !targets(conf).contains(googleTarget))
      throw new IllegalArgumentException("Gemini 出口已失效");
    Map<String, Object> resolver =
        privacy ? privateDns(dnsTarget, encryptedEndpoints) : override ? dns(customDns) : dict(conf.get("dns"));
    if (override || privacy) {
      resolver.put("enable", true);
      Map<String, Object> ext = dict(conf.get("clash-for-android"));
      ext.put("append-system-dns", false);
      conf.put("clash-for-android", ext);
    }
    boolean platform = !privacy && !systemEndpoint.isEmpty();
    boolean defaultWeb = !Boolean.TRUE.equals(resolver.get("enable")) || list(resolver.get("nameserver")).isEmpty();
    boolean useNode = !privacy && !nodeEndpoint.isEmpty()
        && (!override || list(resolver.get("proxy-server-nameserver")).isEmpty());
    boolean residentialBootstrap = !privacy && (external || residentialProxies.stream().anyMatch(proxy -> {
      Object server = proxy.get("server");
      return server instanceof String && ((String) server).indexOf(':') < 0 && !((String) server).matches("[0-9.]+");
    }));
    if (platform || useNode || residentialBootstrap) {
      if (!Boolean.TRUE.equals(resolver.get("enable"))) {
        // CMFA replaces the entire DNS section when enable is false. Materialize its Android
        // defaults first so the node resolver and IPv6 setting survive native config loading.
        resolver = new LinkedHashMap<>();
        resolver.put("enable", true);
        resolver.put("enhanced-mode", "fake-ip");
        resolver.put("fake-ip-range", "28.0.0.0/8");
        List<String> filter = new ArrayList<>(ANDROID_DEFAULT_FAKE_IP_FILTER);
        filter.addAll(Arrays.asList("lens.l.google.com", "*.n.n.srv.nintendo.net",
            "+.stun.playstation.net", "xbox.*.*.microsoft.com", "*.*.xboxlive.com",
            "*.mcdn.bilivideo.cn"));
        resolver.put("fake-ip-filter", filter);
        resolver.put(
            "nameserver", Arrays.asList("223.5.5.5", "119.29.29.29", "8.8.4.4", "1.0.0.1"));
        Map<String, Object> ext = dict(conf.get("clash-for-android"));
        ext.put("append-system-dns", true);
        conf.put("clash-for-android", ext);
      }
      if (useNode) {
        resolver.put("proxy-server-nameserver", Collections.singletonList(nodeEndpoint));
        if (!override) resolver.remove("proxy-server-nameserver-policy");
      }
    }
    if (platform) {
      Map<String, Object> ext = dict(conf.get("clash-for-android"));
      List<Object> website = new ArrayList<>(list(resolver.get("nameserver")));
      if (defaultWeb) website.clear();
      if (website.isEmpty() || Boolean.TRUE.equals(ext.get("append-system-dns"))) {
        if (!website.contains(systemEndpoint)) website.add(systemEndpoint);
      }
      resolver.put("nameserver", website);
      resolver.put("default-nameserver", Collections.singletonList(systemEndpoint));
      for (String key : Arrays.asList("nameserver", "fallback", "proxy-server-nameserver",
          "direct-nameserver", "nameserver-policy", "proxy-server-nameserver-policy"))
        if (resolver.containsKey(key)) resolver.put(key, bindSystem(resolver.get(key), systemEndpoint));
      ext.put("append-system-dns", false);
      conf.put("clash-for-android", ext);
    }
    if (residentialBootstrap) protectResidentialDns(resolver, systemEndpoint);
    if (!ipv6) {
      conf.put("ipv6", false);
      resolver.put("ipv6", false);
    } else {
      conf.put("ipv6", true);
      if (!resolver.containsKey("ipv6")) resolver.put("ipv6", true);
    }
    resolver.remove("listen");
    if ("fake-ip".equals(resolver.get("enhanced-mode"))
        && !resolver.containsKey("fake-ip-filter")
        && !resolver.containsKey("fake-ip-filter-mode")) {
      resolver.put("fake-ip-filter", new ArrayList<>(privacy
          ? ANDROID_PRIVATE_FAKE_IP_FILTER : ANDROID_DEFAULT_FAKE_IP_FILTER));
    }
    conf.put("dns", resolver);
    conf.put("allow-lan", false);
    for (String port :
        Arrays.asList("port", "socks-port", "mixed-port", "redir-port", "tproxy-port"))
      conf.put(port, 0);
    for (String key :
        Arrays.asList(
            "listeners",
            "external-controller",
            "external-controller-tls",
            "external-controller-unix",
            "external-controller-pipe",
            "external-ui",
            "external-ui-url",
            "external-doh-server",
            "tunnels",
            "ss-config",
            "vmess-config")) conf.remove(key);
    boolean appRouting = useRules && (!effective.isEmpty() || !googleTarget.isEmpty());
    boolean overrideRules = appRouting || !chainHosts.isEmpty() || chainAll;
    boolean ruleMode = overrideRules || mode.equals("rule") || (mode.equals("auto")
        && "rule".equalsIgnoreCase(String.valueOf(conf.getOrDefault("mode", "rule"))));
    List<Object> original = normalizeTerminals(list(conf.get("rules")));
    conf.put("rules", original);
    List<Object> appDenies = new ArrayList<>();
    if (overrideRules || (ruleMode && blockQuic)) {
      List<String> choices = targets(conf);
      List<Object> rules = new ArrayList<>();
      List<Object> forwardingApps = new ArrayList<>();
      for (Map.Entry<String, String> e : effective.entrySet()) {
        String target = e.getValue();
        boolean deny = isReject(target);
        if (!deny && !choices.contains(target))
          throw new IllegalArgumentException(
              "应用 " + e.getKey() + " 的分流目标已失效：" + target + "。请重新选择。");
        if (!e.getKey().matches("[A-Za-z0-9_.:-]+")) throw new IllegalArgumentException("应用标识无效。");
        if (chainAll && chain.strictNoFallback && !isLocalAppTarget(target))
          target = chainRoute.target;
        String rule = "PROCESS-NAME," + e.getKey() + "," + target;
        if (deny && (strictAi || (chainAll && chain.strictNoFallback))) appDenies.add(rule);
        else if (strictAi) forwardingApps.add(rule);
        else rules.add(rule);
      }
      List<Object> remaining = new ArrayList<>();
      boolean hasQuicReject = false;
      if (googleTarget.isEmpty() && chainHosts.isEmpty() && !chainAll) remaining.addAll(original);
      else {
        // A deny after MATCH/FINAL is unreachable. Hoisting it would introduce a new block.
        boolean reachable = true;
        for (Object item : original) {
          String[] fields = String.valueOf(item).split(",", -1);
          String type = fields[0].trim().toUpperCase(Locale.ROOT);
          if (type.equals("MATCH")) reachable = false;
          if (reachable && subscriptionReject(type, fields)) {
            rules.add(item);
            if (REJECT_QUIC.equals(item)) hasQuicReject = true;
          } else remaining.add(item);
        }
      }
      if (blockQuic && !hasQuicReject) rules.add(REJECT_QUIC);
      if (chainAi) addChainDomains(rules, chainHosts, chainRoute.target, rejectChainUdp);
      rules.addAll(forwardingApps);
      if (!googleTarget.isEmpty()) {
        String geminiPolicy = chainAll && !local.contains(googleTarget) ? chainRoute.target : googleTarget;
        String appPolicy = chainAll && chain.strictNoFallback && !isLocalAppTarget(googleTarget)
            ? chainRoute.target : geminiPolicy;
        Set<String> packages = new TreeSet<>(googleOwners);
        packages.add(GOOGLE);
        packages.add(GEMINI);
        for (String pkg : packages)
          if (!effective.containsKey(pkg)) rules.add("PROCESS-NAME," + pkg + "," + appPolicy);
        for (String host : GEMINI_DOMAINS)
          if (!chainHosts.contains(host)) rules.add("DOMAIN," + host + "," + geminiPolicy);
      }
      if (chainAll) {
        String chainTarget = chainRoute.target;
        List<Object> redirected = redirectRules(remaining, chainTarget, local);
        int terminal = 0;
        while (terminal < redirected.size() && !isMatchRule(redirected.get(terminal))) terminal++;
        if (terminal == redirected.size()) redirected.add("MATCH," + chainTarget);
        else if (noFallback) redirected.set(terminal, "MATCH," + chainTarget);
        if (rejectChainUdp) redirected.add(terminal, REJECT_UDP);
        rules.addAll(redirected);
      } else {
        rules.addAll(remaining);
      }
      conf.put("rules", rules);
      conf.put("mode", "rule");
      if (appRouting) conf.put("find-process-mode", "always");
    }
    if (conf.get("sub-rules") instanceof Map) {
      Map<String, Object> sub = dict(conf.get("sub-rules"));
      sub.replaceAll((name, entries) -> {
        List<Object> normalized = normalizeTerminals(list(entries));
        return chainAll ? redirectRules(normalized, chainRoute.target, local) : normalized;
      });
      conf.put("sub-rules", sub);
    }
    if (!mode.equals("auto")) conf.put("mode", mode);
    String effectiveMode = String.valueOf(conf.getOrDefault("mode", "rule")).toLowerCase(Locale.ROOT);
    boolean global = "global".equals(effectiveMode);
    boolean globalAll = global && chainRoute != null && "all".equals(chain.scope);
    boolean strictGlobalAll = globalAll && chain.strictNoFallback;
    boolean strictGlobalAi = global && chainRoute != null && chain.strictNoFallback && "gemini".equals(chain.scope);
    boolean guard = residentialGuard && !"direct".equals(effectiveMode)
        && (chainRoute != null || !residentialProxies.isEmpty());
    boolean guardedGlobal = global && (guard || strictGlobalAi || strictGlobalAll || (globalAll && rejectChainUdp));
    String globalPreferred = guardedGlobal ? catchAllTarget(conf) : "";
    String globalDefault = "";
    if (strictGlobalAll) lockGlobalGroup(conf, chainRoute.target);
    if (guardedGlobal) {
      List<Object> rules = new ArrayList<>();
      if (blockQuic && strictGlobalAi) rules.add(REJECT_QUIC);
      if (guard) rules.addAll(ResidentialProxy.STUN_BLOCK_RULES);
      if (blockQuic && globalAll && noFallback) rules.add(REJECT_QUIC);
      if (strictGlobalAi) addChainDomains(rules, chain.domains(chain.presets()), chainRoute.target, rejectChainUdp);
      if (globalAll && rejectChainUdp) rules.add(REJECT_UDP);
      globalDefault = strictGlobalAll ? chainRoute.target : "GLOBAL";
      rules.add("MATCH," + globalDefault);
      conf.put("rules", rules);
      conf.put("mode", "rule");
    } else if (guard || !appDenies.isEmpty()) {
      List<?> currentRules = list(conf.get("rules"));
      List<Object> rules = new ArrayList<>(appDenies.size() + currentRules.size() + 3);
      rules.addAll(appDenies);
      if (guard) rules.addAll(ResidentialProxy.STUN_BLOCK_RULES);
      for (Object rule : currentRules)
        if (!guard || !STUN_BLOCK_SET.contains(rule)) rules.add(rule);
      conf.put("rules", rules);
    }
    String renderedMode = String.valueOf(conf.getOrDefault("mode", "rule")).toLowerCase(Locale.ROOT);
    String renderedCatchAll = catchAllTarget(conf);
    if (bench != null) bench.attachToConfig(conf);
    String globalChain = globalAll ? chainRoute.target : "";
    String chainNode = chainRoute != null ? String.valueOf(chainRoute.proxy.getOrDefault("name", "")) : "";
    String selectChain = chainRoute != null && "select".equals(chain.scope) ? chainRoute.target : "";
    Set<String> selectGroups = selectChain.isEmpty() ? Collections.emptySet() : chainRoute.exposedGroups;
    String exitId = chainRoute == null || external ? "" : residentialExitId(residentialNames, chain.exit);
    if (!chainNode.isEmpty()) excluded.add(chainNode);
    return new Rendered(emitRuntime(conf, raw, parsed.root, chainRoute, residentialProxies, direct), globalChain,
        chainNode, selectChain, selectGroups, exitId, guard, guardedGlobal, globalDefault, globalPreferred,
        excluded, !exitId.isEmpty() || (external && chain.selectedExit.residential), renderedMode, renderedCatchAll);
  }

  private static void addChainDomains(List<Object> rules, Set<String> hosts, String target, boolean rejectUdp) {
    for (String host : hosts) {
      if (rejectUdp) rules.add("AND,((NETWORK,UDP),(DOMAIN," + host + ")),REJECT");
      rules.add("DOMAIN," + host + "," + target);
    }
  }

  private static void lockGlobalGroup(Map<String, Object> config, String target) {
    List<Object> groups = new ArrayList<>(list(config.get("proxy-groups")));
    groups.removeIf(group -> "GLOBAL".equals(dict(group).get("name")));
    Map<String, Object> selector = new LinkedHashMap<>();
    selector.put("name", "GLOBAL");
    selector.put("type", "select");
    selector.put("proxies", Collections.singletonList(target));
    groups.add(selector);
    config.put("proxy-groups", groups);
  }

  private static boolean isReject(String target) {
    return "REJECT".equals(target) || "REJECT-DROP".equals(target);
  }

  private static boolean isLocalAppTarget(String target) {
    return "DIRECT".equals(target) || isReject(target);
  }

  private static boolean isMatchRule(Object rule) {
    if (!(rule instanceof String)) return false;
    String[] fields = ((String) rule).split(",", -1);
    return fields.length == 2 && "MATCH".equalsIgnoreCase(fields[0].trim());
  }

  private static boolean subscriptionReject(String type, String[] fields) {
    int index = ruleTargetIndex(type, fields);
    if (index >= fields.length || type.equals("SUB-RULE")) return false;
    String target = fields[index].trim();
    return target.equals("REJECT") || target.equals("REJECT-DROP");
  }

  private static int ruleTargetIndex(String type, String[] fields) {
    // Mihomo ParseRulePayload takes the last field for logic and regex payloads (which may
    // contain commas). For ordinary rules it takes field 2, before options such as no-resolve.
    boolean last = type.equals("AND") || type.equals("OR") || type.equals("NOT")
        || type.equals("DOMAIN-REGEX") || type.equals("PROCESS-NAME-REGEX") || type.equals("PROCESS-PATH-REGEX");
    if (type.equals("MATCH")) return 1;
    return last && fields.length >= 3 ? fields.length - 1 : 2;
  }

  private static List<Object> normalizeTerminals(List<?> rules) {
    List<Object> normalized = new ArrayList<>(rules.size());
    for (Object item : rules) {
      if (item instanceof String) {
        String rule = (String) item;
        int comma = rule.indexOf(',');
        if (comma >= 0 && "FINAL".equalsIgnoreCase(rule.substring(0, comma).trim()))
          item = "MATCH," + rule.substring(comma + 1).trim();
      }
      normalized.add(item);
    }
    return normalized;
  }

  private static List<Object> redirectRules(List<?> rules, String target, Set<String> local) {
    List<Object> redirected = new ArrayList<>(rules.size());
    for (Object item : rules) {
      if (!(item instanceof String)) { redirected.add(item); continue; }
      String[] fields = ((String) item).split(",", -1);
      String type = fields[0].trim().toUpperCase(Locale.ROOT);
      int index = ruleTargetIndex(type, fields);
      if (index < fields.length && !type.equals("SUB-RULE") && !fields[index].trim().isEmpty()
          && !local.contains(fields[index].trim())) fields[index] = target;
      redirected.add(String.join(",", fields));
    }
    return redirected;
  }

  private static final Set<String> BUILTIN_POLICIES = new HashSet<>(
      Arrays.asList("DIRECT", "REJECT", "REJECT-DROP", "PASS", "PASS-RULE", "COMPATIBLE"));
  private static final Set<String> LOCAL_PROXY_TYPES = new HashSet<>(
      Arrays.asList("direct", "reject", "reject-drop", "pass", "dns", "compatible"));
  private static final Set<String> CHAIN_GROUP_TYPES = new HashSet<>(
      Arrays.asList("select", "url-test", "fallback", "load-balance"));
  private static final Set<String> CHAIN_PROXY_TYPES = new HashSet<>(Arrays.asList((
      "http socks5 ss ssr vmess vless trojan snell hysteria hysteria2 wireguard tuic shadowquic "
          + "gost-relay ssh mieru anytls sudoku masque trusttunnel openvpn tailscale zerotier easytier").split(" ")));
  private static final Set<String> UDP_BY_DEFAULT = new HashSet<>(
      Arrays.asList("hysteria", "hysteria2", "tuic", "shadowquic", "sudoku", "openvpn", "direct"));
  private static final Set<String> UDP_BY_OPTION = new HashSet<>(Arrays.asList((
      "socks5 ss ssr vmess vless trojan snell wireguard gost-relay mieru anytls "
          + "masque trusttunnel tailscale zerotier easytier").split(" ")));

  static List<Map<String, Object>> buildResidentialProxies(Map<String, Object> config,
      List<ResidentialProxy.Node> residentialNodes, Map<String, String> idToNameOut) {
    if (residentialNodes.isEmpty()) return Collections.emptyList();
    Set<String> taken = reservedNames(config);
    List<Map<String, Object>> proxies = new ArrayList<>();
    for (ResidentialProxy.Node node : residentialNodes) {
      String name = chainName(node.name.trim(), taken);
      try {
        proxies.add(ResidentialProxy.toMihomoMap(node, name));
      } catch (IllegalArgumentException invalid) {
        throw new IllegalArgumentException("住宅节点无效，请重新检查。");
      }
      idToNameOut.put(node.id, name);
    }
    return proxies;
  }

  private static Set<String> reservedNames(Map<String, Object> config) {
    Set<String> names = new HashSet<>(BUILTIN_POLICIES);
    names.add("GLOBAL");
    addNames(names, list(config.get("proxies")));
    addNames(names, list(config.get("proxy-groups")));
    Map<String, Object> providers = dict(config.get("proxy-providers"));
    names.addAll(providers.keySet());
    for (Object provider : providers.values()) addNames(names, list(dict(provider).get("payload")));
    return names;
  }

  private static void addNames(Set<String> names, List<?> nodes) {
    for (Object node : nodes) {
      Object name = dict(node).get("name");
      if (name instanceof String) names.add((String) name);
    }
  }

  private static void appendResidentialProxies(Map<String, Object> config,
      List<Map<String, Object>> residentialProxies) {
    if (residentialProxies.isEmpty()) return;
    List<Object> proxies = new ArrayList<>(list(config.get("proxies")));
    proxies.addAll(residentialProxies);
    config.put("proxies", proxies);
  }

  static Set<String> resolvedResidentialNames(String raw, List<ResidentialProxy.Node> residentialNodes) {
    return new LinkedHashSet<>(residentialIdToName(raw, residentialNodes).values());
  }

  static Map<String, String> residentialIdToName(String raw, List<ResidentialProxy.Node> residentialNodes) {
    Map<String, String> names = new LinkedHashMap<>();
    buildResidentialProxies(profile(raw), residentialNodes, names);
    return names;
  }

  static String resolveExitDisplayName(String raw, List<ResidentialProxy.Node> residentialNodes, String savedExit) {
    return residentialIdToName(raw, residentialNodes).getOrDefault(savedExit, savedExit);
  }

  static String residentialExitId(Map<String, String> names, String exit) {
    if (names.containsKey(exit)) return exit;
    for (Map.Entry<String, String> name : names.entrySet())
      if (exit.equals(name.getValue())) return name.getKey();
    return "";
  }

  static boolean strictResidentialMissing(ChainConfig chain) {
    return chain.enabled && chain.strictNoFallback &&
        (chain.external() ? chain.missingProfile() : chain.exit.startsWith(MISSING_RESIDENTIAL));
  }

  static String selectChainTarget(String raw, List<ResidentialProxy.Node> residentialNodes,
      ChainConfig chain, String primary) {
    Map<String, Object> config = profile(raw);
    Map<String, String> names = new LinkedHashMap<>();
    appendResidentialProxies(config, buildResidentialProxies(config, residentialNodes, names));
    return addChain(config, chain, names.getOrDefault(chain.exit, chain.exit), primary,
        new HashSet<>(names.values())).target;
  }

  private static void excludeResidentialFromAutomaticGroups(Map<String, Object> config,
      Collection<String> residentialNames) {
    if (residentialNames.isEmpty()) return;
    List<Object> groups = new ArrayList<>();
    for (Object item : list(config.get("proxy-groups"))) {
      Map<String, Object> group = dict(item);
      if (includesProxies(group))
        for (String name : residentialNames) excludeProxy(group, name);
      groups.add(item instanceof Map ? group : item);
    }
    config.put("proxy-groups", groups);
  }

  private static void excludeProxy(Map<String, Object> group, String name) {
    Object excluded = group.get("exclude-filter");
    StringBuilder filter = new StringBuilder(excluded == null ? "" : excluded.toString());
    if (filter.length() != 0) filter.append('`');
    filter.append('^');
    for (int i = 0; i < name.length(); i++) {
      char c = name.charAt(i);
      // Mihomo splits patterns at backticks before compiling them with regexp2.
      if (c == '`') filter.append("\\x60");
      else {
        if ("\\.^$|?*+()[]{}".indexOf(c) >= 0) filter.append('\\');
        filter.append(c);
      }
    }
    group.put("exclude-filter", filter.append('$').toString());
  }

  static List<String> chainExits(String raw) {
    return chainExits(raw, Collections.emptyList());
  }

  static List<String> chainExits(String raw, List<ResidentialProxy.Node> residentialNodes) {
    Map<String, Object> config = profile(raw);
    appendResidentialProxies(config, buildResidentialProxies(config, residentialNodes, new LinkedHashMap<>()));
    ChainGraph graph = new ChainGraph(config);
    List<String> exits = new ArrayList<>();
    for (String name : graph.proxyIndexes.keySet()) if (graph.eligible(name)) exits.add(name);
    return exits;
  }

  /** Single-pass inspection for chain setup UI (avoids 3x redundant YAML parsing). */
  static final class ProfileInspection {
    final Map<String, String> resIdToName;
    final List<String> entryCandidates;
    final List<String> exitCandidates;

    ProfileInspection(Map<String, String> resIdToName, List<String> entryCandidates, List<String> exitCandidates) {
      this.resIdToName = resIdToName;
      this.entryCandidates = entryCandidates;
      this.exitCandidates = exitCandidates;
    }
  }

  static ProfileInspection inspectProfile(String raw, List<ResidentialProxy.Node> residentialNodes) {
    Map<String, Object> config = profile(raw);
    Set<String> seenEntries = new LinkedHashSet<>();
    for (Object item : list(config.get("proxies"))) {
      Map<String, Object> p = dict(item);
      Object n = p.get("name"), t = p.get("type");
      if (n instanceof String && !((String) n).isEmpty() && !((String) n).contains(",")
          && !Arrays.asList("direct", "reject", "pass", "dns").contains(t)) {
        seenEntries.add((String) n);
      }
    }
    for (Object item : list(config.get("proxy-groups"))) {
      Map<String, Object> g = dict(item);
      Object n = g.get("name");
      if (n instanceof String && !((String) n).isEmpty() && !((String) n).contains(",")
          && !"GLOBAL".equals(n) && !Boolean.TRUE.equals(g.get("hidden"))) {
        seenEntries.add((String) n);
      }
    }
    Map<String, String> resIdToName = new LinkedHashMap<>();
    appendResidentialProxies(config, buildResidentialProxies(config, residentialNodes, resIdToName));
    ChainGraph graph = new ChainGraph(config);
    List<String> exits = new ArrayList<>();
    for (String name : graph.proxyIndexes.keySet()) if (graph.eligible(name)) exits.add(name);
    return new ProfileInspection(resIdToName, new ArrayList<>(seenEntries), exits);
  }

  private static boolean includesProxies(Map<String, Object> group) {
    return Boolean.TRUE.equals(group.get("include-all")) || Boolean.TRUE.equals(group.get("include-all-proxies"));
  }

  private static boolean includesProviders(Map<String, Object> group) {
    return Boolean.TRUE.equals(group.get("include-all")) || Boolean.TRUE.equals(group.get("include-all-providers"));
  }

  private static Set<String> localPolicies(Map<String, Object> conf) {
    Set<String> local = new HashSet<>(BUILTIN_POLICIES);
    for (Object item : list(conf.get("proxies"))) {
      Map<String, Object> node = dict(item);
      if (node.get("name") instanceof String && LOCAL_PROXY_TYPES.contains(node.get("type"))
          && !node.containsKey("dialer-proxy")) local.add((String) node.get("name"));
    }
    List<Map<String, Object>> staticGroups = new ArrayList<>();
    for (Object item : list(conf.get("proxy-groups"))) {
      Map<String, Object> group = dict(item);
      if (group.get("name") instanceof String && !includesProxies(group) && !includesProviders(group)
          && list(group.get("use")).isEmpty() && !list(group.get("proxies")).isEmpty()) staticGroups.add(group);
    }
    int previous;
    do {
      previous = local.size();
      for (Map<String, Object> group : staticGroups)
        if (local.containsAll(list(group.get("proxies")))
            && local.contains(group.getOrDefault("empty-fallback", "COMPATIBLE"))) local.add((String) group.get("name"));
    } while (previous != local.size());
    return local;
  }

  private static final class ChainGraph {
    final Map<String, Map<String, Object>> nodes = new LinkedHashMap<>();
    final Map<String, Integer> proxyIndexes = new LinkedHashMap<>();
    final Set<String> groups = new HashSet<>(), duplicates = new HashSet<>();
    final Map<String, Object> providers;
    final Set<String> residentialNames;

    ChainGraph(Map<String, Object> conf) {
      this(conf, Collections.emptySet());
    }

    ChainGraph(Map<String, Object> conf, Set<String> residentialNames) {
      this.residentialNames = residentialNames;
      providers = dict(conf.get("proxy-providers"));
      List<?> proxies = list(conf.get("proxies"));
      for (int i = 0; i < proxies.size(); i++) add(dict(proxies.get(i)), i);
      for (Object group : list(conf.get("proxy-groups"))) add(dict(group), -1);
    }

    private void add(Map<String, Object> node, int index) {
      Object value = node.get("name");
      if (!(value instanceof String) || ((String) value).isEmpty()) return;
      String name = (String) value;
      if (nodes.put(name, node) != null) duplicates.add(name);
      if (index < 0) groups.add(name);
      else proxyIndexes.put(name, index);
    }

    boolean eligible(String name) {
      Map<String, Object> node = nodes.get(name);
      return node != null && !duplicates.contains(name) && !BUILTIN_POLICIES.contains(name)
          && !"GLOBAL".equals(name) && !name.contains(",")
          && (groups.contains(name) ? CHAIN_GROUP_TYPES : CHAIN_PROXY_TYPES).contains(node.get("type"));
    }

    private static void addDialer(List<Object> edges, Map<String, Object> node) {
      Object dialer = node.get("dialer-proxy");
      if (dialer != null && !"".equals(dialer)) edges.add(dialer);
    }

    private List<Object> dependencies(String name) {
      Map<String, Object> node = nodes.get(name);
      List<Object> edges = new ArrayList<>();
      addDialer(edges, node);
      if (!groups.contains(name)) return edges;
      edges.addAll(list(node.get("proxies")));
      Object emptyFallback = node.get("empty-fallback");
      if (emptyFallback != null && !"".equals(emptyFallback)) edges.add(emptyFallback);
      if (includesProxies(node))
        for (String proxy : proxyIndexes.keySet()) if (!residentialNames.contains(proxy)) edges.add(proxy);
      for (Object providerName : providerNames(node)) {
        Object config = providers.get(providerName);
        if (!(config instanceof Map)) throw new IllegalArgumentException("策略组引用了不存在的节点提供者。");
        Map<String, Object> provider = dict(config);
        addDialer(edges, dict(provider.get("override")));
        for (Object proxy : list(provider.get("payload"))) addDialer(edges, dict(proxy));
      }
      return edges;
    }

    private Collection<?> providerNames(Map<String, Object> group) {
      return includesProviders(group) ? providers.keySet() : list(group.get("use"));
    }

    Set<String> walk(String start, String forbidden) {
      Set<String> reached = new HashSet<>(), active = new HashSet<>();
      Deque<String> path = new ArrayDeque<>();
      Deque<Iterator<?>> edges = new ArrayDeque<>();
      edges.push(Collections.singletonList(start).iterator());
      while (!edges.isEmpty()) {
        Iterator<?> frontier = edges.peek();
        if (!frontier.hasNext()) {
          edges.pop();
          if (!path.isEmpty()) active.remove(path.pop());
          continue;
        }
        Object child = frontier.next();
        if (Objects.equals(child, forbidden) || active.contains(child))
          throw new IllegalArgumentException("链路存在环路或中转依赖落地节点。");
        if ("GLOBAL".equals(child)) throw new IllegalArgumentException("链路不能依赖动态 GLOBAL 策略。");
        if (BUILTIN_POLICIES.contains(child) || reached.contains(child)) continue;
        if (!(child instanceof String) || !nodes.containsKey(child) || duplicates.contains(child))
          throw new IllegalArgumentException("链路引用了不存在或重名的节点。");
        String name = (String) child;
        reached.add(name);
        active.add(name);
        path.push(name);
        edges.push(dependencies(name).iterator());
      }
      return reached;
    }

    boolean hasUpstream(Set<String> reached) {
      for (String name : reached) {
        Map<String, Object> node = nodes.get(name);
        if (groups.contains(name) ? includesProviders(node) || !list(node.get("use")).isEmpty()
            : CHAIN_PROXY_TYPES.contains(node.get("type"))) return true;
      }
      return false;
    }

    boolean supportsUdp(Set<String> reached) {
      for (String name : reached) {
        Map<String, Object> node = nodes.get(name);
        if (!groups.contains(name)) {
          if (!proxySupportsUdp(node)) return false;
          continue;
        }
        if (Boolean.parseBoolean(String.valueOf(node.get("disable-udp")))) return false;
        for (Object providerName : providerNames(node)) {
          Map<String, Object> provider = dict(providers.get(providerName));
          // Downloaded provider membership can change while the VPN is running.
          if (!"inline".equals(provider.get("type"))) return false;
          Object udpOverride = dict(provider.get("override")).get("udp");
          for (Object item : list(provider.get("payload"))) {
            Map<String, Object> proxy = dict(item);
            if (udpOverride != null) proxy.put("udp", udpOverride);
            if (!proxySupportsUdp(proxy)) return false;
          }
        }
      }
      return true;
    }
  }

  private static boolean proxySupportsUdp(Map<String, Object> proxy) {
    Object type = proxy.get("type"), udp = proxy.get("udp");
    return UDP_BY_DEFAULT.contains(type) || (UDP_BY_OPTION.contains(type)
        && Boolean.parseBoolean(String.valueOf(udp)));
  }

  private static final class ChainRoute {
    final String target;
    final int exitIndex;
    final ProfileExit external;
    final Map<String, Object> proxy;
    final boolean supportsUdp;
    final Set<String> exposedGroups;

    ChainRoute(String target, int exitIndex, ProfileExit external, Map<String, Object> proxy, boolean supportsUdp,
        Set<String> exposedGroups) {
      this.target = target;
      this.exitIndex = exitIndex;
      this.external = external;
      this.proxy = proxy;
      this.supportsUdp = supportsUdp;
      this.exposedGroups = exposedGroups;
    }
  }

  private static String chainName(String base, Set<String> taken) {
    String name = base;
    for (int i = 2; !taken.add(name); i++) name = base + " " + i;
    return name;
  }

  private static ChainRoute addChain(Map<String, Object> conf, ChainConfig chain, String exit, String primary,
      Set<String> residentialNames) {
    if (!Arrays.asList("gemini", "all", "select").contains(chain.scope))
      throw new IllegalArgumentException("无效的链式代理范围。");
    ChainGraph graph = new ChainGraph(conf, residentialNames);
    if (!graph.eligible(chain.entry)) throw new IllegalArgumentException("请选择有效的中转节点或策略组。");
    boolean external = chain.external();
    if (chain.missingProfile()) throw new IllegalArgumentException(PROFILE_EXIT_DELETED);
    if (!external && chain.strictNoFallback && !graph.nodes.containsKey(exit)
        && chain.exit.matches("[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}"))
      throw new IllegalArgumentException(RESIDENTIAL_DELETED);
    if (!external && (!graph.eligible(exit) || graph.groups.contains(exit)))
      throw new IllegalArgumentException("落地必须是具体的代理节点。");
    Set<String> exitPath = external ? Collections.emptySet() : graph.walk(exit, "");
    Set<String> upstream = graph.walk(chain.entry, external ? "" : exit);
    if (!graph.hasUpstream(upstream)) throw new IllegalArgumentException("中转策略组没有可用的代理节点。");

    Set<String> taken = reservedNames(conf);
    String name = chainName("链式落地", taken), target = name;
    Map<String, Object> proxy = new LinkedHashMap<>(external ? chain.selectedExit.proxy : graph.nodes.get(exit));
    proxy.put("name", name);
    proxy.put("dialer-proxy", chain.entry);
    if (chain.optimizeMux) proxy.remove("smux");
    List<Object> proxies = new ArrayList<>(list(conf.get("proxies")));
    proxies.add(proxy);
    conf.put("proxies", proxies);

    List<Object> groups = new ArrayList<>(), defaults = new ArrayList<>();
    Set<String> cannotExpose = new HashSet<>(upstream);
    Map<String, Object> fallback = null;
    if (chain.failover && !chain.strictNoFallback) {
      String backup = external ? chain.entry : exit;
      Set<String> backupPath = exitPath;
      for (String candidate : Arrays.asList(primary, catchAllTarget(conf))) {
        if (!graph.groups.contains(candidate) || !graph.eligible(candidate)) continue;
        Set<String> reachable;
        try { reachable = graph.walk(candidate, ""); }
        catch (IllegalArgumentException invalid) { continue; }
        if (graph.hasUpstream(reachable)) {
          backup = candidate;
          backupPath = reachable;
          break;
        }
      }
      cannotExpose.addAll(backupPath);
      target = chainName("链式容灾", taken);
      fallback = new LinkedHashMap<>();
      fallback.put("name", target);
      fallback.put("type", "fallback");
      fallback.put("proxies", Arrays.asList(name, backup));
      fallback.put("url", "https://www.gstatic.com/generate_204");
      fallback.put("interval", 60);
    }

    String adapterType = fallback == null ? String.valueOf(proxy.get("type")) : "fallback";
    if ("ss".equals(adapterType)) adapterType = "shadowsocks";
    else if ("ssr".equals(adapterType)) adapterType = "shadowsocksr";
    else if ("gost-relay".equals(adapterType)) adapterType = "gostrelay";
    Set<String> exposedGroups = new HashSet<>();
    for (Object item : list(conf.get("proxy-groups"))) {
      Map<String, Object> group = dict(item);
      Object groupName = group.get("name");
      boolean automatic = includesProxies(group);
      boolean globalChoice = "all".equals(chain.scope) && "GLOBAL".equals(groupName);
      // GLOBAL cannot be a dialer dependency. Mihomo applies exclusions to explicit members too.
      if (automatic && !(globalChoice && target.equals(name))) excludeProxy(group, name);
      boolean fromProviders = includesProviders(group) || !list(group.get("use")).isEmpty();
      // A type filter could remove the explicit chain while retaining a namesake from a provider.
      boolean manualChoice = "select".equals(chain.scope) && !automatic && !Boolean.TRUE.equals(group.get("hidden"))
          && !excludesType(group, adapterType);
      if ((globalChoice || manualChoice) && groupName instanceof String && "select".equals(group.get("type"))
          && !cannotExpose.contains(groupName)) {
        List<Object> members = new ArrayList<>(list(group.get("proxies")));
        if (members.isEmpty() && "select".equals(chain.scope) && fromProviders) {
          // Mihomo orders explicit choices before provider nodes. Preserve the original default.
          String original = chainName(groupName + " · 订阅默认", taken);
          Map<String, Object> mirror = new LinkedHashMap<>(group);
          mirror.put("name", original);
          mirror.put("hidden", true);
          defaults.add(mirror);
          members.add(original);
        }
        members.add(target);
        group.put("proxies", members);
        exposedGroups.add((String) groupName);
      }
      groups.add(item instanceof Map ? group : item);
    }
    groups.addAll(defaults);
    if (fallback != null) groups.add(fallback);
    if (exposedGroups.isEmpty()) {
      Map<String, Object> selector = new LinkedHashMap<>();
      String selectorName = chainName("链式代理", taken);
      selector.put("name", selectorName);
      selector.put("type", "select");
      selector.put("proxies", Collections.singletonList(target));
      groups.add(selector);
      exposedGroups.add(selectorName);
    }
    // Mihomo builds a default GLOBAL containing the static proxies and groups if none is declared.
    if ("select".equals(chain.scope) && groups.stream().noneMatch(group -> "GLOBAL".equals(dict(group).get("name"))))
      exposedGroups.add("GLOBAL");
    conf.put("proxy-groups", groups);
    return new ChainRoute(target, external ? -1 : graph.proxyIndexes.get(exit), chain.selectedExit, proxy,
        proxySupportsUdp(proxy) && graph.supportsUdp(upstream), exposedGroups);
  }

  private static boolean excludesType(Map<String, Object> group, String type) {
    Object excluded = group.get("exclude-type");
    if (!(excluded instanceof String)) return false;
    for (String value : ((String) excluded).split("\\|"))
      if (type.equalsIgnoreCase(value)) return true;
    return false;
  }

  /**
   * Credentials and transport options belong to Mihomo's YAML decoder. Keep their source scalars,
   * styles, tags and alias relationships through both stages of runtime configuration.
   */
  static String emitRuntime(Map<String, Object> config, String raw) {
    return emitRuntime(config, raw, null, null, Collections.emptyList(), null);
  }

  private static boolean isSafePlainRule(String s) {
    int len = s.length();
    if (len < 3) return false;
    char c0 = s.charAt(0);
    if (c0 < 'A' || c0 > 'Z') return false;
    boolean sawComma = false;
    for (int i = 1; i < len; i++) {
      char c = s.charAt(i);
      if (c == ',') {
        sawComma = true;
      } else if (!((c >= 'A' && c <= 'Z')
          || (c >= 'a' && c <= 'z')
          || (c >= '0' && c <= '9')
          || c == '.'
          || c == '_'
          || c == '-'
          || c == '('
          || c == ')'
          || c == '/'
          || c == '+'
          || c == '*'
          || (c >= '\u4e00' && c <= '\u9fff'))) {
        return false;
      }
    }
    return sawComma;
  }

  private static String emitRuntime(Map<String, Object> config, String raw, MappingNode preComposed,
      ChainRoute chain, List<Map<String, Object>> residentialProxies, ProfileExit direct) {
    DumperOptions opts = new DumperOptions();
    opts.setSplitLines(false);
    opts.setDefaultFlowStyle(DumperOptions.FlowStyle.BLOCK);
    LoaderOptions loader = loaderOptions();
    Yaml yaml = new Yaml(new SafeConstructor(loader), new Representer(opts), opts, loader);
    MappingNode original = preComposed != null
        ? preComposed : (MappingNode) reader(opts).compose(new StringReader(raw));
    // Serialize large rule arrays directly instead of allocating thousands of SnakeYAML AST nodes.
    List<?> fastRules = config.get("rules") instanceof List ? (List<?>) config.get("rules") : null;
    Map<String, Object> toRepresent = config;
    if (fastRules != null) {
      toRepresent = new LinkedHashMap<>(config);
      toRepresent.remove("rules");
    }
    MappingNode target = (MappingNode) yaml.represent(toRepresent);
    ListIterator<NodeTuple> fields = target.getValue().listIterator();
    while (fields.hasNext()) {
      NodeTuple field = fields.next();
      String key = ((ScalarNode) field.getKeyNode()).getValue();
      if (!key.equals("proxies") && !key.equals("proxy-providers")) continue;
      Node value = originalValue(original, key, Collections.newSetFromMap(new IdentityHashMap<>()));
      if (key.equals("proxies") && (chain != null || !residentialProxies.isEmpty())) {
        SequenceNode sequence = value instanceof SequenceNode ? (SequenceNode) value
            : new SequenceNode(Tag.SEQ, Collections.emptyList(), DumperOptions.FlowStyle.BLOCK);
        List<Node> nodes = new ArrayList<>(sequence.getValue());
        for (int i = 0; i < residentialProxies.size(); i++) {
          Map<String, Object> proxy = residentialProxies.get(i);
          nodes.add(direct != null && i == residentialProxies.size() - 1
              ? copyChainProxy(yaml, direct.source, proxy) : yaml.represent(proxy));
        }
        if (chain != null) {
          if (chain.external != null) nodes.add(copyChainProxy(yaml, chain.external.source, chain.proxy));
          else nodes.add(chain.exitIndex < sequence.getValue().size()
              ? copyChainProxy(yaml, sequence.getValue().get(chain.exitIndex), chain.proxy)
              : yaml.represent(chain.proxy));
        }
        value = new SequenceNode(sequence.getTag(), nodes, sequence.getFlowStyle());
      }
      if (value != null) fields.set(new NodeTuple(field.getKeyNode(), value));
    }
    int estCapacity = 4096 + (fastRules != null ? fastRules.size() * 44 : 0);
    StringWriter out = new StringWriter(estCapacity);
    yaml.serialize(target, out);
    if (fastRules != null) {
      StringBuffer buf = out.getBuffer();
      if (buf.length() > 0 && buf.charAt(buf.length() - 1) != '\n') buf.append('\n');
      if (fastRules.isEmpty()) {
        buf.append("rules: []\n");
      } else {
        buf.append("rules:\n");
        for (Object item : fastRules) {
          if (item instanceof String && isSafePlainRule((String) item)) {
            buf.append("- ").append((String) item).append('\n');
          } else {
            buf.append(yaml.dump(Collections.singletonList(item)));
          }
        }
      }
    }
    return out.toString();
  }

  private static final Set<String> TEXT_CREDENTIALS = new HashSet<>(Arrays.asList(
      "username", "password", "uuid", "auth", "auth-str", "token", "psk", "private-key", "public-key"));

  private static Node copyChainProxy(Yaml yaml, Node source, Map<String, Object> proxy) {
    List<NodeTuple> fields = new ArrayList<>();
    Map<Node, Node> copies = new IdentityHashMap<>();
    for (Map.Entry<String, Object> field : proxy.entrySet()) {
      String key = field.getKey();
      Node value = "name".equals(key) || "dialer-proxy".equals(key) || "type".equals(key)
          || ("tls".equals(key) && Boolean.TRUE.equals(field.getValue())) ? null
          : originalValue(source, key, Collections.newSetFromMap(new IdentityHashMap<>()));
      // Plain credentials such as True and null must survive a second YAML reader as text.
      if (value instanceof ScalarNode && TEXT_CREDENTIALS.contains(key) && !Tag.STR.equals(value.getTag()))
        value = yaml.represent(((ScalarNode) value).getValue());
      fields.add(new NodeTuple(yaml.represent(key), value == null ? yaml.represent(field.getValue())
          : copyYamlNode(value, copies)));
    }
    return new MappingNode(Tag.MAP, fields, DumperOptions.FlowStyle.BLOCK);
  }

  private static Node copyYamlNode(Node value, Map<Node, Node> copies) {
    if (copies.containsKey(value)) return copies.get(value);
    if (value instanceof MappingNode) {
      MappingNode mapping = (MappingNode) value;
      List<NodeTuple> entries = new ArrayList<>();
      MappingNode copy = new MappingNode(mapping.getTag(), entries, mapping.getFlowStyle());
      copies.put(value, copy);
      for (NodeTuple field : mapping.getValue())
        entries.add(new NodeTuple(copyYamlNode(field.getKeyNode(), copies), copyYamlNode(field.getValueNode(), copies)));
      return copy;
    }
    if (value instanceof SequenceNode) {
      SequenceNode sequence = (SequenceNode) value;
      List<Node> entries = new ArrayList<>();
      SequenceNode copy = new SequenceNode(sequence.getTag(), entries, sequence.getFlowStyle());
      copies.put(value, copy);
      for (Node entry : sequence.getValue()) entries.add(copyYamlNode(entry, copies));
      return copy;
    }
    ScalarNode scalar = (ScalarNode) value;
    ScalarNode copy = new ScalarNode(scalar.getTag(), scalar.getValue(), null, null, scalar.getScalarStyle());
    copies.put(value, copy);
    return copy;
  }

  private static Node originalValue(Node node, String key, Set<Node> seen) {
    if (!(node instanceof MappingNode) || !seen.add(node)) return null;
    List<Node> bases = new ArrayList<>();
    for (NodeTuple field : ((MappingNode) node).getValue()) {
      Node name = field.getKeyNode();
      if (!(name instanceof ScalarNode)) continue;
      if (key.equals(((ScalarNode) name).getValue())) return field.getValueNode();
      if (Tag.MERGE.equals(name.getTag())) {
        Node base = field.getValueNode();
        if (base instanceof SequenceNode) bases.addAll(((SequenceNode) base).getValue());
        else bases.add(base);
      }
    }
    for (Node base : bases) {
      Node value = originalValue(base, key, seen);
      if (value != null) return value;
    }
    return null;
  }

  private static Object bindSystem(Object value, String endpoint) {
    if (value instanceof List) {
      List<Object> bound = new ArrayList<>();
      for (Object item : list(value)) {
        Object server = bindSystem(item, endpoint);
        if (!bound.contains(server)) bound.add(server);
      }
      return bound;
    }
    if (value instanceof Map) {
      Map<String, Object> policy = dict(value);
      policy.replaceAll((name, servers) -> bindSystem(servers, endpoint));
      return policy;
    }
    if (value instanceof String) {
      String server = (String) value;
      if (server.equals("system") || server.startsWith("system://") || server.equals("dhcp://system"))
        return endpoint;
    }
    return value;
  }

  private static void protectResidentialDns(Map<String, Object> resolver, String systemEndpoint) {
    String key = "proxy-server-nameserver";
    Object bootstrap = resolver.get(key);
    if (list(bootstrap).isEmpty()) {
      if (!systemEndpoint.isEmpty()) bootstrap = Collections.singletonList(systemEndpoint);
      else if (!list(resolver.get("default-nameserver")).isEmpty()) bootstrap = resolver.get("default-nameserver");
      else bootstrap = DohBootstrap.ipv4Urls("ali");
    }
    resolver.put(key, directBootstrap(bootstrap));
    for (String policy : Arrays.asList("default-nameserver", "proxy-server-nameserver-policy"))
      if (resolver.containsKey(policy)) resolver.put(policy, directBootstrap(resolver.get(policy)));
  }

  private static Object directBootstrap(Object value) {
    if (value instanceof List) {
      List<Object> servers = new ArrayList<>();
      for (Object server : list(value)) servers.add(directBootstrap(server));
      return servers;
    }
    if (value instanceof Map) {
      Map<String, Object> policy = dict(value);
      policy.replaceAll((name, servers) -> directBootstrap(servers));
      return policy;
    }
    if (!(value instanceof String)) return value;
    String server = (String) value;
    int hash = server.indexOf('#');
    if (hash < 0) return value;
    List<String> options = new ArrayList<>();
    for (String option : server.substring(hash + 1).split("&")) {
      // An encoded ampersand can introduce a routing selector after Mihomo decodes the fragment.
      if (option.contains("=") && !option.contains("%26")) options.add(option);
    }
    return server.substring(0, hash) + (options.isEmpty() ? "" : "#" + String.join("&", options));
  }

  static boolean dnsTargetAllowed(String name) {
    return !name.equals("REJECT") && !name.contains("&") && !name.contains("=");
  }

  static Map<String, Object> privateDns(String target, boolean aliDns) {
    return privateDns(target, DohBootstrap.ipv4Urls(aliDns ? "ali" : "cf"));
  }

  static Map<String, Object> privateDns(String target, List<String> doh) {
    Map<String, Object> resolver = new LinkedHashMap<>();
    for (String key :
        Arrays.asList(
            "nameserver", "default-nameserver", "proxy-server-nameserver", "direct-nameserver"))
      resolver.put(key, doh);
    if (!target.isEmpty()) {
      List<String> routed = new ArrayList<>();
      for (String address : doh)
        try {
          routed.add(
              new java.net.URI(
                      "https", new java.net.URI(address).getAuthority(), "/dns-query", null, target)
                  .toASCIIString());
        } catch (java.net.URISyntaxException e) {
          throw new IllegalArgumentException("DNS 出口名称无法编码。", e);
        }
      resolver.put("nameserver", routed);
      resolver.put("direct-nameserver", routed);
    }
    resolver.put("enhanced-mode", "fake-ip");
    resolver.put("fake-ip-filter", new ArrayList<>(ANDROID_PRIVATE_FAKE_IP_FILTER));
    resolver.put("use-system-hosts", false);
    resolver.put("fallback", Collections.emptyList());
    // Answer internal LAN/mDNS names locally with NXDOMAIN so TXT/SRV/AAAA lookups never leak to public DoH.
    Map<String, Object> localPolicy = new LinkedHashMap<>();
    localPolicy.put("*.lan", "rcode://name_error");
    localPolicy.put("*.local", "rcode://name_error");
    localPolicy.put("+.localdomain", "rcode://name_error");
    localPolicy.put("WORKGROUP", "rcode://name_error");
    resolver.put("nameserver-policy", localPolicy);
    return resolver;
  }
}
