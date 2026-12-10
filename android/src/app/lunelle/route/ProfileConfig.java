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
    LoaderOptions loader = loaderOptions();
    Resolver resolver =
        new Resolver() {
          @Override
          public Tag resolve(NodeId kind, String value, boolean implicit) {
            Tag tag = super.resolve(kind, value, implicit);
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

  static Map<String, Object> mapping(String text) {
    Object value = reader(new DumperOptions()).load(text);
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

  static final class ChainConfig {
    static final ChainConfig DEFAULT = new ChainConfig(false, "", "", "gemini", true, true, "gemini", "");
    final boolean enabled, optimizeMux, failover;
    final String entry, exit, scope, aiPresets, customDomains;

    ChainConfig(boolean enabled, String entry, String exit, String scope, boolean optimizeMux,
        boolean failover, String aiPresets, String customDomains) {
      this.enabled = enabled;
      this.entry = entry;
      this.exit = exit;
      this.scope = scope;
      this.optimizeMux = optimizeMux;
      this.failover = failover;
      this.aiPresets = aiPresets;
      this.customDomains = customDomains;
    }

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
    final String yaml, globalChainTarget, chainNodeName;

    Rendered(String yaml, String globalChainTarget) {
      this(yaml, globalChainTarget, "");
    }

    Rendered(String yaml, String globalChainTarget, String chainNodeName) {
      this.yaml = yaml;
      this.globalChainTarget = globalChainTarget;
      this.chainNodeName = chainNodeName == null ? "" : chainNodeName;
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
    if (privacy && selected == null) throw new IllegalArgumentException("隐私 DNS 尚未就绪");
    return renderProfile(raw, ipv6, override, customDns, apps, googleTarget, googleOwners, mode, privacy,
        dnsTarget, nodeEndpoint, selected == null ? Collections.emptyList()
            : DohBootstrap.runtimeUrls(selected), systemEndpoint, blockQuic, chain, primary,
        tcpConcurrent, unifiedDelay, liveConnections);
  }

  private static String render(String raw, boolean ipv6, boolean override, String customDns,
      Map<String, String> apps, String googleTarget, Set<String> googleOwners, String mode,
      boolean privacy, String dnsTarget, String nodeEndpoint, List<String> encryptedEndpoints,
      String systemEndpoint) {
    return renderProfile(raw, ipv6, override, customDns, apps, googleTarget, googleOwners, mode, privacy,
        dnsTarget, nodeEndpoint, encryptedEndpoints, systemEndpoint, true, ChainConfig.DEFAULT, "",
        true, true, false).yaml;
  }

  private static Rendered renderProfile(String raw, boolean ipv6, boolean override, String customDns,
      Map<String, String> apps, String googleTarget, Set<String> googleOwners, String mode,
      boolean privacy, String dnsTarget, String nodeEndpoint, List<String> encryptedEndpoints,
      String systemEndpoint, boolean blockQuic, ChainConfig chain, String primary,
      boolean tcpConcurrent, boolean unifiedDelay, boolean liveConnections) {
    if (!Arrays.asList("auto", "global", "rule", "direct").contains(mode))
      throw new IllegalArgumentException("未知代理模式");
    boolean useRules = mode.equals("auto") || mode.equals("rule");
    Map<String, Object> conf = profile(raw);
    conf.put("tcp-concurrent", tcpConcurrent);
    conf.put("unified-delay", unifiedDelay);
    // Only elevate log-level to info when the user explicitly opted into live connection tracking
    // or the Google routing preset; default to warning so normal connections never spam Android logcat.
    boolean infoLogs = liveConnections || (useRules && !googleTarget.isEmpty());
    conf.put("log-level", infoLogs ? "info" : "warning");
    if (privacy
        && !dnsTarget.isEmpty()
        && (!targets(conf).contains(dnsTarget) || !dnsTargetAllowed(dnsTarget)))
      throw new IllegalArgumentException("隐私 DNS 出口已失效，请在网络设置中重新选择。");
    boolean chainAll = useRules && chain.enabled && "all".equals(chain.scope);
    Set<String> local = chainAll ? localPolicies(conf) : Collections.emptySet();
    ChainRoute chainRoute = chain.enabled ? addChain(conf, chain, primary) : null;
    boolean chainAi = useRules && chainRoute != null && "gemini".equals(chain.scope);
    Set<String> chainHosts = chainAi ? chain.domains(chain.presets()) : Collections.emptySet();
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
    if (platform || useNode) {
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
    if (overrideRules || (ruleMode && blockQuic)) {
      List<String> choices = targets(conf);
      List<Object> rules = new ArrayList<>();
      for (Map.Entry<String, String> e : effective.entrySet()) {
        if (!choices.contains(e.getValue()))
          throw new IllegalArgumentException(
              "应用 " + e.getKey() + " 的分流目标已失效：" + e.getValue() + "。请重新选择。");
        if (!e.getKey().matches("[A-Za-z0-9_.:-]+")) throw new IllegalArgumentException("应用标识无效。");
        rules.add("PROCESS-NAME," + e.getKey() + "," + e.getValue());
      }
      List<Object> remaining = new ArrayList<>();
      if (googleTarget.isEmpty() && chainHosts.isEmpty() && !chainAll) remaining.addAll(original);
      else {
        // A deny after MATCH/FINAL is unreachable. Hoisting it would introduce a new block.
        boolean reachable = true;
        for (Object item : original) {
          String[] fields = String.valueOf(item).split(",", -1);
          String type = fields[0].trim().toUpperCase(Locale.ROOT);
          if (type.equals("MATCH")) reachable = false;
          if (reachable && subscriptionReject(type, fields)) rules.add(item);
          else remaining.add(item);
        }
      }
      if (blockQuic && !rules.contains(REJECT_QUIC)) rules.add(REJECT_QUIC);
      if (!chainHosts.isEmpty())
        for (String host : chainHosts) rules.add("DOMAIN," + host + "," + chainRoute.target);
      if (!googleTarget.isEmpty()) {
        String geminiPolicy = chainAll && !local.contains(googleTarget) ? chainRoute.target : googleTarget;
        Set<String> packages = new TreeSet<>(googleOwners);
        packages.add(GOOGLE);
        packages.add(GEMINI);
        for (String pkg : packages)
          if (!effective.containsKey(pkg)) rules.add("PROCESS-NAME," + pkg + "," + geminiPolicy);
        for (String host : GEMINI_DOMAINS)
          if (!chainHosts.contains(host)) rules.add("DOMAIN," + host + "," + geminiPolicy);
      }
      if (chainAll) {
        String chainTarget = chainRoute.target;
        rules.addAll(redirectRules(remaining, chainTarget, local));
        if (catchAllTarget(Collections.singletonMap("rules", rules)).isEmpty()) rules.add("MATCH," + chainTarget);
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
    String globalChain = chainRoute != null && "all".equals(chain.scope) && "global".equals(mode)
        ? chainRoute.target : "";
    String chainNode = chainRoute != null ? String.valueOf(chainRoute.proxy.getOrDefault("name", "")) : "";
    return new Rendered(emitRuntime(conf, raw, chainRoute), globalChain, chainNode);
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
      Arrays.asList("DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE"));
  private static final Set<String> LOCAL_PROXY_TYPES = new HashSet<>(
      Arrays.asList("direct", "reject", "reject-drop", "pass", "dns", "compatible"));
  private static final Set<String> CHAIN_GROUP_TYPES = new HashSet<>(
      Arrays.asList("select", "url-test", "fallback", "load-balance"));
  private static final Set<String> CHAIN_PROXY_TYPES = new HashSet<>(Arrays.asList((
      "http socks5 ss ssr vmess vless trojan snell hysteria hysteria2 wireguard tuic shadowquic "
          + "gost-relay ssh mieru anytls sudoku masque trusttunnel openvpn tailscale zerotier easytier").split(" ")));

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

    ChainGraph(Map<String, Object> conf) {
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
      if (includesProxies(node)) edges.addAll(proxyIndexes.keySet());
      for (Object providerName : includesProviders(node) ? providers.keySet() : list(node.get("use"))) {
        Object config = providers.get(providerName);
        if (!(config instanceof Map)) throw new IllegalArgumentException("策略组引用了不存在的节点提供者。");
        Map<String, Object> provider = dict(config);
        addDialer(edges, dict(provider.get("override")));
        for (Object proxy : list(provider.get("payload"))) addDialer(edges, dict(proxy));
      }
      return edges;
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
  }

  private static final class ChainRoute {
    final String target;
    final int exitIndex;
    final Map<String, Object> proxy;

    ChainRoute(String target, int exitIndex, Map<String, Object> proxy) {
      this.target = target;
      this.exitIndex = exitIndex;
      this.proxy = proxy;
    }
  }

  private static String chainName(String base, Set<String> taken) {
    String name = base;
    for (int i = 2; !taken.add(name); i++) name = base + " " + i;
    return name;
  }

  private static ChainRoute addChain(Map<String, Object> conf, ChainConfig chain, String primary) {
    if (!Arrays.asList("gemini", "all", "select").contains(chain.scope))
      throw new IllegalArgumentException("无效的链式代理范围。");
    ChainGraph graph = new ChainGraph(conf);
    if (!graph.eligible(chain.entry)) throw new IllegalArgumentException("请选择有效的中转节点或策略组。");
    if (!graph.eligible(chain.exit) || graph.groups.contains(chain.exit))
      throw new IllegalArgumentException("落地必须是订阅中的具体代理节点。");
    Set<String> exitPath = graph.walk(chain.exit, "");
    Set<String> upstream = graph.walk(chain.entry, chain.exit);
    if (!graph.hasUpstream(upstream)) throw new IllegalArgumentException("中转策略组没有可用的代理节点。");

    Set<String> taken = new HashSet<>(graph.nodes.keySet());
    taken.addAll(graph.providers.keySet());
    String name = chainName("链式落地", taken), target = name;
    Map<String, Object> proxy = new LinkedHashMap<>(graph.nodes.get(chain.exit));
    proxy.put("name", name);
    proxy.put("dialer-proxy", chain.entry);
    if (chain.optimizeMux) proxy.remove("smux");
    List<Object> proxies = new ArrayList<>(list(conf.get("proxies")));
    proxies.add(proxy);
    conf.put("proxies", proxies);

    List<Object> groups = new ArrayList<>(), defaults = new ArrayList<>();
    Set<String> cannotExpose = new HashSet<>(upstream);
    Map<String, Object> fallback = null;
    if (chain.failover) {
      String backup = chain.exit;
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

    boolean exposed = false;
    for (Object item : list(conf.get("proxy-groups"))) {
      Map<String, Object> group = dict(item);
      Object groupName = group.get("name");
      boolean automatic = includesProxies(group);
      if (automatic) {
        String filter = String.valueOf(group.getOrDefault("exclude-filter", ""));
        group.put("exclude-filter", (filter.isEmpty() ? "" : filter + "`") + "^" + name + "$");
      }
      boolean globalChoice = "all".equals(chain.scope) && "GLOBAL".equals(groupName);
      boolean manualChoice = "select".equals(chain.scope) && !automatic && !Boolean.TRUE.equals(group.get("hidden"));
      if ((globalChoice || manualChoice) && groupName instanceof String && "select".equals(group.get("type"))
          && !cannotExpose.contains(groupName)) {
        List<Object> members = new ArrayList<>(list(group.get("proxies")));
        if (members.isEmpty() && "select".equals(chain.scope)
            && (includesProviders(group) || !list(group.get("use")).isEmpty())) {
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
        exposed = true;
      }
      groups.add(item instanceof Map ? group : item);
    }
    groups.addAll(defaults);
    if (fallback != null) groups.add(fallback);
    if (!exposed) {
      Map<String, Object> selector = new LinkedHashMap<>();
      selector.put("name", chainName("链式代理", taken));
      selector.put("type", "select");
      selector.put("proxies", Collections.singletonList(target));
      groups.add(selector);
    }
    conf.put("proxy-groups", groups);
    return new ChainRoute(target, graph.proxyIndexes.get(chain.exit), proxy);
  }

  /**
   * Credentials and transport options belong to Mihomo's YAML decoder. Keep their source scalars,
   * styles, tags and alias relationships through both stages of runtime configuration.
   */
  static String emitRuntime(Map<String, Object> config, String raw) {
    return emitRuntime(config, raw, null);
  }

  private static String emitRuntime(Map<String, Object> config, String raw, ChainRoute chain) {
    DumperOptions opts = new DumperOptions();
    opts.setSplitLines(false);
    opts.setDefaultFlowStyle(DumperOptions.FlowStyle.BLOCK);
    LoaderOptions loader = loaderOptions();
    Yaml yaml = new Yaml(new SafeConstructor(loader), new Representer(opts), opts, loader);
    MappingNode original = (MappingNode) reader(opts).compose(new StringReader(raw));
    MappingNode target = (MappingNode) yaml.represent(config);
    ListIterator<NodeTuple> fields = target.getValue().listIterator();
    while (fields.hasNext()) {
      NodeTuple field = fields.next();
      String key = ((ScalarNode) field.getKeyNode()).getValue();
      if (!key.equals("proxies") && !key.equals("proxy-providers")) continue;
      Node value = originalValue(original, key, Collections.newSetFromMap(new IdentityHashMap<>()));
      if (chain != null && key.equals("proxies") && value instanceof SequenceNode) {
        SequenceNode sequence = (SequenceNode) value;
        List<Node> nodes = new ArrayList<>(sequence.getValue());
        nodes.add(copyChainProxy(yaml, nodes.get(chain.exitIndex), chain.proxy));
        value = new SequenceNode(sequence.getTag(), nodes, sequence.getFlowStyle());
      }
      if (value != null) fields.set(new NodeTuple(field.getKeyNode(), value));
    }
    StringWriter out = new StringWriter();
    yaml.serialize(target, out);
    return out.toString();
  }

  private static Node copyChainProxy(Yaml yaml, Node source, Map<String, Object> proxy) {
    List<NodeTuple> fields = new ArrayList<>();
    Map<Node, Node> copies = new IdentityHashMap<>();
    for (Map.Entry<String, Object> field : proxy.entrySet()) {
      String key = field.getKey();
      Node value = "name".equals(key) || "dialer-proxy".equals(key) ? null
          : originalValue(source, key, Collections.newSetFromMap(new IdentityHashMap<>()));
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
