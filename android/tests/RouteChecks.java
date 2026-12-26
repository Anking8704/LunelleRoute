package app.lunelle.route;

import java.io.EOFException;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.cert.CertificateException;
import java.util.*;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLHandshakeException;

public final class RouteChecks {
  private static final java.util.concurrent.atomic.AtomicInteger ASSERTIONS =
      new java.util.concurrent.atomic.AtomicInteger();

  static void check(boolean ok, String msg) {
    if (!ok) throw new AssertionError(msg);
    ASSERTIONS.incrementAndGet();
  }

  static boolean contains(List<String> routes, String ip) throws Exception {
    byte[] addr = InetAddress.getByName(ip).getAddress();
    for (String cidr : routes) {
      String[] parts = cidr.split("/");
      byte[] start = InetAddress.getByName(parts[0]).getAddress();
      if (start.length != addr.length) continue;
      boolean match = true;
      for (int bit = 0; bit < Integer.parseInt(parts[1]); bit++)
        if (((start[bit / 8] ^ addr[bit / 8]) & (128 >> (bit % 8))) != 0) {
          match = false;
          break;
        }
      if (match) return true;
    }
    return false;
  }

  public static void main(String[] args) throws Exception {
    checkSelection();
    checkGeminiPrecedence();
    checkQuicModes();
    checkChainedProxy();
    checkResidentialParsing();
    String crossYaml = checkCrossProfile();
    String[] strictGlobalYaml = checkStrictResidentialRules();
    String residentialYaml = checkResidentialRuntime();
    checkResidentialDeletion();
    checkChainSelectionIdentity();
    checkResidentialRanking();
    checkResidentialDiagnostics();
    checkPackagePairs();
    checkBootstrap();
    checkDnsFailures();
    checkPreferences();
    checkExport();
    checkSocketMarking();
    checkNodeDns();
    checkPlatformBridge();
    checkTunHandoff();
    checkLoadCancellation();
    checkStaleLookup();
    checkDetectionTimes();
    checkMigrationWrites();
    checkPerformanceProfile();
    checkConnectionLog();
    checkChainAdvisor();
    checkRouteEventTracking();
    String base =
        "proxies: [{name: Tokyo, type: http, server: localhost, port: 8000}]\n"
            + "proxy-groups: [{name: 出口, type: select, proxies: [Tokyo]}]\n"
            + "mode: global\n"
            + "rules: [MATCH,DIRECT]\n"
            + "dns: {enable: true, nameserver: [8.8.8.8], fallback: [1.1.1.1], ipv6: true}\n"
            + "clash-for-android: {append-system-dns: true}\n";
    base = base.replace("[MATCH,DIRECT]", "['MATCH,DIRECT']");
    Map<String, String> apps = Collections.singletonMap("com.example.app", "出口");
    Map<String, Object> cfg =
        ProfileConfig.mapping(
            ProfileConfig.render(base, false, true, ProfileConfig.DEFAULT_DNS, apps));
    check(cfg.get("mode").equals("rule"), "rules enabled");
    check(cfg.get("ipv6").equals(false), "IPv6 disabled");
    Map<String, Object> dns = ProfileConfig.dict(cfg.get("dns"));
    check(dns.get("ipv6").equals(false) && !dns.containsKey("fallback"), "DNS replacement");
    check(
        !ProfileConfig.dict(cfg.get("clash-for-android")).get("append-system-dns").equals(true),
        "no extra system fallback");
    check(
        ProfileConfig.list(cfg.get("rules"))
            .equals(Arrays.asList("PROCESS-NAME,com.example.app,出口",
                "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT", "MATCH,DIRECT")),
        "priority");
    Map<String, Object> ordinary =
        ProfileConfig.mapping(ProfileConfig.render(base, true, false, "", Collections.emptyMap()));
    check(
        ProfileConfig.dict(ordinary.get("dns")).get("fallback").equals(Arrays.asList("1.1.1.1")),
        "preserve subscription DNS");
    boolean bad = false;
    try {
      ProfileConfig.render(base, true, false, "", Collections.singletonMap("com.example", "gone"));
    } catch (IllegalArgumentException e) {
      bad = true;
    }
    check(bad, "missing target");
    for (boolean v6 : new boolean[] {false, true})
      for (boolean strict : new boolean[] {false, true}) {
        List<String> interfaces = new ArrayList<>();
        Routes.installAddresses(v6, (address, bits) -> interfaces.add(address + "/" + bits), interfaces::add);
        check(interfaces.equals(v6 ? Arrays.asList("172.19.0.1/30", "172.19.0.2",
                "fdfe:dcba:9876::1/126", "fdfe:dcba:9876::2")
            : Arrays.asList("172.19.0.1/30", "172.19.0.2")), "VPN builder addresses and DNS");
        List<String> routes = new ArrayList<>();
        Routes.install(v6, strict, (ip, n) -> routes.add(ip + "/" + n));
        check(contains(routes, "8.8.8.8"), "public IPv4");
        check(contains(routes, "172.19.0.2"), "virtual resolver IPv4");
        check(contains(routes, "192.168.1.1") == strict, "private IPv4");
        check(contains(routes, "2001:db8::1") == v6, "public IPv6");
        check(contains(routes, "fd12::1") == (v6 && strict), "private IPv6");
        check(contains(routes, "fdfe:dcba:9876::2") == v6, "virtual resolver IPv6");
      }
    for (String mode : Arrays.asList("rule", "global", "direct")) {
      Map<String, Object> rendered =
          ProfileConfig.mapping(
              ProfileConfig.render(
                  base,
                  false,
                  true,
                  "bogus YAML",
                  apps,
                  "Tokyo",
                  Collections.singleton("com.example.shared"),
                  mode,
                  true,
                  "出口"));
      check(mode.equals(rendered.get("mode")), "explicit mode preserved");
      List<?> rules = ProfileConfig.list(rendered.get("rules"));
      check(
          rules.contains("PROCESS-NAME," + ProfileConfig.GOOGLE + ",Tokyo") == mode.equals("rule"),
          "Google host mode");
      check(
          rules.contains("PROCESS-NAME," + ProfileConfig.GEMINI + ",Tokyo") == mode.equals("rule"),
          "Gemini mode");
      check(
          rules.contains("DOMAIN,gemini.google.com,Tokyo") == mode.equals("rule"),
          "domain fallback");
      Map<String, Object> privateDns = ProfileConfig.dict(rendered.get("dns"));
      for (String key :
          Arrays.asList(
              "nameserver", "default-nameserver", "direct-nameserver", "proxy-server-nameserver")) {
        List<?> upstream = ProfileConfig.list(privateDns.get(key));
        check(upstream.size() == 2, "encrypted upstream count");
        for (Object value : upstream) {
          java.net.URI uri = java.net.URI.create(value.toString());
          check("https".equals(uri.getScheme()), "encrypted transport");
          boolean routed = key.equals("nameserver") || key.equals("direct-nameserver");
          check(
              routed ? "出口".equals(uri.getFragment()) : uri.getFragment() == null,
              "DNS outbound / bootstrap");
        }
      }
      check(ProfileConfig.list(privateDns.get("fallback")).isEmpty(), "no plaintext fallback");
    }
    Quota plan =
        Quota.parse(
            "download=1073741824; UPLOAD = 1073741824; total=10737418240; expire=1800000000");
    check(
        plan.used() == 2147483648L && plan.headline().equals("剩余 8.00 GiB"),
        "subscription balances");
    check(Quota.parse(null).remaining() == -1, "absent quota");
    check(Quota.parse("upload=0;total=99").remaining() == -1, "incomplete usage");
    check(Quota.parse("upload=0;download=0;total=0").remaining() == -1, "unspecified total");
    check(Quota.parse("upload=-1;download=7;total=99").used() == -1, "invalid quota");
    check(
        Quota.parse("upload=9223372036854775807;download=9;total=40").remaining() == 0, "overage");
    check(Quota.parse("upload=10;download=20;total=30").headline().equals("剩余 0 GiB"), "exhausted");
    check(
        Quota.parse("upload=80;download=0;total=100").display().contains("余量较低"),
        "20 percent warning");
    check(
        Quota.parse("upload=95;download=0;total=100").display().contains("即将用尽"),
        "5 percent warning");
    check(Quota.parse("upload=100;download=0;total=100").display().contains("已用尽"), "zero warning");
    String bare = "proxies:\n  - {name: Tokyo, type: http, server: 127.0.0.1, port: 8080}\n";
    Map<String, Object> noRules = ProfileConfig.profile(bare);
    check(
        ProfileConfig.list(noRules.get("rules")).equals(Collections.singletonList("MATCH,代理节点")),
        "bare subscription selected default route");
    check(
        ProfileConfig.list(
                ProfileConfig.dict(ProfileConfig.list(noRules.get("proxy-groups")).get(0))
                    .get("proxies"))
            .equals(Collections.singletonList("Tokyo")),
        "default selector contains actual node");
    Map<String, Object> fromProvider =
        ProfileConfig.profile("proxy-providers:\n  sub: {type: inline, payload: []}\n");
    check(
        ProfileConfig.dict(ProfileConfig.list(fromProvider.get("proxy-groups")).get(0))
            .get("use")
            .equals(Collections.singletonList("sub")),
        "provider-only fallback");
    check(
        ProfileConfig.profile(bare + "rules: ['MATCH,DIRECT']\n")
            .get("rules")
            .equals(Collections.singletonList("MATCH,DIRECT")),
        "explicit direct stays direct");
    check(
        ProfileConfig.profile(
                bare + "proxy-groups: [{name: Existing, type: select, proxies: [Tokyo]}]\n")
            .get("rules")
            .equals(Collections.singletonList("MATCH,Existing")),
        "existing group receives missing rule");
    check(
        ProfileConfig.profile(bare.replace("Tokyo", "代理节点"))
            .get("rules")
            .equals(Collections.singletonList("MATCH,代理节点 2")),
        "default group avoids name collision");
    String groups =
        bare
            + "proxy-groups: [{name: WhatsApp, type: select, proxies: [DIRECT]}, {name: Main, type:"
            + " select, proxies: [Tokyo]}]\n";
    check(
        "Main"
            .equals(
                ProfileConfig.catchAllTarget(
                    ProfileConfig.profile(
                        groups + "rules: ['DOMAIN,example.com,WhatsApp','MATCH,Main']\n"))),
        "show actual default group");
    check(
        "代理节点".equals(ProfileConfig.catchAllTarget(ProfileConfig.profile(groups))),
        "multiple unrelated groups without rules need a neutral selector");
    check(
        "DIRECT"
            .equals(
                ProfileConfig.catchAllTarget(
                    ProfileConfig.profile(groups + "rules: ['MATCH,DIRECT']\n"))),
        "preserve explicit direct");
    check(
        ProfileConfig.catchAllTarget(
                ProfileConfig.profile(groups + "rules: ['DOMAIN,example.com,Main']\n"))
            .isEmpty(),
        "no assumed fallback");
    String aliased =
        "base: &group {proxies: [{name: Relay, type: vmess, ws-opts: {path: /route, headers:"
            + " {X-Token: '01', X-Route: 1:20, X-Flag: on}}}]}\n"
            + "<<: *group\n";
    String kept =
        new BenchRoute("verify")
            .attach(ProfileConfig.render(aliased, false, false, "", Collections.emptyMap()));
    check(
        kept.contains("1:20") && !kept.contains("X-Flag: true") && !kept.contains("X-Route: 80"),
        "preserve inherited VMess transport fields across all rendering stages");
    String provider =
        "proxy-providers: {sample: {type: inline, payload: [{name: P, type: vmess, ws-opts:"
            + " {headers: {X-Flag: on}}}]}}\n";
    String renderedProvider =
        new BenchRoute("verify")
            .attach(ProfileConfig.render(provider, false, false, "", Collections.emptyMap()));
    check(!renderedProvider.contains("X-Flag: true"), "preserve inline provider parameters");
    checkWebTrace();
    checkSystemDns();
    checkWebFailure();
    Traffic counter = new Traffic();
    counter.add(new long[] {1234, 5678, 32000, 66000});
    check(counter.snapshot()[1][0] == 5678 && counter.snapshot()[2][0] == 98000, "observed bytes");
    counter.clear();
    check(counter.snapshot()[0].length == 0, "traffic reset");
    System.out.println(
        "PASS: DNS overrides, rule priority, validation and all four IPv6 / strict-route"
            + " combinations.");
    System.out.println("PASS: provider migration, encrypted bootstrap budget and endpoint selection.");
    System.out.println("PASS: physical network ranking, Private DNS refresh and socket failure accounting.");
    System.out.println("PASS: node DNS wire responses, failure stages, overload and redacted diagnostics.");
    System.out.println("PASS: blocking TUN handoff, cancellation, DNS handover and detection timestamps.");
    System.out.println("PASS: VMess transport preservation, Gemini precedence and IPv6 builder boundaries.");
    System.out.println("PASS: Gemini exact domains, QUIC rule modes, explicit DIRECT and shared UID mapping.");
    System.out.println("PASS: performance settings and Android captive-portal / LAN DNS exemptions.");
    System.out.println("PASS: connection parsing, redaction, classification, search and 80-entry eviction.");
    System.out.println("PASS: chain role weighting, stable sorting and custom domain validation.");
    System.out.println("PASS: connection tracking with the Google preset disabled and session reset.");
    if (args.length >= 2 && "--emit-cross-yaml".equals(args[0]))
      java.nio.file.Files.write(java.nio.file.Paths.get(args[1]), crossYaml.getBytes(StandardCharsets.UTF_8));
    if (args.length >= 2 && "--emit-residential-yaml".equals(args[0])) {
      java.nio.file.Files.write(java.nio.file.Paths.get(args[1]), residentialYaml.getBytes(StandardCharsets.UTF_8));
      for (int i = 2; i < args.length && i - 2 < strictGlobalYaml.length; i++)
        java.nio.file.Files.write(java.nio.file.Paths.get(args[i]), strictGlobalYaml[i - 2].getBytes(StandardCharsets.UTF_8));
    }
    System.out.println("PASS: " + ASSERTIONS.get() + " assertions.");
  }

  static void checkPerformanceProfile() throws Exception {
    String source = "proxies: [{name: Tokyo, type: http, server: localhost, port: 8000}]\n"
        + "tcp-concurrent: false\nunified-delay: false\nlog-level: silent\n";
    DohBootstrap.Endpoint endpoint = DohBootstrap.race("cf", false, 1000, candidate -> true);
    for (boolean tcp : new boolean[] {false, true}) {
      for (boolean delay : new boolean[] {false, true}) {
        Map<String, Object> config = ProfileConfig.mapping(ProfileConfig.renderProfile(
            source, false, false, "", Collections.emptyMap(), "", Collections.emptySet(), "rule",
            true, "", "", endpoint, "", true, ProfileConfig.ChainConfig.DEFAULT, "", tcp, delay, false).yaml);
        check(Boolean.valueOf(tcp).equals(config.get("tcp-concurrent")), "render TCP concurrency");
        check(Boolean.valueOf(delay).equals(config.get("unified-delay")), "render unified delay");
        check("warning".equals(config.get("log-level")), "default log-level stays quiet (warning)");
        Map<String, Object> privateDns = ProfileConfig.dict(config.get("dns"));
        List<?> filter = ProfileConfig.list(privateDns.get("fake-ip-filter"));
        check("fake-ip".equals(privateDns.get("enhanced-mode"))
            && filter.containsAll(Arrays.asList(
                "connect.rom.miui.com", "conn1.oppomobile.com",
                "wifi.vivo.com.cn", "connectivitycheck.platform.hicloud.com")),
            "private DNS exempts Android captive portals from fake IP");
        check(!filter.contains("*.lan") && !filter.contains("*.local")
            && !filter.contains("+.localdomain") && !filter.contains("WORKGROUP"),
            "private DNS never forwards LAN/local hostnames to public DoH");
      }
    }
    // Live connection opt-in explicitly elevates log-level to info.
    Map<String, Object> optIn = ProfileConfig.mapping(ProfileConfig.renderProfile(
        source, false, false, "", Collections.emptyMap(), "", Collections.emptySet(), "rule",
        true, "", "", endpoint, "", true, ProfileConfig.ChainConfig.DEFAULT, "", true, true, true).yaml);
    check("info".equals(optIn.get("log-level")), "opt-in live connections enables info log level");

    // Subscription fake-ip-filter-mode: whitelist without a list must NOT be overwritten with a blacklist.
    String wlSub = "proxies: [{name: Tokyo, type: http, server: localhost, port: 8000}]\n"
        + "dns:\n  enable: true\n  enhanced-mode: fake-ip\n  fake-ip-filter-mode: whitelist\n"
        + "  nameserver: [223.5.5.5]\n";
    Map<String, Object> wlCfg = ProfileConfig.mapping(ProfileConfig.renderProfile(
        wlSub, false, false, "", Collections.emptyMap(), "", Collections.emptySet(), "rule",
        false, "", "", null, "", true, ProfileConfig.ChainConfig.DEFAULT, "", true, true, false).yaml);
    Map<String, Object> wlDns = ProfileConfig.dict(wlCfg.get("dns"));
    check("whitelist".equals(wlDns.get("fake-ip-filter-mode")) && !wlDns.containsKey("fake-ip-filter"),
        "preserve subscription fake-ip-filter-mode whitelist without injecting blacklist");
  }

  static void checkConnectionLog() {
    ConnectionLog log = new ConnectionLog();
    log.record(null);
    log.record("core started");
    log.record("[TCP] malformed");
    log.record("[TCP] 192.0.2.1:49999 --> ignored.test:443 match Match");
    check(log.summary().total == 0, "ignore unrelated and incomplete log lines");

    log.record("[TCP] 192.0.2.1:50000 (com.example.chat) --> ChatGPT.COM:443 "
        + "match Domain(chatgpt.com) using 链式容灾[链式落地 2]", 42);
    ConnectionLog.Entry ai = log.query("ai", " CHATGPT ").get(0);
    check(ai.timestampMs == 42 && "TCP".equals(ai.protocol) && "chatgpt.com".equals(ai.host)
        && "443".equals(ai.port) && "com.example.chat".equals(ai.packageName)
        && "Domain(chatgpt.com)".equals(ai.rule), "parse successful TCP route");
    check(ai.ai && ai.chained && !ai.direct && !ai.failed && ai.error.isEmpty()
        && "链式容灾[链式落地 2]".equals(ai.chain) && "链式落地 2".equals(ai.exitNode),
        "classify AI chain and nested exit");
    // Failover fallback to a backup node is NOT counted as chained.
    log.record("[TCP] 192.0.2.1:50099 --> fallback.test:443 match Match using 链式容灾[香港备用]");
    ConnectionLog.Entry fallback = log.query("all", "fallback.test").get(0);
    check(!fallback.chained && "香港备用".equals(fallback.exitNode),
        "failover to backup node is not counted as chained");
    log.clear();

    log.record("[TCP] 192.0.2.1:50000 (com.example.chat) --> ChatGPT.COM:443 "
        + "match Domain(chatgpt.com) using 链式容灾[链式落地 2]", 42);
    log.record("[UDP] 192.0.2.2:50001 --> [2001:db8::1]:53 match Match using DIRECT");
    ConnectionLog.Entry direct = log.query("direct", "IPv6").get(0);
    check("UDP".equals(direct.protocol) && "IPv6 目标".equals(direct.host) && "53".equals(direct.port)
        && direct.packageName.isEmpty() && direct.direct && !direct.ai && !direct.chained
        && log.query("all", "2001:db8").isEmpty(),
        "mask raw IPv6 destinations so IPs are never stored or searchable");
    log.record("[TCP] dial 链式落地 2 (match Domain(api.anthropic.com)) "
        + "192.0.2.3:50002 ProcessName(com.example.ai) --> api.anthropic.com:443 "
        + "error: connect 198.51.100.3:443: i/o timeout");
    ConnectionLog.Entry failure = log.query("failed", "com.example.ai").get(0);
    check(failure.failed && failure.ai && failure.chained && !failure.direct
        && "上游连接超时".equals(failure.error) && "Domain(api.anthropic.com)".equals(failure.rule)
        && "链式落地 2".equals(failure.exitNode), "classify failed chain and redact raw timeout details");
    // Global/Direct dial failure without (match ...) must not leak source IP:port or `error: ... using` into chain/exitNode.
    log.record("[TCP] dial GlobalProxy 172.19.0.1:54321 --> https://example.org/test "
        + "error: failure using SAMPLE_MARKER secret=xyzzy token=leak");
    ConnectionLog.Entry globalFail = log.query("failed", "example.org").get(0);
    check("example.org".equals(globalFail.host) && "GlobalProxy".equals(globalFail.chain)
        && "GlobalProxy".equals(globalFail.exitNode) && "上游连接失败".equals(globalFail.error)
        && !globalFail.chain.contains("172.19") && !globalFail.chain.contains("SAMPLE_MARKER")
        && log.query("all", "SAMPLE_MARKER").isEmpty() && log.query("all", "xyzzy").isEmpty(),
        "strip source addr and error using clause on dial failure, parse bare HTTPS URL, allowlist errors");
    // [::1]:443 must parse to IPv6 placeholder; dial URL hostname must not become packageName.
    log.record("[TCP] dial https://node.example.net/x 192.0.2.9:50009 --> [::1]:443 error: dial failed");
    ConnectionLog.Entry loopbackV6 = log.query("failed", "IPv6").get(0);
    check("IPv6 目标".equals(loopbackV6.host) && "443".equals(loopbackV6.port)
        && loopbackV6.packageName.isEmpty() && !loopbackV6.chain.contains("node.example.net"),
        "mask [::1]:443 and never misread dial URL host as package name");
    log.setActiveChainName("链式落地 2");
    log.record("[TCP] 192.0.2.9:50010 --> backup.test:443 match Match using 链式容灾[链式落地-备用]");
    check(!log.query("all", "backup.test").get(0).chained,
        "exact activeChainName prevents unrelated backup node starting with 链式落地 from counting as chained");
    log.setActiveChainName("");
    log.clear();

    log.record("[TCP] 192.0.2.1:50000 (com.example.chat) --> ChatGPT.COM:443 "
        + "match Domain(chatgpt.com) using 链式容灾[链式落地 2]", 42);
    log.record("[UDP] 192.0.2.2:50001 --> [2001:db8::1]:53 match Match using DIRECT");
    log.record("[TCP] dial 链式落地 2 (match Domain(api.anthropic.com)) "
        + "192.0.2.3:50002 ProcessName(com.example.ai) --> api.anthropic.com:443 "
        + "error: connect 198.51.100.3:443: i/o timeout");
    log.record("[TCP] dial GlobalProxy 172.19.0.1:54321 --> https://example.org/test "
        + "error: custom upstream secret=xyzzy token=leak");
    log.record("[TCP] 192.0.2.4:50003 --> https://demo:secret@GEMINI.GOOGLE.COM/private?token=hidden "
        + "match Match using Proxy");
    check(log.query("ai", "gemini.google.com").size() == 1
        && "gemini.google.com".equals(log.query("all", null).get(0).host)
        && log.query("all", "secret").isEmpty() && log.query("all", "hidden").isEmpty()
        && log.query("all", "/private").isEmpty(), "only retain the hostname from URL destinations");
    log.record("[TCP] dial Proxy (match Match) 192.0.2.5:50004 --> notanthropic.com:443 "
        + "error: gateway saw [2001:db8::2]:8443 and 198.51.100.7:9443");
    ConnectionLog.Entry redacted = log.query("failed", "notanthropic.com").get(0);
    check(!redacted.ai && "上游连接失败".equals(redacted.error)
        && !redacted.error.contains("2001:db8") && !redacted.error.contains("198.51.100.7"),
        "allowlist unknown errors and require a domain boundary for AI suffixes");

    ConnectionLog.Summary counts = log.summary();
    check(counts.total == 6 && counts.chained == 2 && counts.ai == 3
        && counts.direct == 1 && counts.failed == 3, "count overlapping categories");
    check(log.query("failure-unknown", null).size() == 6 && log.query(null, null).size() == 6
        && log.query(" CHAINED ", "链式落地 2").size() == 2
        && log.query("ai", "domain(chatgpt.com)").size() == 1
        && log.query("direct", "chatgpt").isEmpty(), "combine category and keyword filters");

    for (int i = 0; i < 80; i++)
      log.record("[TCP] 192.0.2.1:50000 --> sample" + i + ".test:443 match Match using Proxy", i);
    List<ConnectionLog.Entry> entries = log.query("all", "");
    check(entries.size() == 80 && "sample79.test".equals(entries.get(0).host)
        && "sample0.test".equals(entries.get(79).host)
        && entries.get(0).id > entries.get(79).id && log.query("all", "chatgpt").isEmpty(),
        "newest-first snapshot evicts oldest routes at 80");
    counts = log.summary();
    check(counts.total == 80 && counts.chained == 0 && counts.ai == 0
        && counts.direct == 0 && counts.failed == 0, "eviction decrements all counters");
    log.clear();
    check(log.summary().total == 0 && log.query("all", "").isEmpty(), "clear the buffer and summary");
  }

  static void checkChainAdvisor() {
    check("entry".equals(ChainAdvisor.recommendRole("香港 IPLC")), "recommend low-latency relay");
    check("exit".equals(ChainAdvisor.recommendRole("香港家宽")), "strong exit outweighs weak entry");
    check("entry".equals(ChainAdvisor.recommendRole("美国 IEPL")), "strong entry outweighs weak exit");
    check("exit".equals(ChainAdvisor.recommendRole("US - Native")), "recognize ASCII exit terms");
    check("".equals(ChainAdvisor.recommendRole("Plus")) && "".equals(ChainAdvisor.recommendRole("Network"))
        && "".equals(ChainAdvisor.recommendRole("relay ISP")), "match whole ASCII terms and leave ties neutral");
    List<String> nodes = Arrays.asList("Plus", "香港家宽", "东京中转", "US - Native", "SG Relay");
    check(ChainAdvisor.sortForEntry(nodes).equals(Arrays.asList(
        "东京中转", "SG Relay", "Plus", "香港家宽", "US - Native")), "stable entry-first ranking");
    check(ChainAdvisor.sortForExit(nodes).equals(Arrays.asList(
        "香港家宽", "US - Native", "Plus", "东京中转", "SG Relay")), "stable exit-first ranking");

    ChainAdvisor.DomainResult domains = ChainAdvisor.normalizeCustomDomains(
        "https://Portal.Example:8443/path?token=unused，*.AI.Example;portal.example.\n"
            + ".Local.Example；例子.测试 extra.example:443/path "
            + "http:///bad 192.0.2.4 [2001:db8::1] localhost bad_name.example -bad.example a.123");
    check(domains.valid.equals(Arrays.asList(
        "portal.example", "ai.example", "local.example", "xn--fsqu00a.xn--0zwm56d", "extra.example")),
        "clean URLs, trailing dots, ports and wildcard prefixes, normalize IDNs and deduplicate");
    check(domains.invalid.equals(Arrays.asList(
        "http:///bad", "192.0.2.4", "[2001:db8::1]", "localhost", "bad_name.example", "-bad.example", "a.123")),
        "reject malformed URLs, IP literals, single labels and illegal DNS labels");
    // Runtime ProfileConfig.ChainConfig.domains() enforces the exact same 64-domain cap as ChainAdvisor.
    StringBuilder tooMany = new StringBuilder();
    for (int i = 0; i < 65; i++) tooMany.append(i > 0 ? "," : "").append("d").append(i).append(".example");
    ProfileConfig.ChainConfig overflow = new ProfileConfig.ChainConfig(
        true, "A", "B", "gemini", true, true, "gemini", tooMany.toString());
    boolean rejectedOverflow = false;
    try {
      overflow.domains(overflow.presets());
    } catch (IllegalArgumentException expected) {
      rejectedOverflow = true;
    }
    check(rejectedOverflow, "runtime ChainConfig.domains() enforces the same 64-domain limit");
    // Shared-entry batch delay test interleaving spreads nodes across entry servers.
    Map<String, String> srvMap = LineTest.extractServerMap(
        "proxies:\n"
            + "  - {name: A1, type: vmess, server: entry-a.example, port: 443}\n"
            + "  - {name: A2, type: vmess, server: entry-a.example, port: 444}\n"
            + "  - {name: A3, type: vmess, server: entry-a.example, port: 445}\n"
            + "  - {name: B1, type: vmess, server: entry-b.example, port: 443}\n"
            + "  - {name: B2, type: vmess, server: entry-b.example, port: 444}\n"
            + "  - {name: C1, type: vmess, server: entry-c.example, port: 443}\n");
    check(LineTest.interleaveByServer(Arrays.asList("A1", "A2", "A3", "B1", "B2", "C1"), srvMap)
        .equals(Arrays.asList("A1", "B1", "C1", "A2", "B2", "A3")),
        "interleave shared-entry nodes across distinct entry servers");
  }

  static void checkRouteEventTracking() {
    RouteEvents events = new RouteEvents();
    String google = "[TCP] 192.0.2.1:50000 (com.google.android.googlequicksearchbox)"
        + " --> gemini.google.com:443 match Match using DIRECT";
    String ordinary = "[UDP] 192.0.2.1:50001 --> ordinary.test:53 match Match using DIRECT";
    events.observeMessage(ordinary);
    check(events.connectionSummary().total == 0, "disconnected callbacks are ignored");
    // Default opt-out: tracking=false records zero general connections.
    events.begin(false, false, Collections.emptySet());
    events.observeMessage(ordinary);
    check(events.connectionSummary().total == 0, "tracking stays off unless opted in");
    // Explicit opt-in: tracking=true records all connections even when Google preset is disabled.
    events.begin(false, true, Collections.emptySet());
    events.observeMessage(ordinary);
    events.observeMessage(google);
    check(events.connectionSummary().total == 2 && events.queryConnections("direct", "ORDINARY").size() == 1
        && events.recent().length == 0, "track all connections when opted in with Google preset disabled");
    events.clearConnections();
    check(events.connectionSummary().total == 0, "UI can clear during tracking");
    events.observeMessage(ordinary);
    check(events.connectionSummary().total == 1, "clear keeps tracking enabled");
    events.stopTracking();
    events.observeMessage(ordinary);
    check(events.connectionSummary().total == 0, "stopTracking immediately halts capture and clears buffer");
    events.begin(true, true, Collections.emptySet());
    check(events.connectionSummary().total == 0, "reconnect clears the previous session");
    events.observeMessage(google);
    check(events.connectionSummary().total == 1 && events.recent().length == 1,
        "Google preset retains its route observations");
    events.end();
    events.observeMessage(google);
    check(events.recent().length == 0 && events.connectionSummary().total == 0
        && events.queryConnections("all", "").isEmpty(), "disconnect clears both logs and stops tracking");
  }

  static void checkGeminiPrecedence() throws Exception {
    String base = "proxies: [{name: Relay, type: vmess, server: edge.test, port: 443,"
        + " tls: true, servername: sni.test, network: ws, ws-opts: {path: /v,"
        + " headers: {Host: host.test, Token: '007'}}}]\n"
        + "proxy-providers: {sub: {type: inline, payload: [{name: p, type: vmess, uuid: '0123'}]}}\n"
        + "proxy-groups: [{name: 谷歌服务, type: select, proxies: [Relay]}]\n"
        + "rules: ['DOMAIN-SUFFIX,googleapis.com,谷歌服务','DOMAIN-SUFFIX,google.com,谷歌服务',"
        + "'GEOSITE,google,谷歌服务','DOMAIN,ad.example,REJECT','IP-CIDR,192.0.2.1/32,REJECT-DROP,no-resolve',"
        + "'AND,((NETWORK,TCP),(DST-PORT,25)),REJECT','DOMAIN-REGEX,^sp[a,m]+$,REJECT',"
        + "'DOMAIN,ordinary.test,DIRECT','MATCH,DIRECT','DOMAIN,unreachable.test,REJECT']";
    String rendered = new BenchRoute("test").attach(ProfileConfig.render(base, false, false, "",
        Collections.singletonMap(ProfileConfig.GOOGLE, "DIRECT"), "Relay",
        Collections.singleton("com.vendor.shared"), "rule", true));
    Map<String, Object> cfg = ProfileConfig.mapping(rendered);
    for (String key : Arrays.asList("proxies", "proxy-providers"))
      check(ProfileConfig.mapping(base).get(key).equals(cfg.get(key)), "preserve " + key);
    List<?> rules = ProfileConfig.list(cfg.get("rules"));
    List<String> gemini = new ArrayList<>(Arrays.asList("PROCESS-NAME," + ProfileConfig.GEMINI + ",Relay",
        "PROCESS-NAME,com.vendor.shared,Relay"));
    for (String host : Arrays.asList("gemini.google.com", "bard.google.com",
        "generativelanguage.googleapis.com", "alkalimakersuite-pa.clients6.google.com",
        "proactivebackend-pa.googleapis.com", "robinfrontend-pa.googleapis.com",
        "assistant-s3-pa.googleapis.com", "geller-pa.googleapis.com", "aistudio.google.com",
        "makersuite.google.com", "ai.google.dev", "deepmind.google", "deepmind.com"))
      gemini.add("DOMAIN," + host + ",Relay");
    for (String rule : gemini)
      check(rules.contains(rule) && rules.indexOf(rule) < rules.indexOf("DOMAIN-SUFFIX,googleapis.com,谷歌服务"),
          "subscription shadows or misses " + rule);
    List<String> prefix = Arrays.asList("PROCESS-NAME," + ProfileConfig.GOOGLE + ",DIRECT",
        "DOMAIN,ad.example,REJECT", "IP-CIDR,192.0.2.1/32,REJECT-DROP,no-resolve",
        "AND,((NETWORK,TCP),(DST-PORT,25)),REJECT", "DOMAIN-REGEX,^sp[a,m]+$,REJECT",
        "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT");
    List<String> rest = Arrays.asList("DOMAIN-SUFFIX,googleapis.com,谷歌服务", "DOMAIN-SUFFIX,google.com,谷歌服务",
        "GEOSITE,google,谷歌服务", "DOMAIN,ordinary.test,DIRECT", "MATCH,DIRECT", "DOMAIN,unreachable.test,REJECT");
    check(rules.subList(0, prefix.size()).equals(prefix), "explicit DIRECT, subscription rejects, QUIC");
    check(rules.subList(rules.size() - rest.size(), rules.size()).equals(rest), "subscription order and fallback");
    check(rules.size() == prefix.size() + gemini.size() + rest.size(), "only scoped Gemini rules added");
  }

  static void checkQuicModes() {
    String base = "proxies: [{name: Relay, type: http}]\n"
        + "rules: ['DOMAIN,ordinary.test,DIRECT','DOMAIN,ad.test,REJECT','MATCH,DIRECT']";
    String quic = "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT";
    for (String mode : Arrays.asList("auto", "rule", "global", "direct")) {
      for (boolean block : new boolean[] {true, false}) {
        for (String target : Arrays.asList("", "Relay")) {
          List<?> rules = ProfileConfig.list(ProfileConfig.mapping(ProfileConfig.render(base, false, false, "",
              Collections.emptyMap(), target, Collections.emptySet(), mode, false, "", "", null, "", block)).get("rules"));
          boolean useRules = mode.equals("auto") || mode.equals("rule");
          check(rules.contains(quic) == (block && useRules), "QUIC toggle in " + mode);
          check(rules.contains("PROCESS-NAME,com.google.android.googlequicksearchbox,Relay")
              == (!target.isEmpty() && useRules), "Google App route in " + mode);
          if (target.isEmpty() || !useRules) {
            List<?> original = Arrays.asList("DOMAIN,ordinary.test,DIRECT", "DOMAIN,ad.test,REJECT", "MATCH,DIRECT");
            check(rules.subList(block && useRules ? 1 : 0, rules.size()).equals(original),
                "subscription priority without Gemini");
          }
        }
      }
    }
    for (String inherited : Arrays.asList("global", "direct")) {
      Map<String, Object> cfg = ProfileConfig.mapping(ProfileConfig.render("mode: " + inherited + "\n" + base,
          false, false, "", Collections.emptyMap()));
      check(inherited.equals(cfg.get("mode")) && !ProfileConfig.list(cfg.get("rules")).contains(quic),
          "QUIC preference preserves subscription mode " + inherited);
    }
  }

  static void checkPackagePairs() {
    List<Store.App> installed = Arrays.asList(
        new Store.App("Google", ProfileConfig.GOOGLE, "com.device.shared", 10123),
        new Store.App("Gemini", ProfileConfig.GEMINI, ProfileConfig.GEMINI, 1010456),
        new Store.App("Shared", "com.device.shared", "com.device.shared", 10123));
    check(RouteService.packagePairs(installed).equals("10123:com.device.shared,1010456:com.google.android.apps.bard"),
        "one canonical name per full UID in CMFA wire format");
  }

  static void checkPreferences() {
    Map<String, Object> values = new HashMap<>();
    check("auto".equals(Store.providerFrom(values)), "fresh provider");
    for (String key : Arrays.asList("active", "genericNotes1", "privateDns", "name.id")) {
      values.clear();
      values.put(key, "active".equals(key) ? "id" : true);
      check("cf".equals(Store.providerFrom(values)), "1.2.5 missing provider: " + key);
    }
    for (String key : Arrays.asList("aliDns", "aliPrivateDns")) {
      values.clear();
      values.put(key, false);
      check("cf".equals(Store.providerFrom(values)), "legacy cf " + key);
      values.put(key, true);
      check("ali".equals(Store.providerFrom(values)), "legacy ali " + key);
      for (String name : Arrays.asList("auto", "ali", "cf")) {
        values.put("privacyProvider", name);
        check(name.equals(Store.providerFrom(values)), "explicit provider wins");
      }
    }
    check(Store.legacyNote("魔戒") && Store.legacyNote("魔戒订阅") && Store.legacyNote("魔戒机场")
        && !Store.legacyNote("我的魔戒"), "only exact legacy notes migrate");
  }

  static void checkBootstrap() throws Exception {
    DohBootstrap.Endpoint selected = DohBootstrap.race("auto", true, 1000,
        e -> e.url.equals("https://[2606:4700:4700::1001]/dns-query"));
    check(selected != null && selected.provider.equals("cf"), "reachable IPv6 endpoint wins");
    for (String name : Arrays.asList("ali", "cf")) {
      List<String> v4 = DohBootstrap.ipv4Urls(name);
      DohBootstrap.Endpoint backup = DohBootstrap.race(name, false, 1000, e -> e.url.equals(v4.get(1)));
      check(DohBootstrap.runtimeUrls(backup).equals(Arrays.asList(v4.get(1), v4.get(0))),
          "IPv4 winner first with other address of " + name);
      Set<String> attempted = java.util.concurrent.ConcurrentHashMap.newKeySet();
      check(DohBootstrap.race(name, false, 500, e -> {
        attempted.add(e.provider);
        check(!e.url.contains("["), "IPv4 only candidate");
        return false;
      }) == null && attempted.equals(Collections.singleton(name)), "locked provider fails closed");
    }
    for (boolean captive : new boolean[] {true, false}) {
      try {
        DohBootstrap.select(null, null, captive, "cf", true, System.nanoTime() + 1000000L);
        throw new AssertionError("missing network accepted");
      } catch (java.io.IOException expected) {
        check(!DohBootstrap.probing && DohBootstrap.lastProvider.isEmpty()
            && DohBootstrap.error == (captive ? DohBootstrap.Error.CAPTIVE : DohBootstrap.Error.NO_NETWORK),
            "structured bootstrap failure");
      }
    }
    DohBootstrap.reset();
    long start = System.nanoTime();
    check(DohBootstrap.race("auto", false, 100, e -> {
      Thread.sleep(5000);
      return true;
    }) == null, "all probes timed out");
    check(System.nanoTime() - start < 1500000000L, "one shared budget");
    String raw = "proxies: [{name: n, type: http}]\ndns: {fallback: [system], nameserver-policy: {x: system}}";
    Map<String, Object> cfg = ProfileConfig.mapping(ProfileConfig.render(raw, true, true, "bad",
        Collections.emptyMap(), "", Collections.emptySet(), "rule", true, "", "http://localhost", selected));
    Map<String, Object> resolver = ProfileConfig.dict(cfg.get("dns"));
    for (String key : Arrays.asList("nameserver", "default-nameserver", "proxy-server-nameserver",
        "direct-nameserver")) check(Arrays.asList(selected.url, "https://1.1.1.1/dns-query", "https://1.0.0.1/dns-query").equals(resolver.get(key)), key);
    Map<String, Object> localPolicy = ProfileConfig.dict(resolver.get("nameserver-policy"));
    check(ProfileConfig.list(resolver.get("fallback")).isEmpty()
        && !localPolicy.containsKey("x")
        && "rcode://name_error".equals(localPolicy.get("*.lan"))
        && "rcode://name_error".equals(localPolicy.get("*.local"))
        && "rcode://name_error".equals(localPolicy.get("+.localdomain"))
        && "rcode://name_error".equals(localPolicy.get("WORKGROUP"))
        && localPolicy.size() == 4
        && Boolean.FALSE.equals(ProfileConfig.dict(cfg.get("clash-for-android")).get("append-system-dns")),
        "encrypted only with local NXDOMAIN policy for internal LAN names");
  }

  static void checkSelection() throws Exception {
    int wifi = RouteService.rankNetwork(false, false, false, false, false, true, 0);
    int mobile = RouteService.rankNetwork(false, false, false, false, true, false, 2);
    check(mobile < wifi, "validated mobile beats active unvalidated Wi-Fi");
    for (int i = 0; i < 4; i++)
      check(RouteService.rankNetwork(i == 0, i == 1, i == 2, i == 3, true, true, 0)
          == Integer.MAX_VALUE, "ineligible network " + i);
    SystemDns dns = new SystemDns();
    List<InetAddress> servers = Collections.singletonList(InetAddress.getByName("192.0.2.1"));
    check(dns.update(7, servers, false, false, null) != null, "first resolver install");
    check("".equals(dns.update(7, servers, false, true, null)), "opportunistic Private DNS");
    check("".equals(dns.update(7, servers, false, true, "resolver.test")), "strict Private DNS");
    check("".equals(dns.update(7, servers, false, true, "other.test")), "strict host changed");
    check(dns.update(7, servers, false, true, "other.test") == null, "identical private DNS");
    check("".equals(dns.update(7, servers, false, false, "strict.test")), "strict before validation");
    check("".equals(dns.update(8, servers, false, false, "strict.test")), "strict across handover");
    check("".equals(dns.update(8, Collections.emptyList(), false, false, "strict.test")),
        "changed underlying server set invalidates strict resolver");
    check("192.0.2.1:53".equals(dns.update(8, servers, false, false, "")), "Private DNS disabled");
  }

  static void checkDnsFailures() throws Exception {
    byte[] query = DohBootstrap.query();
    check(NodeDns.validMessage(query, false), "wire query");
    for (int rcode : new int[] {0, 2, 3}) {
      byte[] answer = query.clone();
      answer[2] = (byte) 0x81;
      answer[3] = (byte) (0x80 | rcode);
      try (NodeDns dns = new NodeDns(q -> answer, failure -> {})) {
        java.net.HttpURLConnection conn = (java.net.HttpURLConnection) new URL(dns.endpoint()).openConnection();
        conn.setDoOutput(true);
        try (java.io.OutputStream out = conn.getOutputStream()) { out.write(query); }
        check(conn.getResponseCode() == 200, "negative response HTTP status");
        try (java.io.DataInputStream in = new java.io.DataInputStream(conn.getInputStream())) {
          byte[] wire = new byte[answer.length];
          in.readFully(wire);
          check(Arrays.equals(answer, wire), "negative response bytes");
        } finally { conn.disconnect(); }
        check(dns.lastFailure().kind.name().equals(rcode == 0 ? "NODATA" : rcode == 2 ? "SERVFAIL" : "NXDOMAIN"),
            "negative response diagnostic");
      }
    }
    check(!NodeDns.validMessage(Arrays.copyOf(query, query.length - 1), false), "truncated question");
    check(!DohBootstrap.validAnswer(query, query), "DoH must answer");
    byte[] answer = Arrays.copyOf(query, query.length + 16);
    byte[] record = {(byte) 0xc0,12,0,1,0,1,0,0,0,10,0,4,(byte) 192,0,2,42};
    System.arraycopy(record, 0, answer, query.length, record.length);
    answer[2] = (byte) 0x81;
    answer[7] = 1;
    check(DohBootstrap.validAnswer(query, answer), "wire-format A response");
    DohBootstrap.Endpoint endpoint = DohBootstrap.race("ali", false, 1000, e -> true);
    okhttp3.OkHttpClient http = new okhttp3.OkHttpClient.Builder().addInterceptor(chain -> {
      okhttp3.Request request = chain.request();
      check(request.url().toString().equals(endpoint.url) && request.method().equals("POST"),
          "probe selected HTTPS endpoint via POST");
      okio.Buffer sent = new okio.Buffer();
      request.body().writeTo(sent);
      check(request.body().contentType().toString().equals("application/dns-message")
          && "application/dns-message".equals(request.header("Accept"))
          && Arrays.equals(query, sent.readByteArray()), "DNS wire request");
      return new okhttp3.Response.Builder().request(request).protocol(okhttp3.Protocol.HTTP_1_1)
          .code(200).message("OK").body(okhttp3.ResponseBody.create(
              okhttp3.MediaType.get("application/dns-message"), answer)).build();
    }).build();
    check(DohBootstrap.exchange(http, endpoint), "wire-format DoH exchange");
    answer[0] = 1;
    check(!DohBootstrap.validAnswer(query, answer), "foreign transaction");
    answer[0] = 0;
    answer[13] = 'f';
    check(!DohBootstrap.validAnswer(query, answer), "foreign question");
    check(!NodeDns.validMessage(Arrays.copyOf(answer, answer.length - 1), true), "truncated A record");
    byte[] servfail = new byte[12];
    servfail[2] = (byte) 0x80;
    servfail[3] = 2;
    check(NodeDns.validMessage(servfail, true), "SERVFAIL may omit the question");
    for (boolean captive : new boolean[] {true, false}) {
      checkBridgeFailure(q -> NodeDns.androidQuery(null, captive, q), query, 503,
          captive ? NodeDns.Kind.CAPTIVE : NodeDns.Kind.NO_NETWORK, 0);
    }
    checkBridgeFailure(q -> { throw new java.util.concurrent.TimeoutException(); }, query, 503,
        NodeDns.Kind.TIMEOUT, 0);
    checkBridgeFailure(q -> { throw new NodeDns.LookupException(NodeDns.Kind.RESOLVER, 7); },
        query, 503, NodeDns.Kind.RESOLVER, 7);
    checkBridgeFailure(q -> new byte[3], query, 503, NodeDns.Kind.INVALID, 0);
    checkBridgeFailure(q -> { throw new AssertionError("invalid query reached resolver"); },
        new byte[5], 400, NodeDns.Kind.INVALID, 0);
    checkBusyBridge();
    check(WebFailure.bootstrap(DohBootstrap.Error.UNREACHABLE, "cf").contains("改用阿里公共 DNS"),
        "locked CF advice");
    check(WebFailure.nodeDns(new NodeDns.Failure(NodeDns.Kind.CAPTIVE, 0)).contains("认证"),
        "portal login advice");
    check(WebFailure.nodeDns(new NodeDns.Failure(NodeDns.Kind.TIMEOUT, 0)).contains("查询超时"),
        "DNS timeout advice");
  }

  static void checkBridgeFailure(NodeDns.Lookup lookup, byte[] query, int status,
      NodeDns.Kind kind, int code) throws Exception {
    try (NodeDns dns = new NodeDns(lookup, failure -> {})) {
      java.net.HttpURLConnection conn = (java.net.HttpURLConnection) new URL(dns.endpoint()).openConnection();
      try {
        conn.setDoOutput(true);
        try (java.io.OutputStream out = conn.getOutputStream()) { out.write(query); }
        check(conn.getResponseCode() == status, "bridge HTTP status for " + kind);
        check(dns.lastFailure().kind == kind && dns.lastFailure().code == code, "bridge reason " + kind);
      } finally { conn.disconnect(); }
    }
  }

  static void checkBusyBridge() throws Exception {
    java.util.concurrent.CountDownLatch allBusy = new java.util.concurrent.CountDownLatch(24);
    java.util.concurrent.CountDownLatch release = new java.util.concurrent.CountDownLatch(1);
    List<Socket> clients = new ArrayList<>();
    byte[] query = DohBootstrap.query();
    try (NodeDns dns = new NodeDns(q -> {
      allBusy.countDown();
      release.await();
      return null;
    }, f -> {})) {
      URL url = new URL(dns.endpoint());
      try {
        for (int i = 0; i < 24; i++) {
          Socket socket = new Socket(url.getHost(), url.getPort());
          clients.add(socket);
          java.io.OutputStream out = socket.getOutputStream();
          out.write(("POST " + url.getPath() + " HTTP/1.1\r\nContent-Length: " + query.length
              + "\r\n\r\n").getBytes(java.nio.charset.StandardCharsets.US_ASCII));
          out.write(query);
          out.flush();
        }
        check(allBusy.await(2, java.util.concurrent.TimeUnit.SECONDS), "workers occupied");
        try (Socket extra = new Socket(url.getHost(), url.getPort())) {
          extra.setSoTimeout(2000);
          String status = new java.io.BufferedReader(new java.io.InputStreamReader(extra.getInputStream())).readLine();
          check(status.contains("503") && dns.lastFailure().kind == NodeDns.Kind.BUSY, "overload reason");
        }
      } finally {
        release.countDown();
        for (Socket client : clients) client.close();
      }
    }
  }

  static void checkSocketMarking() {
    final StringBuilder calls = new StringBuilder();
    RouteService.markSocket(17, fd -> false, fd -> { throw new AssertionError("unprotected bind"); });
    RouteService.markSocket(17, fd -> { throw new IllegalStateException(); },
        fd -> { throw new AssertionError("unprotected bind"); });
    RouteService.markSocket(17, fd -> { calls.append("P").append(fd); return true; },
        fd -> calls.append("B").append(fd));
    check("P17B17".contentEquals(calls), "protect precedes bind on original descriptor");
    RouteService.markSocket(17, fd -> true, fd -> { throw new java.io.IOException("private.test"); });
    String report = RouteService.exportDiagnostics(null);
    check(report.contains("protect 失败 2") && report.contains("bind 失败 1")
        && !report.contains("private.test"), "socket failure counters");
  }

  static void checkExport() {
    String secret = "https://private.test/123e4567-e89b-12d3-a456-426614174000?password=bad&ip=192.0.2.12";
    RouteService.detail = RouteService.ruleTarget = RouteService.liveId = RouteService.liveMode = secret;
    RouteService.active = true;
    String report = RouteService.exportDiagnostics(null);
    RouteService.liveMode = "rule";
    for (boolean block : new boolean[] {false, true}) {
      RouteService.appliedBlockQuic = block;
      check(RouteService.exportDiagnostics(null).contains("阻断 QUIC（UDP 443） " + (block ? "开启" : "关闭")),
          "diagnostics show the live QUIC setting");
    }
    RouteService.appliedTcpConcurrent = false;
    RouteService.appliedUnifiedDelay = true;
    String diagOffOn = RouteService.exportDiagnostics(null);
    check(diagOffOn.contains("性能调优 TCP并发=关闭 · 统一延迟=开启") && !diagOffOn.contains("保活=15s"),
        "diagnostics show applied performance settings without Android-unsupported keepalive claim");
    RouteService.appliedTcpConcurrent = true;
    RouteService.appliedUnifiedDelay = false;
    check(RouteService.exportDiagnostics(null).contains("性能调优 TCP并发=开启 · 统一延迟=关闭"),
        "diagnostics keep the two performance settings independent");
    RouteService.appliedUnifiedDelay = true;
    RouteService.active = false;
    check(!report.contains("private.test") && !report.contains("password") && !report.contains("123e4567")
        && !report.contains("192.0.2.12") && report.contains("protect") && report.contains("bind"),
        "allowlisted diagnostics");
    RouteService.detail = RouteService.ruleTarget = RouteService.liveId = RouteService.liveMode = "";
  }

  static void checkWebTrace() throws Exception {
    WebTrace trace = new WebTrace();
    trace.begin(1);
    trace.register(1, 44000);
    trace.resolved(1, Arrays.asList(InetAddress.getByName("198.18.1.2")));
    String example =
        "[TCP] 172.19.0.1:44000(app.lunelle.route) --> www.gstatic.com:443 match Match using"
            + " Main[US]";
    trace.observe(example.replace("44000", "44001"));
    trace.observe(example.replace("www.gstatic.com", "www.example.org"));
    trace.observe(example.replace(":443 ", ":4433 "));
    check(trace.result().isEmpty(), "ignore unrelated ports and destinations");
    trace.observe(example.replace("www.gstatic.com", "198.18.1.2"));
    check(
        "Main[US]".equals(trace.result()),
        "attribute this TLS probe by socket and resolved address");
    trace.observe(
        "[TCP] dial Primary (match Match/) 172.19.0.1:44000 --> www.gstatic.com:443 error:"
            + " 10.0.2.2:19081 connect error: dial tcp 10.0.2.2:19081: connect: network is"
            + " unreachable");
    check(
        "Primary（到出口的网络不可达）".equals(trace.result()),
        "attribute upstream failure without revealing its address");
    RouteService.nodeFailure = new NodeDns.Failure(NodeDns.Kind.TIMEOUT, 0);
    String dnsFailure = "[TCP] dial Primary (match Match/) 172.19.0.1:44000 --> www.gstatic.com:443"
        + " error: lookup private.test: server misbehaving";
    trace.observe(dnsFailure);
    check(trace.problem().contains("手机网络 DNS 查询超时") && !trace.problem().contains("private.test"),
        "attributed node DNS stage");
    trace.begin(2);
    check(trace.recentNodeIssue().isEmpty(), "old resolver event is outside this check");
    RouteService.nodeFailure = null;
    trace.register(1, 44000);
    trace.observe(example);
    check(trace.result().isEmpty(), "new check cannot inherit old sockets");
    try (Socket socket = trace.sockets(javax.net.SocketFactory.getDefault(), 2).createSocket()) {
      trace.observe(example.replace("44000", String.valueOf(socket.getLocalPort())));
      check("Main[US]".equals(trace.result()), "tag the actual local socket");
    }
    trace.clear();
    check(!trace.listening() && trace.result().isEmpty(), "clear trace on disconnect");
  }

  static void checkSystemDns() throws Exception {
    InetAddress a = InetAddress.getByName("192.0.2.53");
    InetAddress b = InetAddress.getByName("2001:db8::53");
    Inet6Address scoped =
        Inet6Address.getByAddress(null, InetAddress.getByName("fe80::123").getAddress(), 7);
    check(SystemDns.endpoint(scoped).endsWith("%7]:53"), "preserve IPv6 DNS interface");
    String v6 = SystemDns.endpoint(b);
    check(v6.startsWith("[") && new URI("dns://" + v6).getPort() == 53, "IPv6 DNS port");
    SystemDns state = new SystemDns();
    String both = "192.0.2.53:53," + v6;
    check(
        both.equals(state.update(1, Arrays.asList(a, b, a), false)),
        "deduplicated resolver endpoints");
    for (int i = 0; i < 1000; i++)
      check(
          state.update(1, i % 2 == 0 ? Arrays.asList(b, a) : Arrays.asList(a, b), false) == null,
          "duplicate network events must preserve DNS transports");
    check(both.equals(state.update(2, Arrays.asList(a, b), false)), "physical network handover");
    check(
        v6.equals(state.update(2, Collections.singleton(b), false)),
        "resolver changed on the same network");
    check(
        "".equals(state.update(2, Collections.emptyList(), false)), "clear lost system resolvers");
    check(state.update(2, Collections.emptyList(), false) == null, "no duplicate clears");
    check(
        "192.0.2.53:53".equals(state.update(2, Collections.singleton(a), false)),
        "network recovered");
    check(
        "".equals(state.update(2, Collections.singleton(a), true)),
        "private mode clears system resolvers");
    check(
        state.update(2, Collections.singleton(b), true) == null,
        "private mode ignores system DNS changes");
    check(
        "".equals(state.update(3, Collections.singleton(b), true)),
        "private DNS detects physical handover");
    check(
        "".equals(new SystemDns().update(3, Collections.singleton(a), true)), "fresh VPN session");
  }

  static void checkNodeDns() {
    String base =
        "proxies: [{name: vm, type: vmess, server: edge.example, port: 443, tls: true}]\n";
    String explicit = "proxy-server-nameserver: [tls://9.9.9.9]\nnameserver: [1.1.1.1]\n";
    String local = "http://127.0.0.1:51900/test";
    for (String raw :
        Arrays.asList(
            base,
            base + "dns: {enable: false}\n",
            base
                + "dns: {enable: true, nameserver: [rcode://name_error],"
                + " proxy-server-nameserver-policy: {edge.example: rcode://name_error}}\n")) {
      Map<String, Object> cfg =
          ProfileConfig.mapping(
              ProfileConfig.render(
                  raw,
                  false,
                  false,
                  "",
                  Collections.emptyMap(),
                  "",
                  Collections.emptySet(),
                  "rule",
                  false,
                  "",
                  local,
                  false));
      Map<String, Object> dns = ProfileConfig.dict(cfg.get("dns"));
      check(Boolean.TRUE.equals(dns.get("enable")), "node DNS survives native Android defaults");
      check(
          Collections.singletonList(local).equals(dns.get("proxy-server-nameserver")), "node DNS");
      check(
          !dns.containsKey("proxy-server-nameserver-policy"),
          "subscription cannot re-route automatic node DNS");
      check(Boolean.FALSE.equals(dns.get("ipv6")), "IPv6 remains disabled");
      check(!ProfileConfig.list(dns.get("nameserver")).contains(local), "app DNS is separate");
    }
    Map<String, Object> custom =
        ProfileConfig.mapping(
            ProfileConfig.render(
                base,
                false,
                true,
                explicit,
                Collections.emptyMap(),
                "",
                Collections.emptySet(),
                "rule",
                false,
                "",
                local,
                false));
    check(
        Collections.singletonList("tls://9.9.9.9")
            .equals(ProfileConfig.dict(custom.get("dns")).get("proxy-server-nameserver")),
        "manual node resolver priority");
    for (boolean ali : new boolean[] {true, false}) {
      Map<String, Object> secure =
          ProfileConfig.mapping(
              ProfileConfig.render(
                  base,
                  false,
                  false,
                  "",
                  Collections.emptyMap(),
                  "",
                  Collections.emptySet(),
                  "rule",
                  true,
                  "",
                  local,
                  ali));
      Map<String, Object> dns = ProfileConfig.dict(secure.get("dns"));
      for (String key :
          Arrays.asList(
              "proxy-server-nameserver", "default-nameserver", "nameserver", "direct-nameserver")) {
        List<?> resolvers = ProfileConfig.list(dns.get(key));
        check(resolvers.size() == 2, "selected encrypted resolvers");
        for (Object url : resolvers)
          check(
              url.toString().startsWith(ali ? "https://223." : "https://1."),
              "encrypted provider retained throughout");
      }
    }
  }

  static void checkPlatformBridge() {
    String raw = "proxies: [{name: n, type: http}]";
    String local = "http://127.0.0.1:43123/bridge";
    for (boolean phone : new boolean[]{false, true}) {
      for (boolean manual : new boolean[]{false, true}) {
        Map<String,Object> cfg = ProfileConfig.mapping(ProfileConfig.render(raw, false, manual,
            "nameserver: [tls://9.9.9.9, system://]\nfallback: [dhcp://system]\n",
            Collections.emptyMap(), "", Collections.emptySet(), "rule", false, "",
            phone ? local : "", null, local));
        Map<String,Object> dns = ProfileConfig.dict(cfg.get("dns"));
        check(Collections.singletonList(local).equals(dns.get("default-nameserver")), "system bootstrap");
        check((manual ? Arrays.asList("tls://9.9.9.9", local) : Collections.singletonList(local))
            .equals(dns.get("nameserver")), "system website resolver / explicit override");
        if (manual) check(Collections.singletonList(local).equals(dns.get("fallback")), "system fallback");
        check(Boolean.FALSE.equals(ProfileConfig.dict(cfg.get("clash-for-android")).get("append-system-dns")),
            "native system upstream disabled");
        check(phone == dns.containsKey("proxy-server-nameserver"), "node preference independent of platform DNS");
      }
    }
  }

  static final class FakeTun implements java.io.Closeable {
    boolean closed;
    public void close() { check(!closed, "TUN closed twice"); closed = true; }
  }

  static void checkTunHandoff() throws Exception {
    RouteService.TunSlot<FakeTun> slot = new RouteService.TunSlot<>();
    for (boolean captive : new boolean[] {false, true}) {
      FakeTun guard = new FakeTun();
      slot.prepare(true, () -> guard, () -> check(slot.held() && !guard.closed, "guard precedes teardown"));
      try {
        DohBootstrap.select(null, null, captive, "cf", false, System.nanoTime());
        throw new AssertionError("unavailable physical network accepted");
      } catch (java.io.IOException expected) {
        check(slot.held() && !guard.closed, "probe failure retains TUN");
      }
      slot.close();
      check(guard.closed && !slot.held(), "STOP after failed probe");
    }
    DohBootstrap.reset();
    FakeTun guard = new FakeTun(), formal = new FakeTun();
    slot.prepare(true, () -> guard, () -> {});
    try {
      slot.prepare(true, () -> { throw new java.io.IOException(); },
          () -> { throw new AssertionError("tore down prior session before replacement"); });
      throw new AssertionError("replacement establish failure ignored");
    } catch (java.io.IOException expected) {
      check(!guard.closed && slot.held(), "failed replacement keeps earlier guard");
    }
    slot.forward(() -> {
      check(!guard.closed, "guard must cover formal establishment");
      return formal;
    }, tun -> check(tun == formal && guard.closed && !tun.closed, "start on replacement TUN"));
    check(!slot.held() && formal.closed, "core owns duplicate after handoff");
    FakeTun failed = new FakeTun();
    try {
      slot.forward(() -> failed, tun -> { throw new java.io.IOException(); });
      throw new AssertionError("failed core start accepted");
    } catch (java.io.IOException expected) {
      check(slot.held() && !failed.closed, "keep formal TUN blocked when core cannot start");
    }
    slot.close();
  }

  static void checkLoadCancellation() throws Exception {
    Core.Result result = new Core.Result();
    try {
      result.await(20);
      throw new AssertionError("config timeout missing");
    } catch (java.util.concurrent.TimeoutException expected) {}
    java.util.concurrent.FutureTask<Boolean> wait = new java.util.concurrent.FutureTask<>(() -> {
      try { result.await(); return false; }
      catch (java.util.concurrent.CancellationException expected) { return true; }
    });
    new Thread(wait).start();
    java.util.concurrent.atomic.AtomicBoolean nativeFinished = new java.util.concurrent.atomic.AtomicBoolean();
    result.afterNativeCompletion(() -> nativeFinished.set(true));
    result.cancel();
    check(!nativeFinished.get(), "cancelling the waiter does not finish the native load");
    result.finish(null);
    check(nativeFinished.get(), "late native completion can clean up the unused configuration");
    check(wait.get(1, java.util.concurrent.TimeUnit.SECONDS), "cancelled wait ignores late completion");
    Core.Result interrupted = new Core.Result();
    Thread.currentThread().interrupt();
    try { interrupted.await(); throw new AssertionError("interrupt ignored"); }
    catch (InterruptedException expected) {}
    Core.Result done = new Core.Result();
    done.finish(null);
    done.await(0);
  }

  static int bridgeStatus(NodeDns dns, byte[] wire) throws Exception {
    HttpURLConnection connection = (HttpURLConnection) new URL(dns.endpoint()).openConnection();
    connection.setReadTimeout(2500);
    try {
      connection.setDoOutput(true);
      try (java.io.OutputStream out = connection.getOutputStream()) { out.write(wire); }
      return connection.getResponseCode();
    } finally { connection.disconnect(); }
  }

  static void checkStaleLookup() throws Exception {
    java.util.concurrent.CountDownLatch entered = new java.util.concurrent.CountDownLatch(1);
    java.util.concurrent.CountDownLatch release = new java.util.concurrent.CountDownLatch(1);
    byte[] query = DohBootstrap.query();
    try (NodeDns dns = new NodeDns(q -> {
      entered.countDown();
      if (!release.await(2, java.util.concurrent.TimeUnit.SECONDS)) throw new AssertionError("test latch");
      byte[] answer = q.clone();
      answer[2] = (byte)0x81;
      return answer;
    }, f -> {})) {
      java.util.concurrent.FutureTask<Integer> response =
          new java.util.concurrent.FutureTask<>(() -> bridgeStatus(dns, query));
      new Thread(response).start();
      check(entered.await(2, java.util.concurrent.TimeUnit.SECONDS), "query entered old network");
      dns.invalidateInFlight();
      release.countDown();
      check(response.get(2, java.util.concurrent.TimeUnit.SECONDS) == 503
          && dns.lastFailure().kind == NodeDns.Kind.NETWORK_CHANGED, "discard late old-network answer");
      check(bridgeStatus(dns, query) == 200, "new generation can resolve");
    } finally { release.countDown(); }
    byte[] tc = query.clone();
    tc[2] = (byte)0x83;
    byte[] referral = Arrays.copyOf(query, query.length + 13);
    referral[2] = (byte)0x81;
    referral[9] = 1;
    byte[] ns = {(byte)0xc0,12,0,2,0,1,0,0,0,1,0,1,0};
    System.arraycopy(ns, 0, referral, query.length, ns.length);
    for (byte[] answer : Arrays.asList(tc, referral)) {
      try (NodeDns dns = new NodeDns(q -> answer.clone(), f -> {})) {
        check(bridgeStatus(dns, query) == 200 && dns.lastFailure() == null, "TC/referral is not NODATA");
      }
    }
  }

  static void checkDetectionTimes() throws Exception {
    VpnCheck checkRun = new VpnCheck(null);
    long before = System.currentTimeMillis();
    synchronized (checkRun) {
      checkRun.start();
      NodeDns.Failure failure = new NodeDns.Failure(NodeDns.Kind.TIMEOUT, 0);
      check(before <= checkRun.startedAtMs && checkRun.startedAtMs <= failure.atMs
          && failure.atMs <= System.currentTimeMillis(), "DNS failure and web check use wall time");
      checkRun.reset();
    }
  }

  private static Map<String, Object> renderChain(String source, boolean enabled, String entry,
      String exit, String scope, boolean optimizeMux, boolean failover, String presets,
      String domains) {
    return ProfileConfig.mapping(renderChainYaml(source, enabled, entry, exit, scope, optimizeMux,
        failover, presets, domains));
  }

  private static String renderChainYaml(String source, boolean enabled, String entry, String exit,
      String scope, boolean optimizeMux, boolean failover, String presets, String domains) {
    ProfileConfig.ChainConfig chain = new ProfileConfig.ChainConfig(enabled, entry, exit,
        scope, optimizeMux, failover, presets, domains);
    return ProfileConfig.render(source, false, false, "", Collections.emptyMap(), "",
        Collections.emptySet(), "rule", false, "", "", (DohBootstrap.Endpoint) null, "", true,
        chain, "");
  }

  private static Map<String, Object> chainMember(Map<String, Object> config, String key, String name) {
    for (Object item : ProfileConfig.list(config.get(key))) {
      Map<String, Object> candidate = ProfileConfig.dict(item);
      if (name.equals(candidate.get("name"))) return candidate;
    }
    throw new AssertionError("missing " + key + " member: " + name);
  }

  static void checkChainedProxy() throws Exception {
    String source = "transport: &transport\n"
        + "  type: ss\n  server: exit.example\n  port: 443\n  cipher: aes-128-gcm\n"
        + "  password: 0007\n  smux: {enabled: false, protocol: h2mux}\n"
        + "proxies:\n"
        + "  - {name: entry, type: socks5, server: entry.example, port: 1080}\n"
        + "  - {name: exit, <<: *transport}\n"
        + "  - {name: other, type: http, server: other.example, port: 8080}\n"
        + "proxy-groups:\n"
        + "  - {name: primary, type: select, proxies: [other, exit]}\n"
        + "  - {name: primary-alternative, type: select, proxies: [other]}\n"
        + "  - {name: hop, type: select, proxies: [entry]}\n"
        + "  - {name: local, type: select, proxies: [DIRECT, REJECT]}\n"
        + "  - {name: automatic, type: select, include-all-proxies: true, exclude-filter: old}\n"
        + "  - {name: 链式落地, type: select, proxies: [DIRECT], hidden: true}\n"
        + "  - {name: 链式容灾, type: select, proxies: [DIRECT], hidden: true}\n"
        + "sub-rules:\n  nested: ['DOMAIN,remote.example,primary', 'MATCH,DIRECT']\n"
        + "rules:\n  - DOMAIN,chatgpt.com,primary\n  - DOMAIN,deny.example,REJECT\n"
        + "  - IP-CIDR,192.0.2.0/24,local,no-resolve\n  - SUB-RULE,(NETWORK,TCP),nested\n"
        + "  - FINAL,primary\n  - DOMAIN,unreachable.example,REJECT-DROP\n";
    String yaml = renderChainYaml(source, true, "hop", "exit", "gemini", true, true,
        "gemini,chatgpt,claude", " ChatGPT.COM., Sample.Example\nextra.example ");
    Map<String, Object> ai = ProfileConfig.mapping(yaml);
    Map<String, Object> clone = chainMember(ai, "proxies", "链式落地 2");
    check("hop".equals(clone.get("dialer-proxy")) && !clone.containsKey("smux"), "chain uses native dialer and strips cloned SMUX");
    check("exit.example".equals(clone.get("server")) && yaml.split("0007", -1).length == 3,
        "merged credentials retain their source spelling in both transports");
    Map<String, Object> received = chainMember(ai, "proxies", "exit");
    check(received.containsKey("smux") && !received.containsKey("dialer-proxy"), "original exit preserved");
    Map<String, Object> fallback = chainMember(ai, "proxy-groups", "链式容灾 2");
    check("fallback".equals(fallback.get("type")) && Integer.valueOf(60).equals(fallback.get("interval"))
        && "https://www.gstatic.com/generate_204".equals(fallback.get("url"))
        && Arrays.asList("链式落地 2", "primary").equals(fallback.get("proxies")), "native fallback uses primary");
    List<?> aiRules = ProfileConfig.list(ai.get("rules"));
    check(aiRules.subList(0, 2).equals(Arrays.asList("DOMAIN,deny.example,REJECT",
        "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT")), "reachable rejects then QUIC before chain rules");
    check(aiRules.stream().noneMatch(rule -> String.valueOf(rule).startsWith("PROCESS-NAME,")),
        "AI scope does not send unrelated requests from Google apps through the chain");
    List<String> exact = new ArrayList<>();
    for (Object rule : aiRules) {
      String text = String.valueOf(rule);
      if (text.startsWith("DOMAIN,") && text.endsWith(",链式容灾 2")) exact.add(text.split(",")[1]);
    }
    check(exact.equals(Arrays.asList("gemini.google.com", "bard.google.com", "generativelanguage.googleapis.com",
        "alkalimakersuite-pa.clients6.google.com", "proactivebackend-pa.googleapis.com",
        "robinfrontend-pa.googleapis.com", "assistant-s3-pa.googleapis.com", "geller-pa.googleapis.com",
        "aistudio.google.com", "makersuite.google.com", "ai.google.dev", "deepmind.google", "deepmind.com",
        "chatgpt.com", "chat.openai.com", "api.openai.com", "auth0.openai.com", "oaistatic.com", "oaiusercontent.com",
        "claude.ai", "api.anthropic.com", "anthropic.com", "sample.example", "extra.example")), "exact AI and custom domains");
    check(aiRules.indexOf("DOMAIN,chatgpt.com,链式容灾 2") < aiRules.indexOf("DOMAIN,chatgpt.com,primary")
        && aiRules.get(aiRules.size() - 1).equals("DOMAIN,unreachable.example,REJECT-DROP")
        && aiRules.contains("MATCH,primary") && "primary".equals(ProfileConfig.catchAllTarget(ai)),
        "AI rules precede ordinary rules and keep a valid Mihomo subscription fallback");
    Map<String, Object> attached = ProfileConfig.mapping(new BenchRoute("chain-checks").attach(yaml));
    check(clone.equals(chainMember(attached, "proxies", "链式落地 2")), "chain survives benchmark listener attachment");

    Map<String, Object> all = renderChain(source, true, "entry", "exit", "all", false, false, "gemini", "");
    check(chainMember(all, "proxies", "链式落地 2").containsKey("smux"), "optional SMUX optimization");
    check(ProfileConfig.list(all.get("rules")).equals(Arrays.asList("DOMAIN,deny.example,REJECT",
        "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT", "DOMAIN,chatgpt.com,链式落地 2",
        "IP-CIDR,192.0.2.0/24,local,no-resolve", "SUB-RULE,(NETWORK,TCP),nested", "NETWORK,UDP,REJECT", "MATCH,链式落地 2",
        "DOMAIN,unreachable.example,REJECT-DROP")), "all scope redirects proxy actions and keeps local routes");
    check(ProfileConfig.dict(all.get("sub-rules")).get("nested").equals(Arrays.asList(
        "DOMAIN,remote.example,链式落地 2", "MATCH,DIRECT")), "all scope applies to sub-rules");
    Map<String, Object> allFallback = renderChain(source, true, "entry", "exit", "all", true, true, "gemini", "");
    check("链式容灾 2".equals(ProfileConfig.catchAllTarget(allFallback)), "all scope uses the configured failover");
    String explicitGlobal = source.replace("proxy-groups:\n", "proxy-groups:\n"
        + "  - {name: GLOBAL, type: select, include-all-proxies: true, proxies: [primary]}\n");
    ProfileConfig.Rendered global = ProfileConfig.renderProfile(explicitGlobal, false, false, "",
        Collections.emptyMap(), "", Collections.emptySet(), "global", false, "", "", null, "", true,
        new ProfileConfig.ChainConfig(true, "entry", "exit", "all", true, true, "gemini", ""), "");
    Map<String, Object> globalConfig = ProfileConfig.mapping(global.yaml);
    check("global".equals(globalConfig.get("mode")) && "链式容灾 2".equals(global.globalChainTarget)
        && Arrays.asList("primary", "链式容灾 2").equals(chainMember(globalConfig,
            "proxy-groups", "GLOBAL").get("proxies")), "global mode selects all-scope failover explicitly");

    Map<String, Object> selective = renderChain(source, true, "hop", "exit", "select", true, true,
        "gemini,claude", "sample.example");
    check(ProfileConfig.list(selective.get("rules")).equals(ProfileConfig.list(renderChain(source,
        false, "", "", "gemini", true, true, "gemini", "").get("rules"))), "select scope does not override subscribed rules");
    check(Arrays.asList("other", "链式容灾 2").equals(chainMember(selective, "proxy-groups",
        "primary-alternative").get("proxies")), "select scope exposes the chain in safe selectors");
    check(Arrays.asList("other", "exit").equals(chainMember(selective, "proxy-groups", "primary").get("proxies"))
        && Collections.singletonList("entry").equals(chainMember(selective, "proxy-groups", "hop").get("proxies"))
        && "old`^链式落地 2$".equals(chainMember(selective, "proxy-groups", "automatic").get("exclude-filter")),
        "select scope keeps upstream and fallback dependencies safe");
    String provider = source.replace("proxy-groups:\n", "proxy-providers:\n"
        + "  upstream: {type: inline, payload: []}\nproxy-groups:\n"
        + "  - {name: subscription, type: select, use: [upstream]}\n");
    Map<String, Object> viaProvider = renderChain(provider, true, "entry", "exit", "select", true,
        false, "gemini", "");
    check(Arrays.asList("subscription · 订阅默认", "链式落地 2").equals(chainMember(viaProvider,
        "proxy-groups", "subscription").get("proxies")) && Boolean.TRUE.equals(chainMember(viaProvider,
        "proxy-groups", "subscription · 订阅默认").get("hidden")), "provider selector retains its default");

    Map<String, Object> claude = renderChain(source, true, "entry", "exit", "gemini", true, false,
        "claude", "only.example");
    List<?> claudeRules = ProfileConfig.list(claude.get("rules"));
    check(claudeRules.contains("DOMAIN,only.example,链式落地 2") && claudeRules.contains("DOMAIN,claude.ai,链式落地 2")
        && !claudeRules.contains("DOMAIN,gemini.google.com,链式落地 2"), "only selected AI presets use the chain");
    Map<String, Object> noPrimary = renderChain(source.replace("FINAL,primary", "FINAL,DIRECT"),
        true, "entry", "exit", "gemini", true, true, "gemini", "");
    check(Arrays.asList("链式落地 2", "exit").equals(chainMember(noPrimary, "proxy-groups",
        "链式容灾 2").get("proxies")), "fallback can use the original exit");

    checkInvalidChain(source, "exit", "exit");
    checkInvalidChain(source, "entry", "primary");
    checkInvalidChain(source, "entry", "DIRECT");
    checkInvalidChain(source, "entry", "REJECT");
    checkInvalidChain(source, "primary", "exit");
    checkInvalidChain(source, "automatic", "exit");
    checkInvalidChain(source.replace("proxies: [entry]", "proxies: [primary]"), "hop", "exit");
    checkInvalidChain(source.replace("proxies: [entry]", "proxies: [hop]"), "hop", "exit");
    checkInvalidChain(source.replace("name: exit, <<: *transport", "name: exit, dialer-proxy: primary, <<: *transport"),
        "entry", "exit");
    checkInvalidChain(provider.replace("payload: []", "override: {dialer-proxy: exit}, payload: []"),
        "subscription", "exit");
    checkInvalidChain(source.replace("name: other, type: http", "name: entry, type: http"), "entry", "exit");
    checkChainPreferences();
    System.out.println("PASS: chained proxy scopes, native dialer and fallback, SMUX, exact AI domains and cycle checks.");
  }

  private static void checkInvalidChain(String source, String entry, String exit) {
    try {
      renderChain(source, true, entry, exit, "gemini", true, true, "gemini", "");
    } catch (IllegalArgumentException expected) {
      return;
    }
    throw new AssertionError("invalid chain accepted: " + entry + " -> " + exit);
  }

  private static void checkChainPreferences() {
    Map<String, Object> values = new HashMap<>();
    values.put("chain.profileA.enabled", true);
    values.put("chain.profileA.entry", "hop");
    values.put("chain.profileA.exit", "exit");
    values.put("chain.profileA.scope", "select");
    values.put("chain.profileA.optimizeMux", false);
    values.put("chain.profileA.failover", false);
    values.put("chain.profileA.strictNoFallback", true);
    values.put("chain.profileA.aiPresets", "gemini,chatgpt");
    values.put("chain.profileA.customDomains", "sample.example\nextra.example");
    ProfileConfig.ChainConfig configured = Store.readChainConfig(values, "profileA");
    check(configured.enabled && "hop".equals(configured.entry) && "exit".equals(configured.exit)
        && "select".equals(configured.scope) && !configured.optimizeMux && !configured.failover
        && configured.strictNoFallback
        && "gemini,chatgpt".equals(configured.aiPresets)
        && "sample.example\nextra.example".equals(configured.customDomains), "read all saved chain fields");
    ProfileConfig.ChainConfig defaults = Store.readChainConfig(values, "profileB");
    check(!defaults.enabled && defaults.entry.isEmpty() && defaults.exit.isEmpty()
        && "gemini".equals(defaults.scope) && defaults.optimizeMux && defaults.failover
        && !defaults.strictNoFallback
        && "gemini".equals(defaults.aiPresets) && defaults.customDomains.isEmpty(), "isolated profile defaults");
  }

  private static void checkResidentialParsing() {
    ResidentialProxy.Node plain = ResidentialProxy.parseLine("192.0.2.10:1080:owner:p:a:ss", null, null);
    check("socks5".equals(plain.protocol) && "192.0.2.10".equals(plain.server) && plain.port == 1080
        && "owner".equals(plain.username) && "p:a:ss".equals(plain.password), "plain residential credentials");
    check("静态住宅 · 192.0.*.*:1080".equals(plain.name), "default name masks the residential endpoint");
    ResidentialProxy.BatchResult invalid = ResidentialProxy.parseBatch(
        "# comment\n192.0.2.10:misplacedSecret:owner:pass\nsecretScheme://host:1080\n"
            + "secret/password:1080#secretRemark", null, null);
    check(invalid.errors.equals(Arrays.asList("第 2 行：端口无效", "第 3 行：住宅 IP 协议不受支持",
        "第 4 行：住宅 IP 主机包含非法字符（空格、逗号、控制字符或路径斜杠）。")),
        "bad batch rows never echo a host, scheme, credential or remark");
    ResidentialProxy.BatchResult oversized = ResidentialProxy.parseBatch(
        " ".repeat(32769), null, null);
    check(oversized.nodes.isEmpty() && oversized.errors.equals(
        Collections.singletonList("输入过长（最多 32,768 个字符）")), "oversized batch returns a safe error");
    ResidentialProxy.Node socks = ResidentialProxy.parseLine(
        "socks5://owner:p%3Ass@[2001:db8::1]:1080#Residential", null, null);
    check("socks5".equals(socks.protocol) && "2001:db8::1".equals(socks.server)
        && "p:ss".equals(socks.password) && "Residential".equals(socks.name), "SOCKS URI with IPv6");
    ResidentialProxy.Node http = ResidentialProxy.parseLine("http://owner:pass@home.example:8080", null, null);
    Map<String, Object> httpMap = ResidentialProxy.toMihomoMap(http, "Home HTTP");
    check("http".equals(httpMap.get("type")) && !httpMap.containsKey("tls")
        && Boolean.FALSE.equals(httpMap.get("udp")), "plain HTTP transport");
    ResidentialProxy.Node https = ResidentialProxy.parseLine("https://owner:pass@home.example:443", null, null);
    Map<String, Object> httpsMap = ResidentialProxy.toMihomoMap(https, "Home HTTPS");
    check("http".equals(httpsMap.get("type")) && Boolean.TRUE.equals(httpsMap.get("tls"))
        && Boolean.FALSE.equals(httpsMap.get("udp")), "HTTPS maps to TLS HTTP");
    ResidentialProxy.Node flags = new ResidentialProxy.Node("id", "带备注", "socks5", "home.example",
        1080, "user\\name", "密:码", true, true, true, "双ISP家宽", "多行\n备注\t内容");
    String saved = ResidentialProxy.serializeList(Arrays.asList(plain, socks, http, https, flags));
    List<ResidentialProxy.Node> restored = ResidentialProxy.deserializeList(saved);
    check(restored.size() == 5 && plain.id.equals(restored.get(0).id) && "p:a:ss".equals(restored.get(0).password)
        && flags.note.equals(restored.get(4).note) && flags.username.equals(restored.get(4).username)
        && restored.get(4).udp && restored.get(4).tls && restored.get(4).skipCertVerify
        && saved.equals(ResidentialProxy.serializeList(restored)), "residential persistence round trip");
    System.out.println("PASS: residential input formats and persistence round trip.");
  }

  private static String checkCrossProfile() throws Exception {
    String active = "proxies:\n"
        + "  - {name: IPRoyal-US, type: http, server: 127.0.0.1, port: 8080}\n"
        + "  - {name: 链式落地, type: http, server: 127.0.0.1, port: 8081}\n"
        + "proxy-groups:\n  - {name: Main, type: select, proxies: [IPRoyal-US]}\n"
        + "  - {name: Auto, type: select, include-all-proxies: true, exclude-filter: old}\n"
        + "rules: ['MATCH,Main']\n"
        + "dns: {enable: true, nameserver: ['https://1.1.1.1/dns-query#Main'],"
        + " proxy-server-nameserver: ['https://1.1.1.1/dns-query#RULES']}\n";
    String foreign = "base: &base {type: socks5, server: home.example, port: 1080, username: 000007,"
        + " password: 001234567890123456789012345, udp: true}\nproxies:\n"
        + "  - {name: IPRoyal-US, <<: *base}\n  - {name: duplicate, <<: *base, password: other}\n"
        + "  - {name: TLS, type: http, server: example.org, port: 443, tls: true,"
        + " skip-cert-verify: true, password: 'a:b#c'}\n"
        + "  - {name: 外部依赖, <<: *base, dialer-proxy: Main}\n"
        + "  - {name: 套餐到期：长期有效, <<: *base}\n  - {name: bypass, type: direct}\n"
        + "  - {name: Transit, type: trojan, server: unused.invalid, port: 443, password: 000123,"
        + " network: ws, ws-opts: {path: /abc, headers: {Token: 000000000077}}}\n";
    ResidentialProxy.BatchResult parsed = ResidentialProxy.parseBatch(foreign, null, null);
    check(parsed.nodes.size() == 2 && parsed.errors.size() == 1, "extract YAML and deduplicate by account");
    ResidentialProxy.Node first = parsed.nodes.get(0), second = parsed.nodes.get(1);
    check("000007".equals(first.username) && "001234567890123456789012345".equals(first.password)
        && first.udp && "https".equals(second.protocol) && second.tls && second.skipCertVerify
        && !second.udp && "a:b#c".equals(second.password), "credentials and TLS flags");
    check(ResidentialProxy.uniqueNodes(parsed.nodes, parsed.nodes).isEmpty(), "repeat import is a no-op");
    check(!ResidentialProxy.parseBatch("proxies: [password: unsafe-token", null, null)
        .errors.toString().contains("unsafe-token"), "safe malformed YAML error");
    Map<String, String> profiles = new LinkedHashMap<>();
    profiles.put("missing", "Missing");
    profiles.put("broken", "Broken");
    profiles.put("b", "Home");
    List<ProfileConfig.ProfileExit> catalog = Store.catalog(profiles, id -> {
      if ("missing".equals(id)) throw new java.io.IOException();
      return "broken".equals(id) ? "proxies: [" : foreign;
    });
    check(catalog.size() == 4 && catalog.get(0).matches("b", "IPRoyal-US")
        && catalog.get(0).residential && !catalog.get(3).residential
        && catalog.stream().allMatch(e -> e.source == null && e.proxy == null),
        "damaged files, fake nodes and foreign dependencies skipped, metadata only");
    List<String> fake = Arrays.asList("剩余流量：172.25 GB", "套餐到期：长期有效", "过滤掉14条线路",
        "重置", "官网", "网址", "公告", "Traffic", "Expires");
    List<String> mixed = new ArrayList<>(fake);
    mixed.addAll(Arrays.asList("家庭", "HK 中转", "普通"));
    check(ChainAdvisor.automaticEntries(mixed, Collections.singleton("家庭"))
        .equals(Arrays.asList("HK 中转", "普通")), "automatic relay selection excludes information and home");
    check(ChainAdvisor.sortForEntry(mixed).subList(3, mixed.size()).equals(fake)
        && ChainAdvisor.sortForExit(mixed).subList(3, mixed.size()).equals(fake), "information ranks last");

    Map<String, Object> prefs = new HashMap<>();
    prefs.put("chain.a.enabled", true);
    prefs.put("chain.a.strictNoFallback", true);
    prefs.put("chain.a.entry", "IPRoyal-US");
    prefs.put("chain.a.exitProfileId", "b");
    prefs.put("chain.a.exitProxyName", "IPRoyal-US");
    ProfileConfig.ChainConfig saved = Store.readChainConfig(prefs, "a");
    ProfileConfig.ProfileExit choice = ProfileConfig.resolveProfileExit("b", "IPRoyal-US", foreign);
    ProfileConfig.ChainConfig chain = saved.resolve(choice, null);
    ProfileConfig.Rendered rendered = renderResidential(active, chain, Collections.emptyList(), "rule", true);
    Map<String, Object> conf = ProfileConfig.mapping(rendered.yaml);
    Map<String, Object> exit = chainMember(conf, "proxies", "链式落地 2");
    check(rendered.isResidentialExit && rendered.residentialExitId.isEmpty() && rendered.residentialGuard
        && "silent".equals(conf.get("log-level")) && ProfileConfig.list(conf.get("proxies")).size() == 3
        && "home.example".equals(exit.get("server")) && "IPRoyal-US".equals(exit.get("dialer-proxy"))
        && !rendered.yaml.contains("unused.invalid") && rendered.yaml.contains("001234567890123456789012345")
        && rendered.yaml.contains("000007"), "same name resolves by source, only selected original transport injected");
    check(ProfileConfig.list(conf.get("rules")).containsAll(ResidentialProxy.STUN_BLOCK_RULES)
        && ProfileConfig.list(conf.get("rules")).contains("DOMAIN,gemini.google.com,链式落地 2")
        && !rendered.yaml.contains("链式容灾")
        && String.valueOf(chainMember(conf, "proxy-groups", "Auto").get("exclude-filter")).contains("链式落地 2")
        && ProfileConfig.dict(conf.get("dns")).get("proxy-server-nameserver")
            .equals(Collections.singletonList("https://1.1.1.1/dns-query")), "strict guard, bootstrap and exclusion");
    String inline = "proxy-providers: {flat: {type: inline, payload: [{name: Flat, type: socks5,"
        + " server: example.org, port: 80, password: 0009}]}}";
    ProfileConfig.ChainConfig flat = saved.withProfileExit("b", "Flat")
        .resolve(ProfileConfig.resolveProfileExit("b", "Flat", inline), null);
    check(renderResidential(active, flat, Collections.emptyList(), "rule", true).yaml.contains("0009")
        && ResidentialProxy.parseBatch(inline, null, null).nodes.get(0).password.equals("0009"),
        "self-contained inline provider transport and YAML import");
    String numeric = "proxies: [{name: 710, type: socks5, server: 127.0.0.1, port: 1080,"
        + " username: True, password: null, udp: false}]";
    ProfileConfig.ChainConfig numericChain = saved.withProfileExit("b", "710")
        .resolve(ProfileConfig.resolveProfileExit("b", "710", numeric), null);
    String numericYaml = renderResidential(active, numericChain, Collections.emptyList(), "rule", true).yaml;
    Map<String, Object> numericProxy = chainMember(ProfileConfig.mapping(new BenchRoute("numeric").attach(numericYaml)),
        "proxies", "链式落地 2");
    check("True".equals(numericProxy.get("username")) && "null".equals(numericProxy.get("password"))
        && Boolean.FALSE.equals(numericProxy.get("udp")) && Integer.valueOf(1080).equals(numericProxy.get("port")),
        "numeric node names and text credentials survive runtime assembly with native transport types");
    ResidentialProxy.Node numericHome = ResidentialProxy.parseBatch(numeric, null, null).nodes.get(0);
    check("710".equals(numericHome.name) && "True".equals(numericHome.username) && "null".equals(numericHome.password),
        "YAML paste keeps numeric names and ambiguous credentials");
    ProfileConfig.ChainConfig transit = saved.withProfileExit("b", "Transit")
        .resolve(ProfileConfig.resolveProfileExit("b", "Transit", foreign), null);
    String transport = renderResidential(active, transit, Collections.emptyList(), "rule", true).yaml;
    check(transport.contains("000123") && transport.contains("000000000077")
        && !transport.contains("home.example"), "preserve nested transport scalar");
    ProfileConfig.Rendered direct = ProfileConfig.renderProfile(active, false, false, "", Collections.emptyMap(),
        "IPRoyal-US", Collections.emptySet(), "rule", false, "", "", null, "", true,
        ProfileConfig.ChainConfig.DEFAULT.resolve(null, choice), "", true, true, true, Collections.emptyList(), true);
    check(direct.yaml.contains("DOMAIN,gemini.google.com,跨配置落地") && direct.yaml.contains("000007")
        && !direct.yaml.contains("dialer-proxy"), "direct cross-profile Gemini target");
    check(ProfileConfig.resolveProfileExit("b", "IPRoyal-US", foreign.replace("IPRoyal-US", "renamed")) == null
        && ProfileConfig.resolveProfileExit("b", "IPRoyal-US", foreign.replace("duplicate", "IPRoyal-US")) == null,
        "removed or ambiguous source exit cannot be resolved");
    for (ProfileConfig.ProfileExit missing : Arrays.asList(null, ProfileConfig.resolveProfileExit("c", "IPRoyal-US", foreign))) {
      ProfileConfig.ChainConfig unresolved = saved.resolve(missing, null);
      check(ProfileConfig.strictResidentialMissing(unresolved), "missing strict exit requests a blocking tunnel");
      try {
        renderResidential(active, unresolved, Collections.emptyList(), "rule", true);
        throw new AssertionError("local namesake must never substitute for missing source");
      } catch (IllegalArgumentException expected) {
        check(ProfileConfig.PROFILE_EXIT_DELETED.equals(expected.getMessage()), "strict failure is redacted");
      }
    }
    prefs.put("chain.a.strictNoFallback", false);
    ProfileConfig.ChainConfig loose = Store.readChainConfig(prefs, "a").resolve(null, null);
    check(!loose.enabled && renderResidential(active, loose, Collections.emptyList(), "rule", true)
        .chainNodeName.isEmpty(), "non-strict missing exit disables chaining");
    System.out.println("PASS: cross-profile exits, identity, strict deletion, YAML import and relay filtering.");
    return new BenchRoute("cross-check").attach(rendered.yaml);
  }

  private static String checkResidentialRuntime() throws Exception {
    String source = "transport: &hop {type: socks5, server: 192.0.2.21, port: 1080, password: 0007}\n"
        + "proxies:\n  - {name: Relay, <<: *hop}\n  - {name: Home, <<: *hop}\n"
        + "proxy-providers:\n  Home 2: {type: inline, payload: [{name: Home 3, <<: *hop}]}\n"
        + "proxy-groups:\n"
        + "  - {name: Home 4, type: select, proxies: [Relay]}\n"
        + "  - {name: Automatic, type: select, include-all-proxies: true, exclude-filter: old}\n"
        + "rules: ['MATCH,Home 4']\n";
    ResidentialProxy.Node home = ResidentialProxy.parseLine(
        "socks5://test:pass%3Aword@home.example:1080#Home", null, null);
    List<ResidentialProxy.Node> residential = Collections.singletonList(home);
    check(ProfileConfig.resolvedResidentialNames(source, residential).equals(Collections.singleton("Home 5"))
        && ProfileConfig.chainExits(source, residential).equals(Arrays.asList("Relay", "Home", "Home 5")),
        "catalog avoids static proxies, provider names, provider payload names and group names");
    ProfileConfig.ChainConfig strict = new ProfileConfig.ChainConfig(true, "Relay", home.id, "all",
        true, true, "", "", true);
    String yaml = renderResidential(source, strict, residential, "rule", true).yaml;
    Map<String, Object> config = ProfileConfig.mapping(yaml);
    Map<String, Object> original = chainMember(config, "proxies", "Home");
    Map<String, Object> injected = chainMember(config, "proxies", "Home 5");
    Map<String, Object> chained = chainMember(config, "proxies", "链式落地");
    check("192.0.2.21".equals(original.get("server")) && yaml.contains("0007")
        && yaml.contains("&hop") && yaml.contains("*hop"), "subscription scalars and aliases survive injection");
    check("home.example".equals(injected.get("server")) && "pass:word".equals(injected.get("password"))
        && !injected.containsKey("dialer-proxy") && "Relay".equals(chained.get("dialer-proxy"))
        && injected.get("server").equals(chained.get("server")), "injected residential exit is cloned with a dialer");
    check(ProfileConfig.mapping(new BenchRoute("residential-checks").attach(yaml)).get("proxies")
        .equals(config.get("proxies")), "benchmark attachment preserves both residential proxies");
    check(ProfileConfig.list(config.get("proxy-groups")).stream()
        .map(ProfileConfig::dict).noneMatch(group -> "fallback".equals(group.get("type")))
        && "链式落地".equals(ProfileConfig.catchAllTarget(config)), "strict chain never emits a fallback");
    check("old`^Home 5$`^链式落地$".equals(chainMember(config, "proxy-groups", "Automatic").get("exclude-filter")),
        "automatic groups exclude both injected residential proxies");
    ProfileConfig.ChainConfig automatic = new ProfileConfig.ChainConfig(true, "Automatic", home.id, "all",
        true, true, "", "", true);
    check("Automatic".equals(chainMember(ProfileConfig.mapping(
        renderResidential(source, automatic, residential, "rule", true).yaml), "proxies", "链式落地")
        .get("dialer-proxy")), "automatic upstream excludes the residential exit from implicit dependencies");
    try {
      renderResidential(source.replace("exclude-filter: old", "exclude-filter: old, proxies: [Home 5]"),
          automatic, residential, "rule", true);
      throw new AssertionError("an explicit upstream dependency on its exit must still be rejected");
    } catch (IllegalArgumentException expected) {
      check(expected.getMessage().contains("环路"), "explicit residential dependency still triggers cycle check");
    }
    List<String> stun = Arrays.asList("AND,((NETWORK,UDP),(DST-PORT,3478)),REJECT",
        "AND,((NETWORK,UDP),(DST-PORT,5349)),REJECT", "AND,((NETWORK,UDP),(DST-PORT,19302)),REJECT");
    List<?> rules = ProfileConfig.list(config.get("rules"));
    check(rules.subList(0, 3).equals(stun), "STUN rejects precede every other rule");
    String duplicate = source.replace("rules: ['MATCH,Home 4']", "rules: ['MATCH,Home 4', '" + stun.get(0) + "']");
    List<?> deduped = ProfileConfig.list(ProfileConfig.mapping(
        renderResidential(duplicate, strict, residential, "rule", true).yaml).get("rules"));
    check(Collections.frequency(deduped, stun.get(0)) == 1 && deduped.get(0).equals(stun.get(0)),
        "guard moves an existing STUN reject ahead of MATCH without duplication");
    ProfileConfig.ChainConfig compatible = new ProfileConfig.ChainConfig(true, "Relay", "Home 5", "all",
        true, true, "", "");
    Map<String, Object> unguarded = ProfileConfig.mapping(
        renderResidential(source, compatible, residential, "rule", false).yaml);
    check("fallback".equals(chainMember(unguarded, "proxy-groups", "链式容灾").get("type"))
        && "链式容灾".equals(ProfileConfig.catchAllTarget(unguarded)), "legacy fallback still works by resolved name");
    check(Collections.disjoint(ProfileConfig.list(unguarded.get("rules")), stun), "guard off leaves STUN rules alone");
    Map<String, Object> direct = ProfileConfig.mapping(
        renderResidential(source, strict, residential, "direct", true).yaml);
    check("direct".equals(direct.get("mode")) && Collections.disjoint(ProfileConfig.list(direct.get("rules")), stun),
        "direct mode skips residential guard");
    String globalSource = source.replace("proxy-groups:\n", "proxy-groups:\n"
        + "  - {name: GLOBAL, type: select, include-all: true, proxies: [Relay], exclude-filter: old}\n");
    ProfileConfig.Rendered global = renderResidential(globalSource, strict, residential, "global", true);
    Map<String, Object> globalConfig = ProfileConfig.mapping(global.yaml);
    check("rule".equals(globalConfig.get("mode")) && "链式落地".equals(global.globalChainTarget)
        && ProfileConfig.list(globalConfig.get("rules")).subList(0, 3).equals(stun)
        && "链式落地".equals(ProfileConfig.catchAllTarget(globalConfig)), "guard enforces STUN before global routing");
    Map<String, Object> globalGroup = chainMember(globalConfig, "proxy-groups", "GLOBAL");
    check(!globalGroup.containsKey("include-all") && !globalGroup.containsKey("use")
        && globalGroup.get("proxies").equals(Collections.singletonList("链式落地")),
        "strict GLOBAL exposes only the chain to native switching");
    check("silent".equals(config.get("log-level")), "native logs never expose residential dial errors or node names");
    Map<String, Object> homesOnly = ProfileConfig.mapping(
        renderResidential(source, ProfileConfig.ChainConfig.DEFAULT, residential, "rule", true).yaml);
    check(ProfileConfig.list(homesOnly.get("rules")).subList(0, 3).equals(stun),
        "guard applies when residential proxies exist without an enabled chain");
    ResidentialProxy.Node reserved = ResidentialProxy.parseLine("192.0.2.31:1080#PASS-RULE", null, null);
    ResidentialProxy.Node regexName = ResidentialProxy.parseLine(
        "192.0.2.32:1080#Home.[VIP]`+", null, null);
    List<ResidentialProxy.Node> specialNames = Arrays.asList(reserved, regexName);
    Map<String, Object> withSpecialNames = ProfileConfig.mapping(renderResidential(globalSource,
        ProfileConfig.ChainConfig.DEFAULT, specialNames, "rule", false).yaml);
    check("PASS-RULE 2".equals(ProfileConfig.residentialIdToName(globalSource, specialNames).get(reserved.id))
        && "old`^PASS-RULE 2$`^Home\\.\\[VIP\\]\\x60\\+$".equals(
            chainMember(withSpecialNames, "proxy-groups", "GLOBAL").get("exclude-filter")),
        "include-all escapes residential name patterns and reserves the Mihomo PASS-RULE keyword");
    ProfileConfig.ChainConfig legacyChain = new ProfileConfig.ChainConfig(true, "Relay", "Home", "all",
        true, false, "", "");
    Map<String, Object> chainOnly = ProfileConfig.mapping(
        renderResidential(source, legacyChain, Collections.emptyList(), "rule", true).yaml);
    check(ProfileConfig.list(chainOnly.get("rules")).subList(0, 3).equals(stun),
        "guard applies to an enabled chain without residential proxies");
    List<?> bootstrap = ProfileConfig.list(ProfileConfig.dict(config.get("dns")).get("proxy-server-nameserver"));
    check(!bootstrap.isEmpty() && Boolean.TRUE.equals(ProfileConfig.dict(config.get("dns")).get("enable")),
        "domain residential proxy has a separate enabled bootstrap resolver");
    String routedDns = source + "dns:\n  enable: true\n  nameserver: ['https://1.1.1.1/dns-query#Home 4']\n"
        + "  proxy-server-nameserver: ['https://1.1.1.1/dns-query#RULES&h3=false']\n"
        + "  proxy-server-nameserver-policy: {home.example: 'https://1.1.1.1/dns-query#Home 4'}\n";
    Map<String, Object> resolved = ProfileConfig.dict(ProfileConfig.mapping(
        renderResidential(routedDns, strict, residential, "rule", true).yaml).get("dns"));
    check(containsNoProxyDnsRoute(resolved.get("proxy-server-nameserver"))
        && containsNoProxyDnsRoute(ProfileConfig.dict(
            resolved.get("proxy-server-nameserver-policy")).get("home.example"))
        && ProfileConfig.list(resolved.get("nameserver")).equals(
            Collections.singletonList("https://1.1.1.1/dns-query#Home 4")), "DNS bootstrap avoids routed node lookups");
    System.out.println("PASS: residential runtime injection, strict chain, STUN guard and DNS bootstrap.");
    return yaml;
  }

  private static boolean containsNoProxyDnsRoute(Object value) {
    String text = String.valueOf(value);
    return !text.contains("RULES") && !text.contains("Home 4") && text.contains("https://1.1.1.1/dns-query");
  }

  private static String[] checkStrictResidentialRules() {
    String src = "proxies: [{name: Relay, type: socks5, server: 192.0.2.21, port: 1080, udp: true}, "
        + "{name: Airport, type: http, server: 192.0.2.22, port: 8080}]\n"
        + "proxy-groups: [{name: Mixed, type: select, proxies: [Relay, Airport]}]\n"
        + "rules: ['DOMAIN,lan.example,DIRECT', 'MATCH,Airport']\n";
    ResidentialProxy.Node tcpHome = ResidentialProxy.parseLine("192.0.2.30:1080#Home", null, null);
    ResidentialProxy.Node udpHome = new ResidentialProxy.Node("udp-home", "Home", "socks5", "192.0.2.30",
        1080, "", "", true, false, false, "静态住宅", "");
    ResidentialProxy.Node httpHome = ResidentialProxy.parseLine("https://192.0.2.31:443#TLS Home", null, null);
    Map<String, String> apps = new LinkedHashMap<>();
    apps.put("a.forward", "Airport");
    apps.put("b.direct", "DIRECT");
    apps.put("c.deny", "REJECT");
    apps.put("d.drop", "REJECT-DROP");
    List<?> ai = strictResidentialRules(src, tcpHome, "Relay", "gemini", "rule", true, true, false, apps);
    String aiUdp = "AND,((NETWORK,UDP),(DOMAIN,ai.example)),REJECT";
    String aiTcp = "DOMAIN,ai.example,链式落地";
    check(ai.subList(0, 2).equals(Arrays.asList("PROCESS-NAME,c.deny,REJECT", "PROCESS-NAME,d.drop,REJECT-DROP"))
        && ai.indexOf(aiUdp) >= 2 && ai.indexOf(aiTcp) == ai.indexOf(aiUdp) + 1
        && ai.indexOf(aiTcp) < ai.indexOf("PROCESS-NAME,a.forward,Airport")
        && ai.indexOf(aiTcp) < ai.indexOf("PROCESS-NAME,b.direct,DIRECT")
        && ai.contains("MATCH,Airport"), "strict AI rejects UDP and precedes every forwarding app rule");
    List<?> all = strictResidentialRules(src, tcpHome, "Relay", "all", "rule", true, true, false, apps);
    check(all.contains("PROCESS-NAME,a.forward,链式落地") && all.contains("PROCESS-NAME,b.direct,DIRECT")
        && !all.contains("PROCESS-NAME,a.forward,Airport") && all.contains("NETWORK,UDP,REJECT")
        && all.indexOf("DOMAIN,lan.example,DIRECT") < all.indexOf("NETWORK,UDP,REJECT")
        && all.indexOf("NETWORK,UDP,REJECT") + 1 == all.indexOf("MATCH,链式落地"),
        "strict all redirects app forwarding and stops nonlocal UDP after local rules");
    List<?> directCatchAll = strictResidentialRules(src.replace("MATCH,Airport", "match , DIRECT"),
        tcpHome, "Relay", "all", "rule", true, false, false, Collections.emptyMap());
    check(directCatchAll.subList(directCatchAll.size() - 2, directCatchAll.size())
        .equals(Arrays.asList("NETWORK,UDP,REJECT", "MATCH,链式落地")),
        "an unconditional subscription DIRECT does not bypass strict all");
    check(strictResidentialRules(src, tcpHome, "Relay", "gemini", "rule", false, false, false,
        Collections.emptyMap()).contains(aiUdp), "AI scope without failover also rejects unsupported UDP");
    check(strictResidentialRules(src, udpHome, "Mixed", "all", "rule", false, false, false,
        Collections.emptyMap()).contains("NETWORK,UDP,REJECT"), "TCP-only member of an upstream group blocks UDP");
    check(strictResidentialRules(src, udpHome, "Relay", "gemini", "rule", true, false, false,
        Collections.emptyMap()).contains(aiTcp)
        && !strictResidentialRules(src, udpHome, "Relay", "gemini", "rule", true, false, false,
            Collections.emptyMap()).contains(aiUdp), "a fully UDP-capable chain keeps UDP available");
    check(strictResidentialRules(src, httpHome, "Relay", "gemini", "rule", true, false, false,
        Collections.emptyMap()).contains(aiUdp), "HTTPS residential exit blocks UDP");
    String disabled = src.replace("proxies: [Relay, Airport]", "proxies: [Relay], disable-udp: true");
    check(strictResidentialRules(disabled, udpHome, "Mixed", "gemini", "rule", true, false, false,
        Collections.emptyMap()).contains(aiUdp), "upstream group disable-udp is honored");
    String wireguard = src.replace("Relay, type: socks5, server: 192.0.2.21, port: 1080, udp: true",
        "Relay, type: wireguard, server: 192.0.2.21, port: 51820");
    check(strictResidentialRules(wireguard, udpHome, "Relay", "gemini", "rule", true, false, false,
        Collections.emptyMap()).contains(aiUdp), "Mihomo WireGuard requires an explicit UDP opt-in");
    check(!strictResidentialRules(wireguard.replace("port: 51820", "port: 51820, udp: true"), udpHome,
        "Relay", "gemini", "rule", true, false, false, Collections.emptyMap()).contains(aiUdp),
        "enabling WireGuard UDP makes the whole chain UDP-capable");
    String remote = src.replace("proxies: [Relay, Airport]", "use: [Remote]")
        + "proxy-providers: {Remote: {type: file, path: ./provider.yaml}}\n";
    check(strictResidentialRules(remote, udpHome, "Mixed", "gemini", "rule", true, false, false,
        Collections.emptyMap()).contains(aiUdp), "unknown provider membership cannot prove UDP support");
    String inline = remote.replace("type: file, path: ./provider.yaml",
        "type: inline, payload: [{name: Dynamic, type: socks5, udp: true}]");
    check(!strictResidentialRules(inline, udpHome, "Mixed", "gemini", "rule", true, false, false,
        Collections.emptyMap()).contains(aiUdp), "UDP-capable inline providers permit UDP");
    List<?> globalAi = strictResidentialRules(src, tcpHome, "Relay", "gemini", "global", true, true, false,
        Collections.emptyMap());
    check(globalAi.equals(Arrays.asList("AND,((NETWORK,UDP),(DST-PORT,443)),REJECT", aiUdp, aiTcp, "MATCH,GLOBAL")),
        "strict global AI protects configured domains with STUN guard disabled");
    List<?> guardedAi = strictResidentialRules(src, tcpHome, "Relay", "gemini", "global", true, true, true,
        Collections.emptyMap());
    check(guardedAi.subList(1, 4).equals(ResidentialProxy.STUN_BLOCK_RULES)
        && guardedAi.subList(4, guardedAi.size()).equals(globalAi.subList(1, globalAi.size())),
        "strict global AI places STUN guard before domain rejects");
    List<?> globalAll = strictResidentialRules(src, tcpHome, "Relay", "all", "global", false, false, false,
        Collections.emptyMap());
    check(globalAll.equals(Arrays.asList("AND,((NETWORK,UDP),(DST-PORT,443)),REJECT",
        "NETWORK,UDP,REJECT", "MATCH,GLOBAL")), "global all without failover rejects unsupported UDP");
    ProfileConfig.ChainConfig strictAi = new ProfileConfig.ChainConfig(true, "Relay", tcpHome.id, "gemini",
        true, true, "gemini", "ai.example", true);
    ProfileConfig.ChainConfig strictAll = new ProfileConfig.ChainConfig(true, "Relay", tcpHome.id, "all",
        true, true, "", "", true);
    ProfileConfig.Rendered locked = renderResidential(src, strictAll, Collections.singletonList(tcpHome), "global", false);
    Map<String, Object> lockedConfig = ProfileConfig.mapping(locked.yaml);
    check("rule".equals(lockedConfig.get("mode")) && locked.guardedGlobal
        && "链式落地".equals(locked.globalChainTarget) && "链式落地".equals(locked.globalDefaultTarget)
        && chainMember(lockedConfig, "proxy-groups", "GLOBAL").get("proxies").equals(
            Collections.singletonList("链式落地")), "strict all synthesizes a locked GLOBAL even with STUN disabled");
    System.out.println("PASS: strict AI and all-scope UDP termination, app precedence and guarded global modes.");
    return new String[]{renderResidential(src, strictAi, Collections.singletonList(tcpHome), "global", true).yaml,
        locked.yaml};
  }

  private static List<?> strictResidentialRules(String source, ResidentialProxy.Node home, String entry,
      String scope, String mode, boolean strict, boolean failover, boolean guard, Map<String, String> apps) {
    ProfileConfig.ChainConfig chain = new ProfileConfig.ChainConfig(true, entry, home.id, scope,
        true, failover, "", "ai.example", strict);
    ProfileConfig.Rendered rendered = ProfileConfig.renderProfile(source, false, false, "", apps, "",
        Collections.emptySet(), mode, false, "", "", null, "", true, chain, "",
        true, true, true, Collections.singletonList(home), guard);
    Map<String, Object> config = ProfileConfig.mapping(rendered.yaml);
    check("rule".equals(config.get("mode")), "UDP and strict domain rules run in core rule mode");
    if ("global".equals(mode))
      check(rendered.guardedGlobal && ProfileConfig.catchAllTarget(config).equals(rendered.globalDefaultTarget),
          "guarded global reports its effective catch-all");
    return ProfileConfig.list(config.get("rules"));
  }

  private static void checkChainSelectionIdentity() {
    String source = "proxies: [{name: Relay, type: socks5, server: 192.0.2.21, port: 1080}]\n"
        + "proxy-groups: [{name: Main, type: select, proxies: [Relay]}]\nrules: ['MATCH,Main']\n";
    ResidentialProxy.Node home = ResidentialProxy.parseLine("192.0.2.30:1080#Home", null, null);
    List<ResidentialProxy.Node> homes = Collections.singletonList(home);
    ProfileConfig.ChainConfig select = new ProfileConfig.ChainConfig(true, "Relay", home.id, "select",
        true, false, "", "", true);
    String refreshed = source.replace("port: 1080}]",
        "port: 1080}, {name: Home, type: http, server: 192.0.2.28, port: 8080}, "
            + "{name: 链式落地, type: http, server: 192.0.2.29, port: 8080}]");
    ProfileConfig.Rendered first = renderResidential(source, select, homes, "rule", false);
    ProfileConfig.Rendered second = renderResidential(refreshed, select, homes, "rule", false);
    check("Home".equals(ProfileConfig.resolveExitDisplayName(source, homes, home.id))
        && "Home 2".equals(ProfileConfig.residentialIdToName(refreshed, homes).get(home.id))
        && "Home 2".equals(ProfileConfig.resolveExitDisplayName(refreshed, homes, home.id))
        && "Relay".equals(ProfileConfig.resolveExitDisplayName(refreshed, homes, "Relay")),
        "residential ID follows its renamed exit across a subscription refresh");
    check("192.0.2.30".equals(chainMember(ProfileConfig.mapping(second.yaml), "proxies", "链式落地 2").get("server")),
        "strict residential chain keeps the residential server after a subscription collision");
    check(home.id.equals(second.residentialExitId) && second.selectChainGroups.contains("Main")
        && second.selectChainGroups.contains("GLOBAL"),
        "runtime keeps the active residential ID and the groups that can select its synthetic chain");
    String providerSource = source.replace("proxies: [Relay]}]", "proxies: [Relay], use: [Remote], exclude-type: 'http|socks5'}]")
        + "proxy-providers: {Remote: {type: file, path: ./provider.yaml}}\n";
    ProfileConfig.Rendered provider = renderResidential(providerSource, select, homes, "rule", false);
    check(!provider.selectChainGroups.contains("Main") && provider.selectChainGroups.contains("链式代理")
        && !ProfileConfig.list(chainMember(ProfileConfig.mapping(provider.yaml), "proxy-groups", "Main")
            .get("proxies")).contains("链式落地"), "a provider namesake cannot replace a chain filtered out by adapter type");
    check("链式落地".equals(first.selectChainTarget) && "链式落地 2".equals(second.selectChainTarget)
        && "链式落地 2".equals(RouteService.restoreSelection(
            "__LUNELLE_CHAIN__", first.selectChainTarget, second.selectChainTarget))
        && "链式落地 2".equals(RouteService.restoreSelection(
            "链式落地", first.selectChainTarget, second.selectChainTarget))
        && "Relay".equals(RouteService.restoreSelection("Relay", first.selectChainTarget, second.selectChainTarget))
        && RouteService.restoreSelection("__LUNELLE_CHAIN__", first.selectChainTarget, "").isEmpty(),
        "saved synthetic chain resolves by identity after a subscription adds its old name");
    RouteService.appliedStrictGlobalTarget = "链式落地 2";
    RouteService.appliedStrictGlobalAll = true;
    RouteService.appliedSelectChainTarget = second.selectChainTarget;
    try {
      check(RouteService.isGlobalSwitchBlocked("Relay") && !RouteService.isGlobalSwitchBlocked("链式落地 2"),
          "applied strict global all blocks switching to a subscription node");
      check("__LUNELLE_CHAIN__".equals(RouteService.encodeChainSelection(second.selectChainTarget))
          && "Relay".equals(RouteService.encodeChainSelection("Relay")), "online chain selection uses a stable key");
    } finally {
      RouteService.appliedStrictGlobalAll = false;
      RouteService.appliedStrictGlobalTarget = "";
      RouteService.appliedSelectChainTarget = "";
    }
    check(!RouteService.isGlobalSwitchBlocked("Relay"), "normal global allows switching");
    System.out.println("PASS: stable residential and synthetic chain identities across subscription changes.");
  }

  private static void checkResidentialDeletion() throws Exception {
    String raw = "proxies: [{name: Relay, type: socks5, server: 192.0.2.21, port: 1080}, "
        + "{name: Home, type: http, server: 192.0.2.28, port: 8080}]\n";
    ResidentialProxy.Node home = ResidentialProxy.parseLine("192.0.2.30:1080#Home", null, null);
    List<ResidentialProxy.Node> homes = Collections.singletonList(home);
    Map<String, Object> values = new HashMap<>();
    values.put("residentialNodes", ResidentialProxy.serializeList(homes));
    for (String key : Arrays.asList("strictId", "strictName", "ordinary")) {
      values.put("chain." + key + ".enabled", true);
      values.put("chain." + key + ".entry", "Relay");
      values.put("chain." + key + ".exit", key.equals("strictId") ? home.id : "Home 2");
      values.put("chain." + key + ".strictNoFallback", !key.equals("ordinary"));
    }
    values.put("chain.airport.enabled", true);
    values.put("chain.airport.exit", "Home");
    for (String key : Arrays.asList("strictForeign", "ordinaryForeign")) {
      String prefix = "chain." + key + ".";
      values.put(prefix + "enabled", true);
      values.put(prefix + "exitProfileId", "foreign");
      values.put(prefix + "exitProxyName", "Home 2");
      values.put(prefix + "exit", "Home 2");
      values.put(prefix + "strictNoFallback", key.equals("strictForeign"));
    }
    android.content.SharedPreferences.Editor editor = (android.content.SharedPreferences.Editor)
        java.lang.reflect.Proxy.newProxyInstance(RouteChecks.class.getClassLoader(),
            new Class<?>[]{android.content.SharedPreferences.Editor.class}, (proxy, method, args) -> {
              switch (method.getName()) {
                case "putString": case "putBoolean": values.put((String) args[0], args[1]); return proxy;
                case "apply": return null;
                default: throw new AssertionError(method);
              }
            });
    android.content.SharedPreferences prefs = (android.content.SharedPreferences)
        java.lang.reflect.Proxy.newProxyInstance(RouteChecks.class.getClassLoader(),
            new Class<?>[]{android.content.SharedPreferences.class}, (proxy, method, args) -> {
              switch (method.getName()) {
                case "getAll": return new HashMap<>(values);
                case "getString": return values.getOrDefault(args[0], args[1]);
                case "edit": return editor;
                default: throw new AssertionError(method);
              }
            });
    java.nio.file.Path root = java.nio.file.Files.createTempDirectory("route-runtime-checks");
    java.nio.file.Path active = java.nio.file.Files.createDirectory(root.resolve("active")).resolve("config.yaml");
    java.nio.file.Path stale = java.nio.file.Files.createDirectory(root.resolve("stale")).resolve("config.yaml");
    java.nio.file.Path staleBackup = stale.resolveSibling("config.yaml.bak");
    java.nio.file.Path staleNew = stale.resolveSibling("config.yaml.new");
    java.nio.file.Path unrelated = stale.resolveSibling("provider.yaml");
    try {
      for (java.nio.file.Path file : Arrays.asList(active, stale, staleBackup, staleNew, unrelated))
        java.nio.file.Files.write(file, new byte[]{1});
      Store.deleteResidentialNode(prefs, home.id, ignored -> raw, root.toFile(), active.toFile());
      check(Store.readChainConfig(values, "ordinaryForeign").enabled &&
          "Home 2".equals(values.get("chain.strictForeign.exit")),
          "independent deletion cannot take over a foreign namesake");
      Store.updateSources(new HashMap<>(values), editor, "foreign", raw.replace("name: Home,", "name: Home 2,"));
      check(Store.readChainConfig(values, "ordinaryForeign").enabled, "source refresh retains a present exit");
      Store.updateSources(new HashMap<>(values), editor, "foreign", raw);
      check(!Store.readChainConfig(values, "ordinaryForeign").enabled &&
          ProfileConfig.strictResidentialMissing(Store.readChainConfig(values, "strictForeign")),
          "source refresh without the node blocks strict and disables non-strict");
      values.put("chain.ordinaryForeign.enabled", true);
      Store.updateSources(new HashMap<>(values), editor, "foreign", null);
      check(!Store.readChainConfig(values, "ordinaryForeign").enabled &&
          ProfileConfig.strictResidentialMissing(Store.readChainConfig(values, "strictForeign")),
          "deleting a source profile leaves a strict identity for fail-closed checks");
      List<ResidentialProxy.Node> kept = ResidentialProxy.deserializeList((String) values.get("residentialNodes"));
      check(kept.isEmpty(), "deletion removes the residential credentials from the catalog");
      for (String key : Arrays.asList("strictId", "strictName")) {
        ProfileConfig.ChainConfig chain = Store.readChainConfig(values, key);
        check(chain.enabled && chain.exit.equals("__MISSING_RESIDENTIAL__:" + home.id),
            "deleted strict residential exit remains enabled with a missing identity");
        try {
          renderResidential(raw, chain, kept, "rule", false);
          throw new AssertionError("deleted strict exit must block configuration");
        } catch (IllegalArgumentException blocked) {
          check("严格防串 IP 链路的住宅落地已被删除，为防止串回机房 IP 已阻断连接；请重选住宅落地或关闭防串 IP 严格模式。"
              .equals(blocked.getMessage()), "strict deletion reports how to regain connectivity");
        }
        ProfileConfig.ChainConfig loosened = new ProfileConfig.ChainConfig(true, "Relay", chain.exit, "all",
            true, true, "", "", false);
        check(renderResidential(raw, loosened, kept, "rule", false).chainNodeName.isEmpty(),
            "disabling strict mode recovers from a deleted exit");
      }
      check(!Store.readChainConfig(values, "ordinary").enabled && Store.readChainConfig(values, "airport").enabled,
          "legacy non-strict deletion disables only the chain that used the removed residential exit");
      check(java.nio.file.Files.exists(active) && java.nio.file.Files.exists(unrelated)
          && !java.nio.file.Files.exists(stale) && !java.nio.file.Files.exists(staleBackup)
          && !java.nio.file.Files.exists(staleNew), "deletion clears stale runtime copies and preserves the active one");
      java.nio.file.Path activeNew = active.resolveSibling("config.yaml.new");
      java.nio.file.Files.write(activeNew, new byte[]{1});
      RouteService.currentRuntimeConfig = active.toFile();
      RouteService.onResidentialDeleted = ignored -> {};
      RouteService.deleteStoppedRuntimeConfig(active.toFile());
      check(!java.nio.file.Files.exists(active) && !java.nio.file.Files.exists(activeNew)
          && RouteService.currentRuntimeConfig == null && RouteService.onResidentialDeleted == null,
          "core stop cleanup removes the former active copy and its staging file");
    } finally {
      try (java.util.stream.Stream<java.nio.file.Path> paths = java.nio.file.Files.walk(root)) {
        for (java.nio.file.Path file : paths.sorted(Comparator.reverseOrder()).toArray(java.nio.file.Path[]::new))
          java.nio.file.Files.deleteIfExists(file);
      }
    }
    System.out.println("PASS: strict residential deletion and stale runtime credential cleanup.");
  }

  private static ProfileConfig.Rendered renderResidential(String source, ProfileConfig.ChainConfig chain,
      List<ResidentialProxy.Node> nodes, String mode, boolean guard) {
    return ProfileConfig.renderProfile(source, false, false, "", Collections.emptyMap(), "",
        Collections.emptySet(), mode, false, "", "", null, "", true, chain, "",
        true, true, true, nodes, guard);
  }

  private static void checkResidentialRanking() {
    List<String> offered = Arrays.asList("普通节点", "美国 ISP", "住宅 B", "香港中转", "住宅 A", "英国");
    check(ChainAdvisor.sortForExit(offered, new HashSet<>(Arrays.asList("住宅 A", "住宅 B")))
        .equals(Arrays.asList("住宅 B", "住宅 A", "美国 ISP", "英国", "普通节点", "香港中转")),
        "residential identity ranks above role hints and keeps input order within each rank");
    System.out.println("PASS: stable residential exit ranking.");
  }

  private static void checkResidentialDiagnostics() {
    String previousDetail = RouteService.detail;
    try {
      RouteService.active = true;
      RouteService.appliedResidentialCount = 2;
      RouteService.appliedResidentialGuard = true;
      RouteService.appliedStrictNoFallback = true;
      RouteService.detail = "192.0.2.10 owner pass:word";
      String report = RouteService.exportDiagnostics(null);
      check(report.contains("住宅节点 2 · STUN 阻断 开启 · 防串 IP 开启")
          && !report.contains("192.0.2.10") && !report.contains("owner") && !report.contains("pass:word"),
          "residential diagnostics expose only count and applied switches");
    } finally {
      RouteService.active = false;
      RouteService.appliedResidentialCount = 0;
      RouteService.appliedResidentialGuard = false;
      RouteService.appliedStrictNoFallback = false;
      RouteService.detail = previousDetail;
    }
    System.out.println("PASS: redacted residential diagnostics.");
  }

  static void checkMigrationWrites() {
    for (boolean upgrade : new boolean[]{true, false}) {
      Map<String,Object> prefs = new HashMap<>();
      if (upgrade) prefs.put("active", "existing");
      int[] writes = {0};
      android.content.SharedPreferences.Editor editor = (android.content.SharedPreferences.Editor)
          java.lang.reflect.Proxy.newProxyInstance(RouteChecks.class.getClassLoader(),
              new Class<?>[]{android.content.SharedPreferences.Editor.class}, (proxy, m, args) -> {
                if (m.getName().equals("putString")) { prefs.put((String)args[0], args[1]); return proxy; }
                if (m.getName().equals("apply")) { writes[0]++; return null; }
                throw new AssertionError(m);
              });
      android.content.SharedPreferences storage = (android.content.SharedPreferences)
          java.lang.reflect.Proxy.newProxyInstance(RouteChecks.class.getClassLoader(),
              new Class<?>[]{android.content.SharedPreferences.class}, (proxy, m, args) -> {
                if (m.getName().equals("getAll")) return new HashMap<>(prefs);
                if (m.getName().equals("edit")) return editor;
                if (m.getName().equals("contains")) return prefs.containsKey(args[0]);
                throw new AssertionError(m);
              });
      Store.migrateProvider(storage);
      prefs.put("genericNotes1", true);
      Store.migrateProvider(storage);
      check((upgrade ? "cf" : "auto").equals(prefs.get("privacyProvider")) && writes[0] == 1,
          "provider persisted once before generic notes marker");
    }
  }

  static void checkWebFailure() {
    SSLHandshakeException cert = new SSLHandshakeException("private details");
    cert.initCause(new CertificateException());
    check(
        WebFailure.describe(cert, WebFailure.Stage.TLS).contains("证书验证失败"), "certificate failure");
    SSLException closed = new SSLException("private details");
    closed.initCause(new EOFException());
    check(
        WebFailure.describe(closed, WebFailure.Stage.TLS).endsWith("连接被中断 · TLS 握手"),
        "reset during TLS");
    check(
        WebFailure.describe(new SocketTimeoutException(), WebFailure.Stage.HTTP)
            .endsWith("超时 · 等待网页响应"),
        "timeout after TLS");
    check(
        WebFailure.describe(new UnknownHostException("private.example"), WebFailure.Stage.DNS)
            .equals("Google 域名解析失败"),
        "DNS failure without hostname");
    check(
        !WebFailure.describe(new SSLException("socket read"), WebFailure.Stage.HTTP).contains("握手"),
        "TLS read error after handshake");
  }
}
