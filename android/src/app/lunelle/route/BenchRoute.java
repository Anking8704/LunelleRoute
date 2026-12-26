package app.lunelle.route;

import java.io.IOException;
import java.net.*;
import java.util.*;

/** A loopback listener confined to a separate selector. Test traffic never changes app policy. */
final class BenchRoute {
  final String group, password;
  final int port;
  Set<String> excludedEntries = Collections.emptySet();
  final Map<String, String> batchResults = new java.util.concurrent.ConcurrentHashMap<>();

  BenchRoute(String profile) throws IOException {
    group = "Lunelle-test-" + profile;
    password = UUID.randomUUID().toString();
    try (ServerSocket socket = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
      port = socket.getLocalPort();
    }
  }

  void attachToConfig(Map<String, Object> cfg) {
    Set<String> nodes = new LinkedHashSet<>();
    nodes.add("DIRECT");
    for (Object proxy : ProfileConfig.list(cfg.get("proxies"))) {
      Object name = ProfileConfig.dict(proxy).get("name");
      if (name instanceof String) nodes.add((String) name);
    }
    Map<String, Object> selector = new LinkedHashMap<>();
    selector.put("type", "select");
    selector.put("name", group);
    selector.put("hidden", true);
    selector.put("proxies", new ArrayList<>(nodes));
    Set<String> providers = ProfileConfig.dict(cfg.get("proxy-providers")).keySet();
    if (!providers.isEmpty()) selector.put("use", new ArrayList<>(providers));
    List<Object> groups = new ArrayList<>(ProfileConfig.list(cfg.get("proxy-groups")));
    groups.add(selector);
    cfg.put("proxy-groups", groups);
    Map<String, Object> user = new LinkedHashMap<>();
    user.put("username", "route");
    user.put("password", password);
    Map<String, Object> listener = new LinkedHashMap<>();
    listener.put("name", group + "-in");
    listener.put("type", "http");
    listener.put("listen", "127.0.0.1");
    listener.put("port", port);
    listener.put("users", Collections.singletonList(user));
    listener.put("proxy", group);
    cfg.put("listeners", Collections.singletonList(listener));
  }

  String attach(String yaml) {
    Map<String, Object> cfg = ProfileConfig.mapping(yaml);
    attachToConfig(cfg);
    return ProfileConfig.emitRuntime(cfg, yaml);
  }
}
