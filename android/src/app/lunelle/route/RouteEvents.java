package app.lunelle.route;

import java.nio.charset.StandardCharsets;
import java.util.*;
import org.json.JSONObject;

/** Bounded connection observations for the current VPN session. */
final class RouteEvents {
  final ConnectionLog connections = new ConnectionLog();
  private final ArrayDeque<String> lines = new ArrayDeque<>();
  private Set<String> packages = Collections.emptySet();
  private volatile boolean enabled;
  private volatile boolean tracking;
  private volatile String activeChainName = "";
  private volatile int generation;
  static volatile java.util.function.Consumer<Boolean> observingSink;

  static void syncNativeGate() {
    java.util.function.Consumer<Boolean> sink = observingSink;
    if (sink == null) return;
    RouteEvents ev = RouteService.events;
    VpnCheck probe = RouteService.webCheck;
    WebTrace line = LineTest.activeTrace();
    boolean need = (ev != null && (ev.tracking || ev.enabled))
        || (probe != null && probe.trace.listening())
        || (line != null && line.listening());
    sink.accept(Boolean.valueOf(need));
  }

  void begin(boolean googleOn, Set<String> owners) {
    begin(googleOn, false, "", owners);
  }

  void begin(boolean googleOn, boolean trackConnections, Set<String> owners) {
    begin(googleOn, trackConnections, "", owners);
  }

  void begin(
      boolean googleOn, boolean trackConnections, String chainNodeName, Set<String> owners) {
    synchronized (this) {
      generation++;
      packages = new HashSet<>(owners);
      packages.add(ProfileConfig.GOOGLE);
      packages.add(ProfileConfig.GEMINI);
      lines.clear();
      connections.clear();
      activeChainName = chainNodeName == null ? "" : chainNodeName.trim();
      connections.setActiveChainName(activeChainName);
      enabled = googleOn;
      tracking = trackConnections;
    }
    syncNativeGate();
  }

  void stopTracking() {
    synchronized (this) {
      generation++;
      tracking = false;
      connections.clear();
    }
    syncNativeGate();
  }

  void end() {
    synchronized (this) {
      generation++;
      tracking = false;
      enabled = false;
      activeChainName = "";
      lines.clear();
      connections.clear();
      connections.setActiveChainName("");
    }
    syncNativeGate();
  }

  ConnectionLog.Summary connectionSummary() {
    return connections.summary();
  }

  List<ConnectionLog.Entry> queryConnections(String filter, String keyword) {
    return connections.query(filter, keyword);
  }

  void clearConnections() {
    connections.clear();
  }

  public void onLine(byte[] json) {
    if (json == null || json.length == 0 || json.length > 4096) return;
    // Capture session generation before decoding JSON so a reconnect mid-decode rejects stale lines.
    int gen = generation;
    VpnCheck probe = RouteService.webCheck;
    WebTrace line = LineTest.activeTrace();
    if (!tracking && !enabled
        && (probe == null || !probe.trace.listening())
        && (line == null || !line.listening())) return;
    try {
      JSONObject event = new JSONObject(new String(json, StandardCharsets.UTF_8));
      observeMessage(event.optString("message"), gen);
    } catch (Exception ignored) {
    }
  }

  /** Pure-Java entry point shared by native log callbacks and host JVM tests. */
  void observeMessage(String raw) {
    observeMessage(raw, generation);
  }

  void observeMessage(String raw, int gen) {
    if (raw == null || raw.isEmpty()) return;
    VpnCheck probe = RouteService.webCheck;
    WebTrace line = LineTest.activeTrace();
    if (probe != null) probe.trace.observe(raw);
    if (line != null) line.observe(raw);
    boolean wantTracking = tracking;
    boolean wantGoogle = enabled;
    if (!wantTracking && !wantGoogle) return;
    // Parse once outside the session lock and reuse for both ConnectionLog and Google observations.
    ConnectionLog.Draft parsed =
        ConnectionLog.parseDraft(raw, System.currentTimeMillis(), activeChainName);
    if (parsed == null) return;
    synchronized (this) {
      if (gen != generation) return;
      if (tracking) connections.append(parsed);
      if (enabled) record(parsed, raw);
    }
  }

  synchronized void record(String raw) {
    if (!enabled || raw == null) return;
    ConnectionLog.Draft parsed =
        ConnectionLog.parseDraft(raw, System.currentTimeMillis(), activeChainName);
    if (parsed != null) record(parsed, raw);
  }

  private void record(ConnectionLog.Draft parsed, String raw) {
    if (!enabled || parsed == null) return;
    boolean google = "gemini.google.com".equals(parsed.host) && "443".equals(parsed.port);
    if (!google && !parsed.packageName.isEmpty() && packages.contains(parsed.packageName)) {
      google = true;
    }
    if (!google && raw != null) {
      for (String pkg : packages)
        if (raw.contains("(" + pkg + ")")
            || raw.contains("ProcessName(" + pkg + ")")
            || raw.contains("/" + pkg + ")")) {
          google = true;
          break;
        }
    }
    if (!google) return;
    String target = parsed.port.isEmpty() ? parsed.host : parsed.host + ":" + parsed.port;
    String result;
    if (!parsed.failed) {
      result =
          target
              + "\n"
              + (!parsed.rule.isEmpty() ? parsed.rule + " → " : "")
              + (parsed.chain.isEmpty() ? "未知出口" : parsed.chain);
    } else {
      result =
          target
              + "\n连接失败 · "
              + (parsed.exitNode.isEmpty() ? "上游节点" : parsed.exitNode)
              + (parsed.error.isEmpty() ? "" : "（" + parsed.error + "）");
    }
    if (result.length() > 240) result = result.substring(0, 240);
    lines.remove(result);
    lines.addFirst(result);
    if (lines.size() > 12) lines.removeLast();
  }

  synchronized String[] recent() {
    return lines.toArray(new String[0]);
  }
}
