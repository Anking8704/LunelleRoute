package app.lunelle.route;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Bounded, in-memory trail of the live Android VPN connections, rebuilt from core log lines.
 *
 * <p>Every accepted line becomes one immutable {@link Entry}, newest first, and only the newest
 * {@link #MAX_ENTRIES} events are kept. A line that does not look like a route event is ignored,
 * and a malformed one never throws, so the caller can feed every core log message it receives.
 */
final class ConnectionLog {
  static final int MAX_ENTRIES = 80;

  private static final int MAX_RAW = 2048, MAX_HOST = 128, MAX_TEXT = 96;
  // Package names only ever appear as `(com.android.chrome)` / `ProcessName(com...)` segments,
  // so a dot-separated, letter-initial token is enough to tell them from ports and IPs.
  private static final Pattern PACKAGE =
      Pattern.compile("[A-Za-z][A-Za-z0-9_]*(?:\\.[A-Za-z][A-Za-z0-9_]*)+");
  private static final Pattern IPV4 = Pattern.compile("^\\d{1,3}(?:\\.\\d{1,3}){3}$");
  private static final Pattern IP_LITERAL =
      Pattern.compile("\\[?\\d{1,3}(?:\\.\\d{1,3}){3}\\]?(?::\\d{1,5})?");
  private static final Pattern IPV6_LITERAL =
      Pattern.compile("\\[?[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,}\\]?(?::\\d{1,5})?");
  private static final Pattern DIAL_SRC_ADDR =
      Pattern.compile("\\s+(?:\\[[0-9A-Fa-f:]+\\]:\\d{1,5}|\\d{1,3}(?:\\.\\d{1,3}){3}(?::\\d{1,5})?)");
  private static final Pattern URL_TOKEN = Pattern.compile("[A-Za-z][A-Za-z0-9+.-]*://\\S+");
  private static final Pattern QUERY_TOKEN = Pattern.compile("\\?\\S+");
  private static final Pattern UUID_TOKEN =
      Pattern.compile("[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}");
  private static final Pattern HOST_PORT_TOKEN =
      Pattern.compile("\\b[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\\.[A-Za-z0-9-]{2,})+:\\d{1,5}\\b");
  private static final Pattern SPACES = Pattern.compile("\\s+");
  private static final int SANITIZE_CACHE_MAX = 256;
  private static final java.util.concurrent.ConcurrentHashMap<String, String> SANITIZE_CACHE =
      new java.util.concurrent.ConcurrentHashMap<>();
  private static final Set<String> AI_EXACT;
  private static final List<String> AI_SUFFIX;

  // Mirrors LunelleRoute-PC/src/core/aiPresets.js: exact hosts plus CDN suffixes per preset.
  static {
    Set<String> exact = new HashSet<>();
    Collections.addAll(
        exact,
        "gemini.google.com",
        "bard.google.com",
        "generativelanguage.googleapis.com",
        "alkalimakersuite-pa.clients6.google.com",
        "proactivebackend-pa.googleapis.com",
        "robinfrontend-pa.googleapis.com",
        "assistant-s3-pa.googleapis.com",
        "geller-pa.googleapis.com",
        "aistudio.google.com",
        "makersuite.google.com",
        "ai.google.dev",
        "deepmind.google",
        "deepmind.com",
        "chatgpt.com",
        "chat.openai.com",
        "api.openai.com",
        "auth0.openai.com",
        "cdn.oaistatic.com",
        "claude.ai",
        "api.anthropic.com",
        "console.anthropic.com");
    AI_EXACT = Collections.unmodifiableSet(exact);
    List<String> suffix = new ArrayList<>();
    Collections.addAll(suffix, "oaistatic.com", "oaiusercontent.com", "anthropic.com");
    AI_SUFFIX = Collections.unmodifiableList(suffix);
  }

  private final Deque<Entry> entries = new ArrayDeque<>();
  private long nextId = 1;
  private int total, chained, ai, direct, failed;
  private volatile String activeChainName = "";

  synchronized void setActiveChainName(String name) {
    activeChainName = name == null ? "" : name.trim();
  }

  /** One observed connection attempt. Hosts never carry userinfo, path, query or port. */
  static final class Entry {
    final long id;
    final long timestampMs;
    final String protocol;
    final String host;
    final String port;
    final String packageName;
    final String rule;
    final String chain;
    final String exitNode;
    final boolean chained;
    final boolean ai;
    final boolean direct;
    final boolean failed;
    final String error;

    private Entry(Draft draft) {
      id = draft.id;
      timestampMs = draft.timestampMs;
      protocol = draft.protocol;
      host = draft.host;
      port = draft.port;
      packageName = draft.packageName;
      rule = draft.rule;
      chain = draft.chain;
      exitNode = draft.exitNode;
      chained = draft.chained;
      ai = draft.ai;
      direct = draft.direct;
      failed = draft.failed;
      error = draft.error;
    }
  }

  /** Counts over the buffered entries, not over the lifetime of the log. */
  static final class Summary {
    final int total, chained, ai, direct, failed;

    private Summary(int total, int chained, int ai, int direct, int failed) {
      this.total = total;
      this.chained = chained;
      this.ai = ai;
      this.direct = direct;
      this.failed = failed;
    }
  }

  static final class Draft {
    long id;
    long timestampMs;
    String protocol = "";
    String host = "";
    String port = "";
    String packageName = "";
    String rule = "";
    String chain = "";
    String exitNode = "";
    boolean chained;
    boolean ai;
    boolean direct;
    boolean failed;
    String error = "";
  }

  void record(String rawLine) {
    record(rawLine, System.currentTimeMillis());
  }

  void record(String rawLine, long nowMs) {
    Draft draft = parseDraft(rawLine, nowMs, activeChainName);
    if (draft != null) append(draft);
  }

  synchronized void append(Draft draft) {
    if (draft == null) return;
    draft.id = nextId++;
    Entry entry = new Entry(draft);
    entries.addFirst(entry);
    total++;
    if (entry.chained) chained++;
    if (entry.ai) ai++;
    if (entry.direct) direct++;
    if (entry.failed) failed++;
    while (entries.size() > MAX_ENTRIES) {
      Entry old = entries.removeLast();
      total--;
      if (old.chained) chained--;
      if (old.ai) ai--;
      if (old.direct) direct--;
      if (old.failed) failed--;
    }
  }

  synchronized void clear() {
    entries.clear();
    total = 0;
    chained = 0;
    ai = 0;
    direct = 0;
    failed = 0;
  }

  synchronized Summary summary() {
    return new Summary(total, chained, ai, direct, failed);
  }

  /** filter is one of all/chained/ai/direct/failed; anything else behaves like all. */
  synchronized List<Entry> query(String filter, String keyword) {
    String kind = filter == null ? "all" : filter.trim().toLowerCase(Locale.ROOT);
    String match = keyword == null ? "" : keyword.trim().toLowerCase(Locale.ROOT);
    List<Entry> found = new ArrayList<>();
    for (Entry entry : entries) {
      if (!keep(kind, entry)) continue;
      if (!match.isEmpty() && !matches(entry, match)) continue;
      found.add(entry);
    }
    return Collections.unmodifiableList(found);
  }

  private static boolean keep(String filter, Entry entry) {
    if ("chained".equals(filter)) return entry.chained;
    if ("ai".equals(filter)) return entry.ai;
    if ("direct".equals(filter)) return entry.direct;
    if ("failed".equals(filter)) return entry.failed;
    return true;
  }

  private static boolean matches(Entry entry, String keyword) {
    return contains(entry.host, keyword)
        || contains(entry.packageName, keyword)
        || contains(entry.rule, keyword)
        || contains(entry.chain, keyword)
        || contains(entry.exitNode, keyword);
  }

  private static boolean contains(String value, String keyword) {
    return value != null && value.toLowerCase(Locale.ROOT).contains(keyword);
  }

  /** True for Gemini's 13 preset domains plus the ChatGPT and Claude presets. */
  static boolean isAiHost(String host) {
    if (host == null) return false;
    String name = host.trim().toLowerCase(Locale.ROOT);
    int end = name.length();
    while (end > 0 && name.charAt(end - 1) == '.') end--;
    name = name.substring(0, end);
    if (name.isEmpty()) return false;
    if (AI_EXACT.contains(name)) return true;
    for (String suffix : AI_SUFFIX)
      if (name.equals(suffix) || name.endsWith("." + suffix)) return true;
    return false;
  }

  static Draft parseDraft(String rawLine, long nowMs) {
    return parseDraft(rawLine, nowMs, "");
  }

  static Draft parseDraft(String rawLine, long nowMs, String exactChainName) {
    try {
      if (rawLine == null) return null;
      String bounded = rawLine.length() > MAX_RAW ? rawLine.substring(0, MAX_RAW) : rawLine;
      String line = bounded.trim();
      boolean tcp = line.startsWith("[TCP]"), udp = line.startsWith("[UDP]");
      if (!tcp && !udp) return null;
      int arrow = line.indexOf(" --> ");
      if (arrow < 0) return null;
      boolean hasUsing = line.contains(" using ");
      boolean hasError = line.contains("error:");
      if (!hasUsing && !hasError) return null;
      // "[TCP]" and "[UDP]" are the same width, so one offset covers both.
      String head = line.substring(5, arrow).trim();
      String tail = line.substring(arrow + 5).trim();
      int space = tail.indexOf(' ');
      String destination = space < 0 ? tail : tail.substring(0, space);
      String rest = space < 0 ? "" : tail.substring(space + 1);
      // Strip error text before parsing rule/chain so `error: ... using <text>` can never leak into exit fields.
      String routeRest = stripErrorSegment(rest);

      String[] target = splitDestination(destination);
      if (target == null || target[0].isEmpty()) return null;

      Draft draft = new Draft();
      draft.timestampMs = nowMs;
      draft.protocol = tcp ? "TCP" : "UDP";
      draft.host = maskHost(target[0]);
      draft.port = target[1];
      draft.packageName = packageOf(head, target[0]);
      draft.rule = sanitizeLabel(ruleOf(head, routeRest));
      String rawChain = chainOf(head, routeRest, hasError);
      draft.chain = sanitizeLabel(rawChain);
      draft.exitNode = sanitizeLabel(exitOf(rawChain));
      draft.failed = hasError;
      draft.error = hasError ? failureReason(rest) : "";
      draft.chained = isActuallyChained(draft.chain, draft.exitNode, exactChainName);
      draft.ai = isAiHost(draft.host);
      draft.direct =
          "DIRECT".equalsIgnoreCase(draft.chain) || "DIRECT".equalsIgnoreCase(draft.exitNode);
      return draft;
    } catch (RuntimeException malformed) {
      return null;
    }
  }

  private static String stripErrorSegment(String rest) {
    if (rest == null || rest.isEmpty()) return "";
    if (rest.startsWith("error:")) return "";
    int at = rest.indexOf(" error:");
    return at >= 0 ? rest.substring(0, at) : rest;
  }

  private static String[] splitDestination(String token) {
    String text = token.trim();
    if (text.isEmpty()) return null;
    // Recognize full URIs first so `https://host/path` never splits on the scheme colon.
    if (text.contains("://")) {
      try {
        URI uri = new URI(text);
        String host = uri.getHost();
        if (host == null || host.isEmpty()) return null;
        int p = uri.getPort();
        String port = (p > 0 && p <= 65535) ? String.valueOf(p) : "";
        return new String[] {cleanHost(host), port};
      } catch (URISyntaxException invalid) {
        return null;
      }
    }
    String host, port = "";
    if (text.startsWith("[")) {
      int close = text.indexOf(']');
      if (close < 2) return null;
      host = text.substring(1, close);
      String extra = text.substring(close + 1).trim();
      if (extra.startsWith(":")) port = portOf(extra.substring(1));
    } else {
      int colon = text.indexOf(':');
      if (colon > 0 && colon == text.lastIndexOf(':')) {
        host = text.substring(0, colon);
        port = portOf(text.substring(colon + 1));
      } else {
        host = text;
      }
    }
    return new String[] {cleanHost(host), port};
  }

  private static String maskHost(String host) {
    if (host == null || host.isEmpty()) return "";
    if (IPV4.matcher(host).matches()) return "IPv4 目标";
    if (host.indexOf(':') >= 0) return "IPv6 目标";
    return clip(host, MAX_HOST);
  }

  private static boolean hasWhitespaceRun(String s) {
    int len = s.length();
    if (len > 0 && (s.charAt(0) <= ' ' || s.charAt(len - 1) <= ' ')) return true;
    boolean prevSpace = false;
    for (int i = 0; i < len; i++) {
      char c = s.charAt(i);
      if (c <= ' ') {
        if (c != ' ' || prevSpace) return true;
        prevSpace = true;
      } else {
        prevSpace = false;
      }
    }
    return false;
  }

  private static boolean hasDigit(String s) {
    for (int i = 0; i < s.length(); i++) {
      char c = s.charAt(i);
      if (c >= '0' && c <= '9') return true;
    }
    return false;
  }

  private static String sanitizeLabel(String raw) {
    if (raw == null || raw.isEmpty()) return "";
    String cached = SANITIZE_CACHE.get(raw);
    if (cached != null) return cached;
    String text = raw;
    if (text.indexOf("://") >= 0) text = URL_TOKEN.matcher(text).replaceAll("代理地址");
    if (text.indexOf('?') >= 0) text = QUERY_TOKEN.matcher(text).replaceAll("");
    if (text.length() >= 36 && text.indexOf('-') >= 0) text = UUID_TOKEN.matcher(text).replaceAll("*");
    boolean colon = text.indexOf(':') >= 0;
    if (colon && text.indexOf('.') >= 0) text = HOST_PORT_TOKEN.matcher(text).replaceAll("*");
    if (hasDigit(text) && text.indexOf('.') >= 0) text = IP_LITERAL.matcher(text).replaceAll("*");
    if (colon) text = IPV6_LITERAL.matcher(text).replaceAll("*");
    if (hasWhitespaceRun(text)) text = SPACES.matcher(text).replaceAll(" ").trim();
    if (Store.legacyNote(text)) text = "代理节点";
    else {
      // Also scrub nested bracket segments like `Group[legacyName]`.
      int open = text.indexOf('['), close = text.lastIndexOf(']');
      if (open >= 0 && close > open + 1) {
        String outer = text.substring(0, open).trim();
        String inner = text.substring(open + 1, close).trim();
        boolean outerLegacy = Store.legacyNote(outer);
        boolean innerLegacy = Store.legacyNote(inner);
        if (outerLegacy || innerLegacy) {
          text = (outerLegacy ? "代理组" : outer) + "[" + (innerLegacy ? "代理节点" : inner) + "]";
        }
      }
    }
    String result = clip(text, MAX_TEXT);
    if (raw.length() <= MAX_TEXT) {
      if (SANITIZE_CACHE.size() >= SANITIZE_CACHE_MAX) SANITIZE_CACHE.clear();
      SANITIZE_CACHE.put(raw, result);
    }
    return result;
  }

  private static String portOf(String value) {
    String text = value.trim();
    if (text.isEmpty() || text.length() > 5) return "";
    for (int i = 0; i < text.length(); i++) if (!Character.isDigit(text.charAt(i))) return "";
    int port = Integer.parseInt(text);
    return port > 0 && port <= 65535 ? text : "";
  }

  // Mihomo may report a bare host, host:port or a URL; only the host survives.
  private static String cleanHost(String value) {
    String text = value == null ? "" : value.trim();
    if (text.isEmpty()) return "";
    if (text.contains("://")) {
      try {
        URI uri = new URI(text);
        text = uri.getHost() == null ? "" : uri.getHost();
      } catch (URISyntaxException invalid) {
        return "";
      }
    }
    int cut = text.length();
    for (int i = 0; i < text.length(); i++) {
      char c = text.charAt(i);
      if (c == '/' || c == '?' || c == '#' || Character.isWhitespace(c)) {
        cut = i;
        break;
      }
    }
    text = text.substring(0, cut);
    int at = text.lastIndexOf('@');
    if (at >= 0) text = text.substring(at + 1);
    if (text.startsWith("[")) {
      int close = text.indexOf(']');
      return close > 1 ? text.substring(1, close).toLowerCase(Locale.ROOT) : "";
    }
    // `user:pass@host:port` only becomes a bare host after the userinfo is gone, so drop a port
    // that is still attached here; a bare IPv6 address (including `::1`) has multiple colons.
    int colon = text.indexOf(':');
    int lastColon = text.lastIndexOf(':');
    if (colon == 0 && colon == lastColon) return "";
    if (colon > 0 && colon == lastColon && !portOf(text.substring(colon + 1)).isEmpty())
      text = text.substring(0, colon);
    int end = text.length();
    while (end > 0 && text.charAt(end - 1) == '.') end--;
    return text.substring(0, end).toLowerCase(Locale.ROOT);
  }

  private static String packageOf(String head, String host) {
    int process = head.indexOf("ProcessName(");
    if (process >= 0) {
      int close = head.indexOf(')', process + 12);
      if (close > process + 12) return clip(head.substring(process + 12, close), MAX_TEXT);
    }
    // Only inspect parenthesized package tokens `(com.example.app)` outside `(match ...)` so proxy
    // names or URLs in `dial ...` are never misread as Android package names.
    String cleaned = blankMatches(head);
    int from = 0;
    while (from < cleaned.length()) {
      int open = cleaned.indexOf('(', from);
      if (open < 0) break;
      int close = cleaned.indexOf(')', open + 1);
      if (close < 0) break;
      String inside = cleaned.substring(open + 1, close).trim();
      int slash = inside.lastIndexOf('/');
      if (slash >= 0) inside = inside.substring(slash + 1).trim();
      if (PACKAGE.matcher(inside).matches()
          && !inside.equalsIgnoreCase(host)
          && !IPV4.matcher(inside).matches()) {
        return clip(inside, MAX_TEXT);
      }
      from = close + 1;
    }
    return "";
  }

  // `(match Domain(gemini.google.com))` sits next to the package segment and would otherwise
  // be mistaken for a package name.
  private static String blankMatches(String head) {
    StringBuilder text = new StringBuilder(head);
    int from = 0;
    while (true) {
      int open = head.indexOf("(match ", from);
      if (open < 0) break;
      int begin = open + 7, depth = 1, i = begin;
      for (; i < head.length(); i++) {
        char c = head.charAt(i);
        if (c == '(') depth++;
        else if (c == ')' && --depth == 0) break;
      }
      for (int k = open; k <= Math.min(i, head.length() - 1); k++) text.setCharAt(k, ' ');
      from = Math.min(i + 1, head.length());
    }
    return text.toString();
  }

  // Both `match` and `using` follow the destination, so they either start the remainder or are
  // separated from it by a single space.
  private static String after(String text, String marker) {
    int at = text.startsWith(marker) ? 0 : text.indexOf(" " + marker);
    if (at < 0) return "";
    return text.substring(at + (at == 0 ? marker.length() : marker.length() + 1));
  }

  private static String ruleOf(String head, String rest) {
    String text = after(rest, "match ");
    if (!text.isEmpty()) {
      int using = text.indexOf(" using ");
      if (using >= 0) text = text.substring(0, using);
      int error = text.indexOf(" error:");
      if (error >= 0) text = text.substring(0, error);
      if (!text.trim().isEmpty()) return clip(text, MAX_TEXT);
    }
    return clip(matchRule(head), MAX_TEXT);
  }

  private static String matchRule(String head) {
    int open = head.indexOf("(match ");
    if (open < 0) return "";
    int begin = open + 7, depth = 1;
    for (int i = begin; i < head.length(); i++) {
      char c = head.charAt(i);
      if (c == '(') depth++;
      else if (c == ')' && --depth == 0) return head.substring(begin, i).trim();
    }
    return head.substring(begin).trim();
  }

  private static String chainOf(String head, String rest, boolean hasError) {
    // Only trust `using` on non-error route lines (and after error text has already been stripped).
    if (!hasError) {
      int using = rest.lastIndexOf(" using ");
      if (using >= 0) return clip(rest.substring(using + 7), MAX_TEXT);
      String own = after(rest, "using ");
      if (!own.isEmpty()) return clip(own, MAX_TEXT);
    }
    // Failed dials name the attempted proxy before `(match ...)` or before the source IP:port in
    // global/direct mode, e.g. `dial Proxy 172.19.0.1:54321` or `dial 链式容灾[...] (match ...)`.
    int dial = head.indexOf("dial ");
    if (dial < 0) return "";
    String text = head.substring(dial + 5);
    int rule = text.indexOf(" (match ");
    if (rule >= 0) text = text.substring(0, rule);
    Matcher srcAddr = DIAL_SRC_ADDR.matcher(text);
    if (srcAddr.find()) text = text.substring(0, srcAddr.start());
    return clip(text, MAX_TEXT);
  }

  // `链式容灾[链式落地]` shows the outer group first; the bracketed hop is the real exit.
  private static String exitOf(String chain) {
    String text = chain == null ? "" : chain.trim();
    if (text.isEmpty()) return "";
    int open = text.indexOf('['), close = text.lastIndexOf(']');
    if (open >= 0 && close > open + 1) {
      String inner = text.substring(open + 1, close).trim();
      if (!inner.isEmpty()) return inner;
    }
    return text;
  }

  // Only count connections whose actual exit hop is the active chained landing node (not failover backups).
  private static boolean isActuallyChained(String chain, String exitNode, String exactChainName) {
    if (exactChainName != null && !exactChainName.isEmpty()) {
      return exactChainName.equals(exitNode)
          || (chain != null && chain.contains("[" + exactChainName + "]"));
    }
    if (exitNode != null && (exitNode.equals("链式落地") || exitNode.matches("^链式落地 \\d+$")
        || exitNode.equals("链式代理") || exitNode.matches("^链式代理 \\d+$"))) {
      return true;
    }
    return chain != null && (chain.contains("[链式落地]") || chain.matches(".*\\[链式落地 \\d+\\].*"));
  }

  private static String failureReason(String rest) {
    int at = rest.indexOf("error:");
    String text = at < 0 ? rest : rest.substring(at + 6);
    int newline = text.indexOf('\n');
    if (newline >= 0) text = text.substring(0, newline);
    String lower = text.trim().toLowerCase(Locale.ROOT);
    if (lower.isEmpty()) return "拨号失败";
    if (lower.contains("network is unreachable") || lower.contains("no route to host"))
      return "到出口的网络不可达";
    if (lower.contains("bad handshake")
        || lower.contains("websocket:")
        || lower.contains("unexpected http status")) return "WebSocket 握手失败";
    if (lower.contains("authentication failed")
        || lower.contains("invalid user")
        || lower.contains("invalid auth")) return "上游认证失败";
    if (lower.contains("connection refused")) return "出口拒绝连接";
    if (lower.contains("certificate") || lower.contains("x509:")) return "上游证书验证失败";
    if (lower.contains("lookup ")
        || lower.contains("no such host")
        || lower.contains("dns resolve")) return "上游域名解析失败";
    if (lower.contains("i/o timeout")
        || lower.contains("deadline exceeded")
        || lower.contains("timeout")) return "上游连接超时";
    if (lower.contains("connection reset")
        || lower.contains("broken pipe")
        || lower.contains("eof")) return "上游连接中断";
    if (lower.contains("context canceled")) return "连接已取消";
    // Strict allowlist: never echo raw unrecognized upstream error text, hostnames or credentials.
    return "上游连接失败";
  }

  private static String clip(String text, int limit) {
    String value = text == null ? "" : text.trim();
    return value.length() > limit ? value.substring(0, limit).trim() : value;
  }
}
