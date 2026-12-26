package app.lunelle.route;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.HashSet;
import java.util.Set;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * ISP / 静态住宅 IP（家宽落地）的解析、校验、脱敏与持久化。
 *
 * <p>凭据按 YAML 原始标量读取，与桌面端
 * {@code LunelleRoute-PC/src/core/residentialProxy.js} 保持一致：
 *
 * <ul>
 *   <li>{@code scheme://user:pass@host:port#备注}（socks5 / socks5h / http / https）
 *   <li>{@code user:pass@host:port}
 *   <li>{@code host:port:user:pass}（住宅 IP 卖家最常见格式，密码可含冒号）
 *   <li>{@code host:port}（无认证）
 * </ul>
 *
 * <p>注意 Mihomo 中 HTTPS 代理的 {@code type} 是 {@code http} 加 {@code tls: true}，不是
 * {@code https}。
 */
public final class ResidentialProxy {
  public static final List<String> PROTOCOLS =
      Collections.unmodifiableList(Arrays.asList("socks5", "http", "https"));
  public static final List<String> ISP_TAGS =
      Collections.unmodifiableList(Arrays.asList("双ISP家宽", "静态住宅", "原生住宅", "ISP落地", "自定义"));
  public static final List<String> STUN_BLOCK_RULES =
      Collections.unmodifiableList(
          Arrays.asList(
              "AND,((NETWORK,UDP),(DST-PORT,3478)),REJECT",
              "AND,((NETWORK,UDP),(DST-PORT,5349)),REJECT",
              "AND,((NETWORK,UDP),(DST-PORT,19302)),REJECT"));

  private static final int MAX_NAME = 64;
  private static final int MAX_NOTE = 128;
  private static final int MAX_CREDENTIAL = 512;
  private static final int MAX_HOST = 253;
  private static final int MAX_BATCH_CHARS = 32768;
  private static final int MAX_BATCH_NODES = 64;
  private static final int FIELDS = 12;
  private static final String HEADER = "#LUNELLE-RESIDENTIAL/1";

  private static final Pattern URI = Pattern.compile("^([A-Za-z][A-Za-z0-9+.-]*)://(.*)$");
  private static final Pattern CONTROL = Pattern.compile("[\\u0000-\\u001f\\u007f]");
  private static final Pattern WHITESPACE = Pattern.compile("\\s");
  private static final Pattern PORT = Pattern.compile("^\\d{1,5}$");
  private static final Pattern IPV4 =
      Pattern.compile(
          "^(?:(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)$");
  private static final Pattern NUMERIC_V4 = Pattern.compile("^\\d{1,3}(?:\\.\\d{1,3}){3}$");
  private static final Pattern DOMAIN =
      Pattern.compile(
          "^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
              + "(?:\\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$");

  private ResidentialProxy() {}

  /** 不可变的住宅 IP 节点。 */
  public static final class Node {
    public final String id;
    public final String name;
    public final String protocol;
    public final String server;
    public final int port;
    public final String username;
    public final String password;
    public final boolean udp;
    public final boolean tls;
    public final boolean skipCertVerify;
    public final String ispTag;
    public final String note;

    public Node(
        String name,
        String protocol,
        String server,
        int port,
        String username,
        String password,
        boolean udp,
        boolean tls,
        boolean skipCertVerify,
        String ispTag,
        String note) {
      this(
          UUID.randomUUID().toString(),
          name,
          protocol,
          server,
          port,
          username,
          password,
          udp,
          tls,
          skipCertVerify,
          ispTag,
          note);
    }

    public Node(
        String id,
        String name,
        String protocol,
        String server,
        int port,
        String username,
        String password,
        boolean udp,
        boolean tls,
        boolean skipCertVerify,
        String ispTag,
        String note) {
      this.id = id == null ? UUID.randomUUID().toString() : id;
      this.name = name == null ? "" : name;
      this.protocol = protocol == null ? "" : protocol;
      this.server = server == null ? "" : server;
      this.port = port;
      this.username = username == null ? "" : username;
      this.password = password == null ? "" : password;
      this.udp = udp;
      this.tls = tls;
      this.skipCertVerify = skipCertVerify;
      this.ispTag = ispTag == null ? "" : ispTag;
      this.note = note == null ? "" : note;
    }
  }

  /** 批量解析结果：成功节点与带行号的错误说明。 */
  public static final class BatchResult {
    public final List<Node> nodes;
    public final List<String> errors;

    public BatchResult(List<Node> nodes, List<String> errors) {
      this.nodes = Collections.unmodifiableList(new ArrayList<Node>(nodes));
      this.errors = Collections.unmodifiableList(new ArrayList<String>(errors));
    }
  }

  /**
   * 解析单行住宅 IP；空行与 {@code #} 注释行返回 {@code null}。
   *
   * @param defaultProtocol 无 scheme 时使用的协议，默认 {@code socks5}
   * @param defaultTag 无备注时生成名称所用的 ISP 标签，默认 {@code 静态住宅}
   * @throws IllegalArgumentException 协议、主机、端口、凭据不合法时抛出中文说明
   */
  public static Node parseLine(String line, String defaultProtocol, String defaultTag) {
    String text = line == null ? "" : line.trim();
    if (text.isEmpty() || text.startsWith("#")) return null;
    String tag = normalizeTag(defaultTag);
    String protocol = normalizeProtocol(defaultProtocol == null ? "socks5" : defaultProtocol);
    if (URI.matcher(text).matches()) return parseUri(text, tag);
    return parsePlain(text, protocol, tag);
  }

  static List<Node> uniqueNodes(List<Node> incoming, List<Node> existing) {
    Set<List<String>> seen = new HashSet<>();
    List<Node> result = new ArrayList<>();
    for (Node n : existing) seen.add(identity(n));
    for (Node n : incoming) if (n != null && seen.add(identity(n))) result.add(n);
    return result;
  }

  private static List<String> identity(Node n) {
    return Arrays.asList(n.protocol, n.server.toLowerCase(Locale.ROOT), Integer.toString(n.port), n.username);
  }

  private static boolean flag(Object value) {
    if (value == null || "false".equalsIgnoreCase(String.valueOf(value))) return false;
    if ("true".equalsIgnoreCase(String.valueOf(value))) return true;
    throw fail("开关字段无效。");
  }

  public static BatchResult extractResidentialFromYaml(String text, String defaultTag) {
    List<Node> result = new ArrayList<>();
    List<String> errors = new ArrayList<>();
    List<?> proxies;
    try {
      proxies = ProfileConfig.staticProfileProxies(ProfileConfig.lexicalMapping(text));
    } catch (RuntimeException malformed) {
      return new BatchResult(result, Collections.singletonList("住宅 YAML 无效，请检查缩进和引号。"));
    }
    for (int i = 0; i < proxies.size(); i++) {
      try {
        Map<String, Object> p = ProfileConfig.dict(proxies.get(i));
        String type = (String) p.get("type"), name = (String) p.get("name");
        if (!PROTOCOLS.contains(type) || ChainAdvisor.isInformation(name)) continue;
        String dialer = (String) p.get("dialer-proxy");
        if (dialer != null && !dialer.isEmpty() && !"DIRECT".equals(dialer)) throw fail("依赖其他代理。");
        boolean tls = "https".equals(type) || flag(p.get("tls"));
        Node n = assemble(tls && "http".equals(type) ? "https" : type,
            (String) p.get("server"), (String) p.get("port"), (String) p.get("username"),
            (String) p.get("password"), name, defaultTag);
        result.add(new Node(n.name, n.protocol, n.server, n.port, n.username, n.password,
            "socks5".equals(type) && flag(p.get("udp")), tls, flag(p.get("skip-cert-verify")), n.ispTag, ""));
      } catch (RuntimeException invalid) {
        errors.add("第 " + (i + 1) + " 个节点参数无效或依赖其他前置代理，已跳过。");
      }
    }
    if (result.isEmpty() && errors.isEmpty()) errors.add("未找到可提取的 SOCKS5、HTTP 或 HTTPS 节点。");
    List<Node> unique = uniqueNodes(result, Collections.emptyList());
    if (unique.size() > MAX_BATCH_NODES)
      return new BatchResult(Collections.emptyList(), Collections.singletonList("一次最多导入 64 个住宅 IP。"));
    return new BatchResult(unique, errors);
  }

  private static final Pattern YAML = Pattern.compile("(?m)(?:^|[\\{,])\\s*[\"']?(?:proxies|proxy-providers)[\"']?\\s*:");

  public static BatchResult parseBatch(String text, String defaultProtocol, String defaultTag) {
    String body = text == null ? "" : text;
    if (YAML.matcher(body).find()) return extractResidentialFromYaml(body, defaultTag);
    if (body.length() > MAX_BATCH_CHARS) return new BatchResult(
        Collections.emptyList(), Collections.singletonList("输入过长（最多 32,768 个字符）"));
    List<Node> nodes = new ArrayList<Node>();
    List<String> errors = new ArrayList<String>();
    String[] lines = body.split("\\r?\\n", -1);
    for (int i = 0; i < lines.length; i++) {
      if (nodes.size() >= MAX_BATCH_NODES) break;
      try {
        Node node = parseLine(lines[i], defaultProtocol, defaultTag);
        if (node != null) nodes.add(node);
      } catch (IllegalArgumentException exception) {
        errors.add("第 " + (i + 1) + " 行：" + exception.getMessage());
      }
    }
    return new BatchResult(uniqueNodes(nodes, Collections.emptyList()), errors);
  }

  /** 输出 Mihomo v1.19.34 可直接使用的 proxy 映射。 */
  public static Map<String, Object> toMihomoMap(Node node, String resolvedName) {
    if (node == null) throw fail("住宅 IP 节点无效。");
    if (!PROTOCOLS.contains(node.protocol)) {
      throw fail("住宅 IP 协议不受支持：" + node.protocol + "（仅支持 socks5、http、https）");
    }
    String name = resolvedName == null || resolvedName.trim().isEmpty() ? node.name : resolvedName.trim();
    if (name == null || name.isEmpty()) throw fail("住宅 IP 节点名称不能为空。");
    if (node.server.isEmpty()) throw fail("住宅 IP 主机不能为空。");
    if (node.port < 1 || node.port > 65535) throw fail("住宅 IP 端口必须是 1..65535 的整数。");
    boolean socks = "socks5".equals(node.protocol);
    Map<String, Object> map = new LinkedHashMap<String, Object>();
    map.put("name", name);
    map.put("type", "https".equals(node.protocol) ? "http" : node.protocol);
    map.put("server", node.server);
    map.put("port", Integer.valueOf(node.port));
    map.put("udp", Boolean.valueOf(socks && node.udp));
    if (!node.username.isEmpty()) map.put("username", node.username);
    if (!node.password.isEmpty()) map.put("password", node.password);
    if ("https".equals(node.protocol) || node.tls) map.put("tls", Boolean.TRUE);
    if (node.skipCertVerify) map.put("skip-cert-verify", Boolean.TRUE);
    return map;
  }

  /** IPv4 掩码中间/后段，IPv6 掩码后半段，域名保留首尾。 */
  public static String maskEndpoint(String server, int port) {
    String host = server == null ? "" : server;
    StringBuilder masked = new StringBuilder();
    if (IPV4.matcher(host).matches()) {
      String[] parts = host.split("\\.");
      masked.append(parts[0]).append('.').append(parts[1]).append(".*.*");
    } else if (host.indexOf(':') >= 0) {
      List<String> groups = new ArrayList<String>();
      for (String group : host.split(":")) if (!group.isEmpty()) groups.add(group);
      if (groups.isEmpty()) {
        masked.append("****");
      } else {
        for (int i = 0; i < groups.size() && i < 3; i++) {
          if (i > 0) masked.append(':');
          masked.append(groups.get(i));
        }
      }
      masked.append(":****:****");
    } else if (host.indexOf('.') > 0) {
      int dot = host.lastIndexOf('.');
      String head = host.substring(0, dot);
      masked
          .append(head.length() <= 2 ? head : head.substring(0, 2))
          .append("***.")
          .append(host.substring(dot + 1));
    } else {
      masked.append(host.isEmpty() ? "***" : host.substring(0, 1) + "***");
    }
    return masked.append(':').append(port).toString();
  }

  /** 持久化格式：一行一个节点，字段以制表符分隔，字符串安全转义。 */
  public static String serializeList(List<Node> nodes) {
    StringBuilder out = new StringBuilder();
    out.append(HEADER).append('\n');
    if (nodes == null) return out.toString();
    for (Node node : nodes) {
      if (node == null) continue;
      out.append(escape(node.id)).append('\t')
          .append(escape(node.name)).append('\t')
          .append(escape(node.protocol)).append('\t')
          .append(escape(node.server)).append('\t')
          .append(node.port).append('\t')
          .append(escape(node.username)).append('\t')
          .append(escape(node.password)).append('\t')
          .append(node.udp).append('\t')
          .append(node.tls).append('\t')
          .append(node.skipCertVerify).append('\t')
          .append(escape(node.ispTag)).append('\t')
          .append(escape(node.note)).append('\n');
    }
    return out.toString();
  }

  /** 读取 {@link #serializeList(List)} 生成的内容；空内容返回空列表。 */
  public static List<Node> deserializeList(String raw) {
    List<Node> nodes = new ArrayList<Node>();
    if (raw == null || raw.isEmpty()) return nodes;
    String[] lines = raw.split("\n", -1);
    for (String line : lines) {
      String row = line.endsWith("\r") ? line.substring(0, line.length() - 1) : line;
      if (row.isEmpty() || HEADER.equals(row)) continue;
      String[] fields = row.split("\t", -1);
      if (fields.length != FIELDS) throw fail("住宅 IP 数据格式已损坏。");
      if (!PORT.matcher(fields[4]).matches()) throw fail("住宅 IP 数据端口无效。");
      int port = Integer.parseInt(fields[4]);
      if (port < 1 || port > 65535) throw fail("住宅 IP 数据端口无效。");
      nodes.add(
          new Node(
              unescape(fields[0]),
              unescape(fields[1]),
              unescape(fields[2]),
              unescape(fields[3]),
              port,
              unescape(fields[5]),
              unescape(fields[6]),
              parseBoolean(fields[7]),
              parseBoolean(fields[8]),
              parseBoolean(fields[9]),
              unescape(fields[10]),
              unescape(fields[11])));
    }
    return nodes;
  }

  private static Node parseUri(String text, String defaultTag) {
    java.util.regex.Matcher matcher = URI.matcher(text);
    if (!matcher.matches()) throw fail("住宅 IP 格式无法识别。");
    String rawScheme = matcher.group(1).toLowerCase(Locale.ROOT);
    String protocol = "socks5h".equals(rawScheme) ? "socks5" : rawScheme;
    if (!PROTOCOLS.contains(protocol)) {
      throw fail("住宅 IP 协议不受支持");
    }
    String rest = matcher.group(2);
    String remark = "";
    int hash = rest.indexOf('#');
    if (hash >= 0) {
      remark = percent(rest.substring(hash + 1));
      rest = rest.substring(0, hash);
    }
    int query = rest.indexOf('?');
    if (query >= 0) rest = rest.substring(0, query);
    String username = "";
    String password = "";
    int at = rest.lastIndexOf('@');
    if (at >= 0) {
      String info = rest.substring(0, at);
      rest = rest.substring(at + 1);
      int colon = info.indexOf(':');
      if (colon >= 0) {
        username = percent(info.substring(0, colon));
        password = percent(info.substring(colon + 1));
      } else {
        username = percent(info);
      }
    }
    String[] hostPort = splitHostPort(rest);
    return assemble(protocol, hostPort[0], hostPort[1], username, password, remark, defaultTag);
  }

  private static Node parsePlain(String text, String defaultProtocol, String defaultTag) {
    String body = text;
    String remark = "";
    int hash = body.indexOf('#');
    if (hash >= 0) {
      remark = percent(body.substring(hash + 1));
      body = body.substring(0, hash);
    }
    String username = "";
    String password = "";
    String host;
    String port;
    int at = body.lastIndexOf('@');
    if (at >= 0) {
      String info = body.substring(0, at);
      body = body.substring(at + 1);
      int colon = info.indexOf(':');
      if (colon < 0) throw fail("住宅 IP 缺少密码，请使用 用户名:密码@主机:端口 格式。");
      username = percent(info.substring(0, colon));
      password = percent(info.substring(colon + 1));
      String[] hostPort = splitHostPort(body);
      host = hostPort[0];
      port = hostPort[1];
    } else if (body.startsWith("[")) {
      int end = body.indexOf(']');
      if (end < 0) throw fail("住宅 IP 的 IPv6 地址缺少右方括号。");
      host = body.substring(1, end);
      String rest = body.substring(end + 1);
      if (!rest.startsWith(":")) throw fail("住宅 IP 缺少端口，请使用 [IPv6]:端口 格式。");
      String[] parts = rest.substring(1).split(":", -1);
      if (parts.length == 0 || parts[0].isEmpty()) throw fail("住宅 IP 缺少端口。");
      port = parts[0];
      if (parts.length >= 2) username = parts[1];
      if (parts.length >= 3) password = joinFrom(parts, 2);
    } else {
      String[] parts = body.split(":", -1);
      if (parts.length == 2) {
        host = parts[0];
        port = parts[1];
      } else if (parts.length >= 4) {
        host = parts[0];
        port = parts[1];
        username = parts[2];
        password = joinFrom(parts, 3);
      } else {
        throw fail("住宅 IP 格式无法识别，请使用 主机:端口:用户名:密码 或 用户名:密码@主机:端口。");
      }
    }
    return assemble(defaultProtocol, host, port, username, password, remark, defaultTag);
  }

  private static String joinFrom(String[] parts, int start) {
    StringBuilder out = new StringBuilder(parts[start]);
    for (int i = start + 1; i < parts.length; i++) out.append(':').append(parts[i]);
    return out.toString();
  }

  private static String[] splitHostPort(String text) {
    if (text.startsWith("[")) {
      int end = text.indexOf(']');
      if (end < 0) throw fail("住宅 IP 的 IPv6 地址缺少右方括号。");
      String rest = text.substring(end + 1);
      if (!rest.startsWith(":") || rest.length() < 2) {
        throw fail("住宅 IP 缺少端口，请使用 [IPv6]:端口 格式。");
      }
      return new String[] {text.substring(1, end), rest.substring(1)};
    }
    int colon = text.lastIndexOf(':');
    if (colon < 0 || colon == text.length() - 1) {
      throw fail("住宅 IP 缺少端口，请使用 主机:端口 格式。");
    }
    return new String[] {text.substring(0, colon), text.substring(colon + 1)};
  }

  private static Node assemble(
      String protocolValue,
      String serverValue,
      String portValue,
      String usernameValue,
      String passwordValue,
      String remark,
      String defaultTag) {
    String protocol = normalizeProtocol(protocolValue);
    String server = validateServer(serverValue);
    int port = parsePort(portValue);
    String username = credential(usernameValue, "用户名");
    String password = credential(passwordValue, "密码");
    String tag = normalizeTag(defaultTag);
    String name = buildName(remark, tag, server, port);
    return new Node(
        name,
        protocol,
        server,
        port,
        username,
        password,
        false,
        "https".equals(protocol),
        false,
        tag,
        "");
  }

  private static String normalizeProtocol(String value) {
    String protocol = value == null ? "" : value.trim().toLowerCase(Locale.ROOT);
    if (!PROTOCOLS.contains(protocol)) {
      throw fail("住宅 IP 协议不受支持");
    }
    return protocol;
  }

  private static String normalizeTag(String value) {
    String tag = value == null ? "" : value.trim();
    return ISP_TAGS.contains(tag) ? tag : "静态住宅";
  }

  private static String validateServer(String value) {
    String server = value == null ? "" : value.trim();
    if (server.isEmpty()) throw fail("住宅 IP 主机不能为空。");
    if (server.length() > MAX_HOST) throw fail("住宅 IP 主机长度不能超过 253 个字符。");
    if (CONTROL.matcher(server).find()
        || WHITESPACE.matcher(server).find()
        || server.indexOf(',') >= 0
        || server.indexOf('/') >= 0) {
      throw fail("住宅 IP 主机包含非法字符（空格、逗号、控制字符或路径斜杠）。");
    }
    String bare = server;
    if (server.startsWith("[") && server.endsWith("]")) {
      bare = server.substring(1, server.length() - 1);
    }
    if (IPV4.matcher(bare).matches()) return bare;
    if (isIpv6(bare)) return bare;
    if (NUMERIC_V4.matcher(bare).matches()) throw fail("住宅 IP 的 IPv4 地址无效");
    for (int i = 0; i < server.length(); i++) {
      if (server.charAt(i) > 0x7e) {
        throw fail("住宅 IP 域名只能使用 ASCII 字符，请填写 punycode 域名。");
      }
    }
    if (!DOMAIN.matcher(server).matches()) throw fail("住宅 IP 域名格式无效");
    return server.toLowerCase(Locale.ROOT);
  }

  private static boolean isIpv6(String host) {
    if (host.indexOf(':') < 0) return false;
    for (int i = 0; i < host.length(); i++) {
      char c = host.charAt(i);
      boolean hex =
          (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
      if (!hex && c != ':' && c != '.') return false;
    }
    try {
      InetAddress.getByName(host);
      return true;
    } catch (Exception exception) {
      return false;
    }
  }

  private static int parsePort(String value) {
    String text = value == null ? "" : value.trim();
    if (!PORT.matcher(text).matches()) throw fail("端口无效");
    int port = Integer.parseInt(text);
    if (port < 1 || port > 65535) throw fail("端口无效");
    return port;
  }

  private static String credential(String value, String label) {
    if (value == null) return "";
    if (value.length() > MAX_CREDENTIAL) {
      throw fail("住宅 IP " + label + "长度不能超过 512 个字符。");
    }
    if (CONTROL.matcher(value).find()) {
      throw fail("住宅 IP " + label + "不能包含换行或控制字符。");
    }
    return value;
  }

  private static String buildName(String remark, String tag, String server, int port) {
    String custom = cleanLabel(remark);
    if (!custom.isEmpty()) return custom;
    return cleanLabel(tag + " · " + maskEndpoint(server, port));
  }

  private static String cleanLabel(String text) {
    if (text == null) return "";
    String value = CONTROL.matcher(text).replaceAll("").replace(',', ' ');
    value = WHITESPACE.matcher(value).replaceAll(" ").trim();
    if (value.codePointCount(0, value.length()) <= MAX_NAME) return value;
    return value.substring(0, value.offsetByCodePoints(0, MAX_NAME));
  }

  private static String percent(String text) {
    if (text == null || text.isEmpty() || text.indexOf('%') < 0) return text == null ? "" : text;
    byte[] input = text.getBytes(java.nio.charset.StandardCharsets.UTF_8);
    byte[] out = new byte[input.length];
    int length = 0;
    for (int i = 0; i < input.length; i++) {
      int value = input[i] & 0xff;
      if (value == '%' && i + 2 < input.length) {
        int high = Character.digit((char) input[i + 1], 16);
        int low = Character.digit((char) input[i + 2], 16);
        if (high >= 0 && low >= 0) {
          out[length++] = (byte) ((high << 4) | low);
          i += 2;
          continue;
        }
      }
      out[length++] = (byte) value;
    }
    return new String(out, 0, length, java.nio.charset.StandardCharsets.UTF_8);
  }

  private static String escape(String value) {
    if (value == null) return "";
    StringBuilder out = new StringBuilder(value.length() + 8);
    for (int i = 0; i < value.length(); i++) {
      char c = value.charAt(i);
      switch (c) {
        case '\\':
          out.append("\\\\");
          break;
        case '\t':
          out.append("\\t");
          break;
        case '\n':
          out.append("\\n");
          break;
        case '\r':
          out.append("\\r");
          break;
        case '"':
          out.append("\\\"");
          break;
        default:
          if (c < 0x20 || c == 0x7f) {
            out.append("\\u");
            String hex = Integer.toHexString(c);
            for (int pad = hex.length(); pad < 4; pad++) out.append('0');
            out.append(hex);
          } else {
            out.append(c);
          }
      }
    }
    return out.toString();
  }

  private static String unescape(String text) {
    StringBuilder out = new StringBuilder(text.length());
    for (int i = 0; i < text.length(); i++) {
      char c = text.charAt(i);
      if (c != '\\') {
        out.append(c);
        continue;
      }
      i++;
      if (i >= text.length()) throw fail("住宅 IP 数据包含不完整的转义序列。");
      char next = text.charAt(i);
      switch (next) {
        case 'n':
          out.append('\n');
          break;
        case 'r':
          out.append('\r');
          break;
        case 't':
          out.append('\t');
          break;
        case '\\':
          out.append('\\');
          break;
        case '"':
          out.append('"');
          break;
        case 'u':
          if (i + 4 >= text.length()) throw fail("住宅 IP 数据包含不完整的 Unicode 转义。");
          try {
            out.append((char) Integer.parseInt(text.substring(i + 1, i + 5), 16));
          } catch (NumberFormatException exception) {
            throw fail("住宅 IP 数据包含非法 Unicode 转义。");
          }
          i += 4;
          break;
        default:
          throw fail("住宅 IP 数据包含未知转义字符。");
      }
    }
    return out.toString();
  }

  private static boolean parseBoolean(String text) {
    if ("true".equals(text)) return true;
    if ("false".equals(text)) return false;
    throw fail("住宅 IP 数据布尔字段无效。");
  }

  private static IllegalArgumentException fail(String message) {
    return new IllegalArgumentException(message);
  }
}
