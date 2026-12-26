package app.lunelle.route;

import java.io.IOException;
import java.net.*;
import java.util.*;
import java.util.concurrent.TimeUnit;
import java.util.regex.*;
import javax.net.SocketFactory;

/**
 * Attributes a core route event to one user-initiated probe using its source port and destination.
 */
final class WebTrace {
  private static final Pattern PORT = Pattern.compile(":(\\d+)(?:\\([^)]*\\))?$");
  private final Set<Integer> ports = new HashSet<>();
  private final Set<String> hosts = new HashSet<>();
  private int generation;
  private long until, started;
  private String via = "", problem = "";

  synchronized String recentNodeIssue() {
    NodeDns.Failure latest = RouteService.nodeFailure;
    return latest != null && generation != 0 && latest.time - started >= 0
        ? WebFailure.nodeDns(latest) : "";
  }

  synchronized String problem() {
    return problem;
  }

  void begin(int id) {
    synchronized (this) {
      resetState();
      generation = id;
      hosts.add("www.gstatic.com");
      started = System.nanoTime();
      until = started + TimeUnit.SECONDS.toNanos(25);
    }
    RouteEvents.syncNativeGate();
  }

  private void resetState() {
    generation = 0;
    until = 0;
    ports.clear();
    hosts.clear();
    via = "";
    problem = "";
  }

  void clear() {
    synchronized (this) {
      resetState();
    }
    RouteEvents.syncNativeGate();
  }

  void finish(int id) {
    synchronized (this) {
      if (generation == id) until = System.nanoTime() + TimeUnit.SECONDS.toNanos(2);
    }
    RouteEvents.syncNativeGate();
  }

  synchronized boolean listening() {
    return generation != 0 && System.nanoTime() - until < 0;
  }

  synchronized String result() {
    return via;
  }

  synchronized void resolved(int id, List<InetAddress> addresses) {
    if (generation == id) for (InetAddress address : addresses) hosts.add(address.getHostAddress());
  }

  synchronized void register(int id, int port) {
    if (generation == id) ports.add(port);
  }

  synchronized void observe(String line) {
    if (!listening() || !line.startsWith("[TCP] ")) return;
    int arrow = line.indexOf(" --> ");
    if (arrow < 0) return;
    Matcher match = PORT.matcher(line.substring(0, arrow));
    if (!match.find()
        || match.group(1).length() > 5
        || !ports.contains(Integer.parseInt(match.group(1)))) return;
    String tail = line.substring(arrow + 5);
    int end = tail.indexOf(' ');
    if (end < 4 || !tail.substring(0, end).endsWith(":443")) return;
    String host = tail.substring(0, end - 4);
    if (host.startsWith("[") && host.endsWith("]")) {
      try {
        host = InetAddress.getByName(host).getHostAddress();
      } catch (UnknownHostException e) {
        return;
      }
    }
    if (!hosts.contains(host)) return;
    int using = tail.lastIndexOf(" using ");
    if (using >= 0) {
      via = tail.substring(using + 7);
      problem = "";
    } else if (line.startsWith("[TCP] dial ")) {
      int split = line.indexOf(" (match ");
      if (split < 0) split = line.lastIndexOf(' ', match.start());
      if (split > 11) {
        problem = dialFailure(tail);
        if ("上游域名解析失败".equals(problem)) {
          if (!DohBootstrap.lastError.isEmpty()) problem = DohBootstrap.lastError;
          else {
            String recent = recentNodeIssue();
            if (!recent.isEmpty()) problem = recent;
          }
        }
        via = line.substring(11, split) + "（" + problem + "）";
      }
    }
    if (via.length() > 140) via = via.substring(0, 140);
  }

  private static String dialFailure(String line) {
    int pos = line.indexOf(" error: ");
    String reason = pos < 0 ? "" : line.substring(pos + 8).toLowerCase(Locale.ROOT);
    if (reason.contains("network is unreachable") || reason.contains("no route to host"))
      return "到出口的网络不可达";
    if (reason.contains("bad handshake")
        || reason.contains("websocket:")
        || reason.contains("unexpected http status")) return "WebSocket 握手失败";
    if (reason.contains("authentication failed")
        || reason.contains("invalid user")
        || reason.contains("invalid auth")) return "上游认证失败";
    if (reason.contains("connection refused")) return "出口拒绝连接";
    if (reason.contains("certificate") || reason.contains("x509:")) return "上游证书验证失败";
    if (reason.contains("lookup ")
        || reason.contains("no such host")
        || reason.contains("dns resolve")) return "上游域名解析失败";
    if (reason.contains("i/o timeout") || reason.contains("deadline exceeded")) return "上游连接超时";
    if (reason.contains("connection reset")
        || reason.contains("broken pipe")
        || reason.contains("eof")) return "上游连接中断";
    return "拨号失败";
  }

  SocketFactory sockets(SocketFactory delegate, int id) {
    return new SocketFactory() {
      private Socket open(InetSocketAddress local, InetSocketAddress remote) throws IOException {
        Socket socket = delegate.createSocket();
        try {
          socket.bind(local);
          register(id, socket.getLocalPort());
          if (remote != null) socket.connect(remote);
          return socket;
        } catch (IOException | RuntimeException problem) {
          socket.close();
          throw problem;
        }
      }

      @Override
      public Socket createSocket() throws IOException {
        return open(null, null);
      }

      @Override
      public Socket createSocket(String h, int p) throws IOException {
        return open(null, new InetSocketAddress(h, p));
      }

      @Override
      public Socket createSocket(InetAddress h, int p) throws IOException {
        return open(null, new InetSocketAddress(h, p));
      }

      @Override
      public Socket createSocket(String h, int p, InetAddress l, int lp) throws IOException {
        return open(new InetSocketAddress(l, lp), new InetSocketAddress(h, p));
      }

      @Override
      public Socket createSocket(InetAddress h, int p, InetAddress l, int lp) throws IOException {
        return open(new InetSocketAddress(l, lp), new InetSocketAddress(h, p));
      }
    };
  }
}
