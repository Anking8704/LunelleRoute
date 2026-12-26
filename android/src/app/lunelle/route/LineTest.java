package app.lunelle.route;

import android.content.SharedPreferences;
import java.io.*;
import java.net.*;
import java.util.*;
import java.util.concurrent.*;
import okhttp3.*;
import org.json.JSONObject;

/** Only one explicit test runs at a time. The Android UI can be recreated while it runs. */
final class LineTest {
  static final int DOWNLOAD = 4 * 1024 * 1024, UPLOAD = 2 * 1024 * 1024;
  static final String SERVER = "https://speed.cloudflare.com";
  private static final ExecutorService worker = Executors.newSingleThreadExecutor();
  private static volatile LineTest current;
  private static String lastProfile = "", message = "";
  private final BenchRoute route;
  private final String profile, node, rawProfile;
  private final boolean bandwidth, google;
  private final SharedPreferences prefs;
  private volatile boolean stopped;
  private volatile Call call;
  private final WebTrace trace = new WebTrace();
  private int probeNumber;

  static WebTrace activeTrace() {
    LineTest active = current;
    return active == null ? null : active.trace;
  }

  private LineTest(
      BenchRoute route,
      String id,
      String node,
      boolean bandwidth,
      boolean google,
      SharedPreferences prefs,
      String rawProfile) {
    this.route = route;
    this.profile = id;
    this.node = node;
    this.bandwidth = bandwidth;
    this.google = google;
    this.prefs = prefs;
    this.rawProfile = rawProfile == null ? "" : rawProfile;
  }

  static synchronized boolean running() {
    return current != null;
  }

  static synchronized String summary(SharedPreferences prefs, String id) {
    if (id.equals(lastProfile) && !message.isEmpty()) return message;
    return prefs.getString("test.last." + id, "");
  }

  static synchronized void start(Store store, String node, boolean bandwidth) {
    start(store, node, bandwidth, false);
  }

  static synchronized void start(Store store, String node, boolean bandwidth, boolean google) {
    if (current != null) throw new IllegalStateException("已有测试正在进行。");
    BenchRoute route = RouteService.bench;
    String id = store.current();
    if (route == null || !RouteService.active || !id.equals(RouteService.liveId))
      throw new IllegalStateException("请先连接当前配置。");
    String raw = "";
    if (node.isEmpty()) {
      try {
        raw = store.raw(id);
      } catch (Exception ignored) {
      }
    }
    LineTest test = new LineTest(route, id, node, bandwidth, google, store.prefs, raw);
    current = test;
    lastProfile = id;
    message = node + " · 正在准备";
    RouteService.serial.execute(
        () -> {
          try {
            test.check();
            if (node.isEmpty()) {
              worker.execute(() -> test.batch(client(route)));
              return;
            }
            if (!Core.select(Core.utf(route.group), Core.utf(node))
                || !node.equals(
                    new JSONObject(Core.text(Core.group(Core.utf(route.group)))).optString("now")))
              throw new IOException("节点已变更，请重新选择。");
            worker.execute(test::measure);
          } catch (Exception e) {
            test.failed(e);
          }
        });
  }

  static void cancel() {
    Call activeCall;
    WebTrace activeTrace;
    synchronized (LineTest.class) {
      if (current == null) return;
      current.stopped = true;
      activeCall = current.call;
      activeTrace = current.trace;
      message = current.node.isEmpty() ? "批量测速已取消" : current.node + " · 已取消";
      current = null;
    }
    if (activeCall != null) activeCall.cancel();
    activeTrace.clear();
  }

  private void check() throws IOException {
    if (stopped || route != RouteService.bench) throw new IOException("测试已取消");
  }

  private void stage(String stage) throws IOException {
    synchronized (LineTest.class) {
      check();
      message = node.isEmpty() ? stage : node + " · " + stage;
    }
  }

  private void failed(Exception e) {
    synchronized (LineTest.class) {
      if (current != this) return;
      String detail = e instanceof java.io.InterruptedIOException ? "请求超时" : e.getMessage();
      if (detail == null) detail = "连接失败";
      message =
          (node.isEmpty() ? "批量测速" : node) + " · " + detail.replaceAll("https?://[^\\s]+", "测速服务器");
      current = null;
    }
  }

  static OkHttpClient client(BenchRoute route) {
    return new OkHttpClient.Builder()
        .proxy(new Proxy(Proxy.Type.HTTP, new InetSocketAddress("127.0.0.1", route.port)))
        .proxyAuthenticator(
            (info, response) -> {
              if (response.request().header("Proxy-Authorization") != null) return null;
              return response
                  .request()
                  .newBuilder()
                  .header("Proxy-Authorization", Credentials.basic("route", route.password))
                  .build();
            })
        .protocols(Collections.singletonList(Protocol.HTTP_1_1))
        .connectTimeout(7, TimeUnit.SECONDS)
        .readTimeout(12, TimeUnit.SECONDS)
        .writeTimeout(12, TimeUnit.SECONDS)
        .callTimeout(30, TimeUnit.SECONDS)
        .followRedirects(false)
        .retryOnConnectionFailure(false)
        .build();
  }

  private void measure() {
    OkHttpClient client = client(route);

    try {
      if (google) {
        stage("正在检测指定节点的 Google HTTPS");
        long ms = googleDelay(client);
        synchronized (LineTest.class) {
          check();
          message = node + " · Google HTTPS 通过 · " + ms + " ms";
          current = null;
        }
        return;
      }
      long[] latency = new long[3];
      for (int i = 0; i < latency.length; i++) {
        stage("正在测延迟  " + (i + 1) + "/3");
        latency[i] = transfer(client, SERVER, 0, false);
      }
      Arrays.sort(latency);
      long ms = Math.round(latency[1] / 1e6);
      String result = "延迟 " + ms + " ms";
      if (bandwidth) {
        stage(result + "   ·   正在下载 4 MiB");
        long down = transfer(client, SERVER, DOWNLOAD, false);
        result += "   ↓ " + rate(DOWNLOAD, down);
        stage(result + "\n正在上传 2 MiB");
        long up = transfer(client, SERVER, UPLOAD, true);
        result += "   ↑ " + rate(UPLOAD, up);
      }
      synchronized (LineTest.class) {
        check();
        String time = new java.text.SimpleDateFormat("MM-dd HH:mm", Locale.ROOT).format(new Date());
        message = node + "   ·   " + time + "\n" + result;
        prefs.edit().putString("test.last." + profile, message).apply();
        current = null;
      }
    } catch (Exception e) {
      failed(e);
    } finally {
      client.connectionPool().evictAll();
    }
  }

  private long googleDelay(OkHttpClient base) throws IOException {
    int token = ++probeNumber;
    trace.begin(token);
    OkHttpClient client =
        VpnCheck.forWebProbe(
            base.newBuilder()
                .socketFactory(trace.sockets(javax.net.SocketFactory.getDefault(), token))
                .connectionPool(new ConnectionPool(0, 1, TimeUnit.SECONDS)));
    Call probe = client.newCall(VpnCheck.request());
    synchronized (LineTest.class) {
      check();
      call = probe;
    }
    long started = System.nanoTime();
    try (Response response = probe.execute()) {
      if (response.code() != 204) throw new IOException("Google 返回 HTTP " + response.code());
      return Math.max(1, TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started));
    } catch (IOException e) {
      String fromCore = trace.problem();
      if (!fromCore.isEmpty()) throw new IOException(fromCore, e);
      if (e.getMessage() != null && e.getMessage().startsWith("Google 返回 HTTP ")) throw e;
      throw new IOException(WebFailure.nodeReason(e), e);
    } finally {
      trace.finish(token);
      client.connectionPool().evictAll();
      call = null;
    }
  }

  static Map<String, String> extractServerMap(String rawYaml) {
    Map<String, String> map = new HashMap<>();
    if (rawYaml == null || rawYaml.trim().isEmpty()) return map;
    try {
      Map<String, Object> doc = ProfileConfig.mapping(rawYaml);
      for (Object item : ProfileConfig.list(doc.get("proxies"))) {
        Map<String, Object> p = ProfileConfig.dict(item);
        Object n = p.get("name"), s = p.get("server");
        if (n instanceof String && !((String) n).isEmpty() && s instanceof String) {
          String host = ((String) s).trim().toLowerCase(Locale.ROOT);
          if (!host.isEmpty()) map.put((String) n, host);
        }
      }
    } catch (RuntimeException ignored) {
    }
    return map;
  }

  static List<String> interleaveByServer(List<String> nodes, Map<String, String> serverMap) {
    if (nodes == null || nodes.size() <= 1) return nodes == null ? Collections.emptyList() : new ArrayList<>(nodes);
    Map<String, ArrayDeque<String>> buckets = new LinkedHashMap<>();
    for (String name : nodes) {
      String srv = serverMap == null ? null : serverMap.get(name);
      String key = (srv != null && !srv.isEmpty()) ? "host:" + srv : "node:" + name;
      buckets.computeIfAbsent(key, k -> new ArrayDeque<>()).addLast(name);
    }
    List<String> ordered = new ArrayList<>(nodes.size());
    boolean added = true;
    while (added) {
      added = false;
      for (ArrayDeque<String> q : buckets.values()) {
        if (!q.isEmpty()) {
          ordered.add(q.removeFirst());
          added = true;
        }
      }
    }
    return ordered;
  }

  private void pace(long ms) throws IOException {
    if (ms <= 0) return;
    long end = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(ms);
    while (System.nanoTime() < end) {
      check();
      try {
        Thread.sleep(Math.min(50L, TimeUnit.NANOSECONDS.toMillis(Math.max(1L, end - System.nanoTime()))));
      } catch (InterruptedException e) {
        Thread.currentThread().interrupt();
        throw new IOException("测试已取消");
      }
    }
  }

  private void batch(OkHttpClient client) {
    try {
      check();
      org.json.JSONArray members =
          new JSONObject(Core.text(Core.group(Core.utf(route.group)))).getJSONArray("proxies");
      List<String> rawNodes = new ArrayList<>();
      for (int i = 0; i < members.length(); i++) {
        JSONObject p = members.getJSONObject(i);
        if (!p.optBoolean("isGroup") && !route.excludedEntries.contains(p.optString("name"))
            && !ChainAdvisor.isInformation(p.optString("name"))
            && !Arrays.asList("direct", "reject", "rejectdrop", "pass", "dns", "compatible")
                .contains(p.optString("type").toLowerCase(Locale.ROOT)))
          rawNodes.add(p.getString("name"));
      }
      if (rawNodes.isEmpty()) throw new IOException("没有可测节点");
      Map<String, String> serverMap = extractServerMap(rawProfile);
      List<String> nodes = interleaveByServer(rawNodes, serverMap);
      route.batchResults.clear();
      int passed = 0, done = 0;
      List<String> failedNodes = new ArrayList<>();
      String lastHost = "";
      for (String name : nodes) {
        String curHost = serverMap.getOrDefault(name, "");
        if (!curHost.isEmpty() && curHost.equals(lastHost)) pace(120);
        lastHost = curHost;
        stage("Google HTTPS " + (++done) + "/" + nodes.size() + " · " + name);
        Future<Boolean> pick =
            RouteService.serial.submit(
                () -> {
                  check();
                  return Core.selectVerified(route.group, name);
                });
        String result;
        if (!pick.get()) {
          result = "节点不可用";
        } else {
          try {
            result = googleDelay(client) + " ms";
            passed++;
          } catch (IOException problem) {
            check();
            result = problem.getMessage();
            failedNodes.add(name);
          }
        }
        route.batchResults.put(name, result);
      }
      if (!failedNodes.isEmpty()) {
        pace(400);
        List<String> retryOrder = interleaveByServer(failedNodes, serverMap);
        int retryDone = 0;
        lastHost = "";
        for (String name : retryOrder) {
          String curHost = serverMap.getOrDefault(name, "");
          if (!curHost.isEmpty() && curHost.equals(lastHost)) pace(180);
          lastHost = curHost;
          stage("温和重试 " + (++retryDone) + "/" + retryOrder.size() + " · " + name);
          Future<Boolean> pick =
              RouteService.serial.submit(
                  () -> {
                    check();
                    return Core.selectVerified(route.group, name);
                  });
          if (!pick.get()) continue;
          try {
            String retryRes = googleDelay(client) + " ms";
            route.batchResults.put(name, retryRes);
            passed++;
          } catch (IOException ignored) {
            check();
          }
        }
      }
      synchronized (LineTest.class) {
        check();
        message = "Google HTTPS · " + passed + "/" + nodes.size() + " 个节点通过";
        current = null;
      }
    } catch (Exception e) {
      failed(e);
    } finally {
      client.connectionPool().evictAll();
    }
  }

  static String rate(int bytes, long nanos) {
    return String.format(Locale.ROOT, "%.1f Mbps", bytes * 8000.0 / Math.max(1L, nanos));
  }

  private long transfer(OkHttpClient client, String base, int size, boolean upload)
      throws IOException {
    String path = upload ? "/__up?" : "/__down?bytes=" + size + "&";
    Request.Builder req =
        new Request.Builder()
            .url(base + path + "r=" + UUID.randomUUID())
            .header("Cache-Control", "no-store")
            .header("Accept-Encoding", "identity");
    if (upload)
      req.post(RequestBody.create(MediaType.parse("application/octet-stream"), new byte[size]));
    Call next = client.newCall(req.build());
    synchronized (LineTest.class) {
      check();
      call = next;
    }
    long start = System.nanoTime();
    try (Response response = next.execute()) {
      if (!response.isSuccessful()) throw new IOException("测速服务返回 HTTP " + response.code());
      long bytes = 0;
      try (InputStream in = response.body().byteStream()) {
        byte[] buffer = new byte[32768];
        int count;
        while ((count = in.read(buffer)) != -1) {
          check();
          bytes += count;
          if (bytes > (upload ? 16384L : size)) throw new IOException("测速响应大小异常");
        }
      }
      if (!upload && bytes != size) throw new IOException("下载不完整，请重试");
      return System.nanoTime() - start;
    } finally {
      call = null;
    }
  }
}
