package app.lunelle.route;

import android.net.*;
import android.os.CancellationSignal;
import java.io.IOException;
import java.net.*;
import java.util.*;
import java.util.concurrent.*;
import okhttp3.*;

/** Test a normal HTTPS request on this VPN, independently of the per-node benchmark. */
final class VpnCheck {
  static final String URL = "https://www.gstatic.com/generate_204";
  final WebTrace trace = new WebTrace();
  private final ConnectivityManager networks;
  private volatile int generation;
  private Call active;
  private CancellationSignal lookup;
  volatile long startedAtMs;
  volatile boolean pending;
  volatile String summary = "网页连通性待检测";
  volatile Tone tone = Tone.NEUTRAL;

  VpnCheck(ConnectivityManager networks) {
    this.networks = networks;
  }

  synchronized void start() {
    if (pending) return;
    int token = ++generation;
    startedAtMs = System.currentTimeMillis();
    trace.begin(token);
    pending = true;
    tone = Tone.NEUTRAL;
    summary = "正在查找当前 VPN…";
    new Thread(() -> run(token), "VpnCheck").start();
  }

  synchronized void reset() {
    trace.clear();
    generation++;
    if (lookup != null) lookup.cancel();
    if (active != null) active.cancel();
    lookup = null;
    active = null;
    pending = false;
    summary = "网页连通性待检测";
    tone = Tone.NEUTRAL;
  }

  private Network findVpn() {
    for (Network n : networks.getAllNetworks()) {
      NetworkCapabilities caps = networks.getNetworkCapabilities(n);
      LinkProperties link = networks.getLinkProperties(n);
      if (link == null || caps == null || !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN))
        continue;
      for (LinkAddress address : link.getLinkAddresses())
        if ("172.19.0.1".equals(address.getAddress().getHostAddress())) return n;
    }
    return null;
  }

  private synchronized void update(int token, String text, Tone color) {
    if (token == generation) {
      summary = text;
      tone = color;
    }
  }

  private List<InetAddress> resolve(Network vpn, String host, int token)
      throws UnknownHostException {
    CompletableFuture<List<InetAddress>> done = new CompletableFuture<>();
    CancellationSignal cancel = new CancellationSignal();
    synchronized (this) {
      if (generation != token) throw new UnknownHostException();
      lookup = cancel;
    }
    try {
      DnsResolver.getInstance()
          .query(
              vpn,
              host,
              DnsResolver.FLAG_EMPTY,
              Runnable::run,
              cancel,
              new DnsResolver.Callback<List<InetAddress>>() {
                public void onAnswer(List<InetAddress> answer, int rcode) {
                  done.complete(answer);
                }

                public void onError(DnsResolver.DnsException error) {
                  done.completeExceptionally(error);
                }
              });
      List<InetAddress> addresses = done.get(5, TimeUnit.SECONDS);
      if (!addresses.isEmpty()) {
        trace.resolved(token, addresses);
        return addresses;
      }
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
    } catch (ExecutionException | TimeoutException problem) {
      UnknownHostException failure = new UnknownHostException(host);
      failure.initCause(problem);
      throw failure;
    } finally {
      cancel.cancel();
    }
    throw new UnknownHostException(host);
  }

  static OkHttpClient forWebProbe(OkHttpClient.Builder builder) {
    return builder
        .protocols(Arrays.asList(Protocol.HTTP_2, Protocol.HTTP_1_1))
        .followRedirects(false)
        .retryOnConnectionFailure(true)
        .callTimeout(13, TimeUnit.SECONDS)
        .connectTimeout(6, TimeUnit.SECONDS)
        .readTimeout(6, TimeUnit.SECONDS)
        .build();
  }

  static Request request() {
    return new Request.Builder().url(URL).header("Cache-Control", "no-cache").build();
  }

  private void run(int token) {
    OkHttpClient client = null;
    java.util.concurrent.atomic.AtomicReference<WebFailure.Stage> stage =
        new java.util.concurrent.atomic.AtomicReference<>(WebFailure.Stage.DNS);
    try {
      Network vpn = findVpn();
      if (vpn == null) {
        update(token, "系统未找到本应用的 VPN，请重新连接", Tone.BAD);
        return;
      }
      update(token, "正在检测 Google 的 DNS…", Tone.NEUTRAL);
      client =
          forWebProbe(
              new OkHttpClient.Builder()
                  .proxy(java.net.Proxy.NO_PROXY)
                  .socketFactory(trace.sockets(vpn.getSocketFactory(), token))
                  .dns(
                      host -> {
                        List<InetAddress> addresses = resolve(vpn, host, token);
                        update(token, "DNS 已响应，正在检测 HTTPS…", Tone.NEUTRAL);
                        return addresses;
                      })
                  .eventListener(
                      new okhttp3.EventListener() {
                        @Override
                        public void connectStart(
                            Call call, InetSocketAddress address, java.net.Proxy proxy) {
                          stage.set(WebFailure.Stage.TCP);
                        }

                        @Override
                        public void secureConnectStart(Call call) {
                          stage.set(WebFailure.Stage.TLS);
                        }

                        @Override
                        public void secureConnectEnd(Call call, Handshake handshake) {
                          stage.set(WebFailure.Stage.HTTP);
                        }
                      }));
      Call call = client.newCall(request());
      synchronized (this) {
        if (token != generation) return;
        active = call;
      }
      try (Response resp = call.execute()) {
        if (resp.code() == 204) update(token, "Google 网页检测通过", Tone.GOOD);
        else update(token, "Google 检测返回 HTTP " + resp.code() + "（预期 204）", Tone.WARNING);
      }
    } catch (IOException | RuntimeException e) {
      String reason = trace.problem();
      if (reason.isEmpty()) reason = RouteService.networkProblem();
      if (reason.isEmpty()) {
        reason = WebFailure.describe(e, stage.get());
        String dns = trace.recentNodeIssue();
        if (!dns.isEmpty()) reason += " · 同期节点 DNS 记录：" + dns;
      }
      synchronized (this) {
        if (token == generation) {
          RouteService.recordWebFailure(stage.get());
          update(token, reason, Tone.BAD);
        }
      }
    } finally {
      trace.finish(token);
      if (client != null) client.connectionPool().evictAll();
      synchronized (this) {
        if (token == generation) {
          pending = false;
          active = null;
          lookup = null;
        }
      }
    }
  }
}
