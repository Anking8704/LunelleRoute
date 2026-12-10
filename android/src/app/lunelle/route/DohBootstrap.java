package app.lunelle.route;

import android.net.Network;
import android.net.VpnService;
import java.io.IOException;
import java.net.*;
import java.util.*;
import java.util.concurrent.*;
import javax.net.SocketFactory;
import okhttp3.*;

/** Probes the same numeric HTTPS authority and TLS identity that the core will use. */
final class DohBootstrap {
  enum Error { NONE, NO_NETWORK, CAPTIVE, UNREACHABLE, CANCELLED, CONFIG }
  static volatile String lastProvider = "", lastError = "";
  static volatile boolean probing;
  static volatile Error error = Error.NONE;

  static final class Endpoint {
    final String provider, url;
    final boolean ipv6;
    private Endpoint(String provider, String address) {
      this.provider = provider;
      ipv6 = address.contains(":");
      url = "https://" + (ipv6 ? "[" + address + "]" : address) + "/dns-query";
    }
  }

  private static final Endpoint[] endpoints = {
      new Endpoint("ali", "223.5.5.5"), new Endpoint("cf", "1.1.1.1"),
      new Endpoint("ali", "223.6.6.6"), new Endpoint("cf", "1.0.0.1"),
      new Endpoint("ali", "2400:3200::1"), new Endpoint("cf", "2606:4700:4700::1111"),
      new Endpoint("ali", "2400:3200:baba::1"), new Endpoint("cf", "2606:4700:4700::1001")
  };

  static List<String> ipv4Urls(String provider) {
    List<String> urls = new ArrayList<>();
    for (Endpoint e : endpoints) if (!e.ipv6 && e.provider.equals(provider)) urls.add(e.url);
    return urls;
  }

  static List<String> runtimeUrls(Endpoint selected) {
    List<String> urls = ipv4Urls(selected.provider);
    urls.remove(selected.url);
    urls.add(0, selected.url);
    return urls;
  }

  interface Probe {
    boolean check(Endpoint endpoint) throws Exception;
  }

  static Endpoint race(String provider, boolean ipv6, long budgetMs, Probe probe)
      throws InterruptedException {
    long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(budgetMs);
    ExecutorService pool = Executors.newFixedThreadPool(endpoints.length);
    CompletionService<Endpoint> completed = new ExecutorCompletionService<>(pool);
    int pending = 0;
    try {
      for (Endpoint e : endpoints) {
        if ((!ipv6 && e.ipv6) || !(provider.equals("auto") || provider.equals(e.provider))) continue;
        completed.submit(() -> probe.check(e) ? e : null);
        pending++;
      }
      while (pending-- > 0) {
        long left = deadline - System.nanoTime();
        if (left <= 0) break;
        Future<Endpoint> result = completed.poll(left, TimeUnit.NANOSECONDS);
        if (result == null) break;
        try {
          Endpoint winner = result.get();
          if (winner != null) return winner;
        } catch (ExecutionException failedCandidate) {
          if (failedCandidate.getCause() instanceof java.lang.Error)
            throw (java.lang.Error) failedCandidate.getCause();
        }
      }
      return null;
    } finally {
      pool.shutdownNow();
    }
  }

  static void reset() {
    lastProvider = lastError = "";
    error = Error.NONE;
    probing = false;
  }

  static Endpoint select(VpnService vpn, Network network, boolean captive,
      String provider, boolean ipv6, long deadlineNanos) throws IOException {
    reset();
    probing = true;
    try {
      if (network == null) throw failure(captive ? Error.CAPTIVE : Error.NO_NETWORK, provider);
      // Build TLS state inside the probes as platform trust-store initialization can block.
      Dispatcher dispatcher = new Dispatcher();
      ConnectionPool connections = new ConnectionPool();
      try {
        long budget = TimeUnit.NANOSECONDS.toMillis(deadlineNanos - System.nanoTime());
        if (budget <= 0) throw failure(Error.UNREACHABLE, provider);
        FutureTask<OkHttpClient> client = new FutureTask<>(() -> new OkHttpClient.Builder()
            .dispatcher(dispatcher).connectionPool(connections)
            .socketFactory(new ProtectedSockets(vpn, network))
            .dns(host -> Collections.singletonList(android.net.InetAddresses.parseNumericAddress(host)))
            .proxy(Proxy.NO_PROXY).retryOnConnectionFailure(false)
            .followRedirects(false).followSslRedirects(false)
            .callTimeout(budget, TimeUnit.MILLISECONDS).build());
        Endpoint selected = race(provider, ipv6, budget, endpoint -> {
          client.run();
          return !Thread.currentThread().isInterrupted() && exchange(client.get(), endpoint);
        });
        if (selected == null) throw failure(Error.UNREACHABLE, provider);
        lastProvider = selected.provider;
        return selected;
      } catch (InterruptedException interrupted) {
        Thread.currentThread().interrupt();
        throw failure(Error.CANCELLED, provider);
      } finally {
        dispatcher.cancelAll();
        connections.evictAll();
      }
    } finally {
      probing = false;
    }
  }

  static boolean exchange(Call.Factory client, Endpoint endpoint) throws IOException {
    byte[] query = query();
    MediaType wire = MediaType.get("application/dns-message");
    Request request = new Request.Builder().url(endpoint.url)
        .header("Accept", wire.toString()).post(RequestBody.create(wire, query)).build();
    try (Response response = client.newCall(request).execute()) {
      ResponseBody body = response.body();
      if (response.code() != 200 || body == null || body.contentType() == null
          || !body.contentType().type().equals("application")
          || !body.contentType().subtype().equals("dns-message")
          || body.source().request(65536)) return false;
      return validAnswer(query, body.source().readByteArray());
    }
  }

  private static IOException failure(Error reason, String provider) {
    error = reason;
    lastError = WebFailure.bootstrap(reason, provider);
    return new IOException(lastError);
  }

  static byte[] query() {
    // RFC 8484 recommends a zero message ID to improve HTTP cacheability.
    return new byte[] {0,0,1,0,0,1,0,0,0,0,0,0,7,'e','x','a','m','p','l','e',
        3,'c','o','m',0,0,1,0,1};
  }

  static boolean validAnswer(byte[] query, byte[] answer) {
    return NodeDns.validMessage(answer, true) && answer[0] == query[0] && answer[1] == query[1]
        && (answer[2] & 0x7a) == 0 && (answer[3] & 15) == 0
        && NodeDns.probeAddress(query, answer);
  }

  private static final class ProtectedSockets extends SocketFactory {
    final VpnService vpn;
    final Network network;
    ProtectedSockets(VpnService vpn, Network network) {
      this.vpn = vpn;
      this.network = network;
    }
    @Override public Socket createSocket() throws IOException {
      Socket socket = new Socket();
      try {
        // VpnService.protect(Socket) reads the native fd directly. A fresh Java socket
        // may not own one until bound; a wildcard local port does not connect it.
        socket.bind(null);
        if (!vpn.protect(socket)) throw new IOException("protect");
        network.bindSocket(socket);
        return socket;
      } catch (IOException | RuntimeException failure) {
        socket.close();
        throw failure;
      }
    }
    // OkHttp connects the unconnected socket to the numeric URL authority.
    @Override public Socket createSocket(String h, int p) throws IOException { throw new SocketException(); }
    @Override public Socket createSocket(InetAddress h, int p) throws IOException { throw new SocketException(); }
    @Override public Socket createSocket(String h, int p, InetAddress l, int lp) throws IOException { throw new SocketException(); }
    @Override public Socket createSocket(InetAddress h, int p, InetAddress l, int lp) throws IOException { throw new SocketException(); }
  }
}
