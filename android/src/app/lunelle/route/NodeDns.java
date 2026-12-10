package app.lunelle.route;

import android.net.DnsResolver;
import android.net.Network;
import android.os.CancellationSignal;
import java.io.*;
import java.net.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.function.Consumer;
import java.util.function.Supplier;
import okio.BufferedSink;
import okio.BufferedSource;
import okio.Okio;

/** Session-private bridge from Mihomo's node resolver to Android's DNS on a non-VPN network. */
final class NodeDns implements Closeable {
  enum Kind {
    NETWORK_CHANGED, NO_NETWORK, CAPTIVE, RESOLVER, TIMEOUT, BUSY, INVALID, NXDOMAIN, NODATA, SERVFAIL, RCODE
  }

  static final class Failure {
    final Kind kind;
    final int code;
    final long atMs = System.currentTimeMillis();
    final long time = System.nanoTime();
    Failure(Kind kind, int code) { this.kind = kind; this.code = code; }
  }

  interface Lookup {
    byte[] query(byte[] query) throws Exception;
  }

  static final class LookupException extends IOException {
    final Kind kind;
    final int code;
    LookupException(Kind kind, int code) { this.kind = kind; this.code = code; }
  }

  private final ServerSocket server;
  private final String path = "/" + UUID.randomUUID();
  private final Lookup lookup;
  private final Supplier<Network> physical;
  private final java.util.function.BooleanSupplier captive;
  private volatile long generation;
  private final Set<Flight> inFlight = new HashSet<>();

  private static final class Flight {
    final long generation;
    final Network network;
    final CancellationSignal cancel;
    final CompletableFuture<byte[]> result = new CompletableFuture<>();
    Flight(long generation, Network network, boolean android) {
      this.generation = generation;
      this.network = network;
      this.cancel = android && network != null ? new CancellationSignal() : null;
    }

    void cancel() {
      result.cancel(false);
      if (cancel != null) cancel.cancel();
    }
  }
  private final Consumer<Failure> observer;
  private volatile Failure last;
  private final Set<Socket> clients = ConcurrentHashMap.newKeySet();
  private final ThreadPoolExecutor workers =
      new ThreadPoolExecutor(0, 24, 15, TimeUnit.SECONDS, new SynchronousQueue<>());
  private static final int MAX_QUERY = 4096;

  NodeDns(Supplier<Network> physical) throws IOException {
    this(physical, () -> false, f -> {});
  }

  NodeDns(Supplier<Network> physical, java.util.function.BooleanSupplier captive,
      Consumer<Failure> observer) throws IOException {
    this(physical, captive, null, observer);
  }

  NodeDns(Lookup lookup, Consumer<Failure> observer) throws IOException {
    this(() -> null, () -> false, lookup, observer);
  }

  private NodeDns(Supplier<Network> physical, java.util.function.BooleanSupplier captive,
      Lookup lookup, Consumer<Failure> observer) throws IOException {
    this.physical = physical;
    this.captive = captive;
    this.lookup = lookup;
    this.observer = observer;
    server = new ServerSocket(0, 32, InetAddress.getByAddress(new byte[] {127, 0, 0, 1}));
    new Thread(this::accept, "Node DNS").start();
  }

  String endpoint() {
    return "http://127.0.0.1:" + server.getLocalPort() + path;
  }

  Failure lastFailure() { return last; }

  private void record(Kind kind, int code) {
    if (server.isClosed()) return;
    Failure failure = new Failure(kind, code);
    last = failure;
    observer.accept(failure);
  }

  private void accept() {
    while (!server.isClosed()) {
      try {
        Socket socket = server.accept();
        clients.add(socket);
        try {
          workers.execute(() -> serve(socket));
        } catch (RejectedExecutionException e) {
          try (Socket client = socket) {
            record(Kind.BUSY, 0);
            status(Okio.buffer(Okio.sink(client)), 503);
          } catch (IOException ignored) {
          } finally { clients.remove(socket); }
        }
      } catch (IOException e) {
        break;
      }
    }
  }

  private static void status(BufferedSink out, int code) throws IOException {
    out.writeUtf8("HTTP/1.1 " + (code == 400 ? "400 Bad Request" : "503 Service Unavailable")
        + "\r\nConnection: close\r\nContent-Length: 0\r\n\r\n").flush();
  }

  private void serve(Socket socket) {
    try (Socket client = socket) {
      client.setSoTimeout(3000);
      BufferedSource in = Okio.buffer(Okio.source(client));
      BufferedSink out = Okio.buffer(Okio.sink(client));
      String[] line = in.readUtf8LineStrict(8192).split(" ", 3);
      if (line.length != 3) return;
      boolean post = line[0].equals("POST") && line[1].equals(path);
      String prefix = path + "?dns=";
      boolean get = line[0].equals("GET") && line[1].startsWith(prefix);
      if (!get && !post) return;
      byte[] query;
      try {
        int length = -1, remaining = 8192;
        while (true) {
          String header = in.readUtf8LineStrict(remaining);
          if (header.isEmpty()) break;
          remaining -= header.length() + 2;
          if (remaining <= 0) throw new IllegalArgumentException();
          if (header.regionMatches(true, 0, "Content-Length:", 0, 15))
            length = Integer.parseInt(header.substring(15).trim());
        }
        if (post && (length < 12 || length > MAX_QUERY)) throw new IllegalArgumentException();
        query = post ? in.readByteArray(length)
            : Base64.getUrlDecoder().decode(line[1].substring(prefix.length()));
        if (query.length > MAX_QUERY || !validMessage(query, false)) throw new IllegalArgumentException();
      } catch (IllegalArgumentException | EOFException invalid) {
        record(Kind.INVALID, 0);
        status(out, 400);
        return;
      }
      Flight flight;
      synchronized (this) {
        flight = new Flight(generation, physical.get(), lookup == null);
        inFlight.add(flight);
      }
      try {
        byte[] answer = resolve(query, flight);
        synchronized (this) {
          if (!current(flight)) {
            record(Kind.NETWORK_CHANGED, 0);
            out.writeUtf8("HTTP/1.1 503 Network Changed\r\nConnection: close\r\nContent-Length: 0\r\n\r\n").flush();
          } else if (answer == null) {
            status(out, 503);
          } else {
            out.timeout().timeout(1, TimeUnit.SECONDS);
            out.writeUtf8("HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n"
                + "Connection: close\r\nContent-Length: " + answer.length + "\r\n\r\n");
            out.write(answer).flush();
          }
        }
      } finally {
        synchronized (this) { inFlight.remove(flight); }
      }
    } catch (IOException ignored) {
      // Clients may disconnect on network handover or when another resolver wins.
    } finally {
      clients.remove(socket);
    }
  }

  private boolean current(Flight flight) {
    return generation == flight.generation && Objects.equals(physical.get(), flight.network);
  }

  synchronized void invalidateInFlight() {
    generation++;
    for (Flight flight : inFlight) flight.cancel();
  }

  private byte[] resolve(byte[] query, Flight flight) {
    try {
      byte[] answer = lookup == null
          ? androidQuery(flight, captive.getAsBoolean(), query, () -> current(flight))
          : lookup.query(query);
      if (!current(flight)) return null;
      if (!validMessage(answer, true)) throw new LookupException(Kind.INVALID, 0);
      int rcode = answer[3] & 15;
      if (rcode == 3) record(Kind.NXDOMAIN, rcode);
      else if (rcode == 2) record(Kind.SERVFAIL, rcode);
      else if (rcode != 0) record(Kind.RCODE, rcode);
      else if (word(answer, 6) == 0 && (answer[2] & 2) == 0 && !referral(answer)) record(Kind.NODATA, 0);
      // Android's resolver may replace the caller's ID. Only restore those two bytes.
      answer[0] = query[0];
      answer[1] = query[1];
      return answer;
    } catch (CancellationException e) {
      // The response writer reports a changed network for an invalidated flight.
    } catch (LookupException e) {
      record(e.kind, e.code);
    } catch (TimeoutException e) {
      record(Kind.TIMEOUT, 0);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
    } catch (Exception e) {
      record(Kind.RESOLVER, -1);
    }
    return null;
  }

  static byte[] androidQuery(Network network, boolean captive, byte[] query) throws Exception {
    return androidQuery(new Flight(0, network, true), captive, query, () -> true);
  }

  private static byte[] androidQuery(Flight flight, boolean captive, byte[] query,
      java.util.function.BooleanSupplier current) throws Exception {
    Network network = flight.network;
    if (network == null) throw new LookupException(captive ? Kind.CAPTIVE : Kind.NO_NETWORK, 0);
    CompletableFuture<byte[]> result = flight.result;
    CancellationSignal cancel = flight.cancel;
    try {
      DnsResolver.getInstance().rawQuery(network, query, DnsResolver.FLAG_EMPTY, Runnable::run,
          cancel, new DnsResolver.Callback<byte[]>() {
            public void onAnswer(byte[] answer, int rcode) {
              if (current.getAsBoolean()) result.complete(answer);
              else result.cancel(false);
            }
            public void onError(DnsResolver.DnsException error) {
              result.completeExceptionally(new LookupException(Kind.RESOLVER, error.code));
            }
          });
      return result.get(6, TimeUnit.SECONDS);
    } catch (ExecutionException e) {
      if (e.getCause() instanceof LookupException) throw (LookupException) e.getCause();
      throw e;
    } finally {
      cancel.cancel();
    }
  }

  private static int word(byte[] bytes, int offset) {
    return (bytes[offset] & 255) << 8 | (bytes[offset + 1] & 255);
  }

  /** Check labels and backwards compression pointers without recursive stack growth. */
  private static int afterName(byte[] wire, int offset) {
    int end = -1, expanded = 0, jumps = 0;
    while (offset < wire.length) {
      int n = wire[offset++] & 255;
      if (n == 0) return end < 0 ? offset : end;
      if ((n & 0xc0) == 0xc0) {
        if (offset == wire.length || ++jumps > 128) break;
        int pointer = (n & 63) << 8 | (wire[offset] & 255);
        if (pointer < 12 || pointer >= offset - 1) break;
        if (end < 0) end = offset + 1;
        offset = pointer;
      } else {
        expanded += n + 1;
        if (n > 63 || expanded > 254) break;
        offset += n;
      }
    }
    return -1;
  }

  static boolean validMessage(byte[] wire, boolean response) {
    if (wire == null || wire.length < 12 || wire.length > 65535
        || (wire[2] < 0) != response) return false;
    int questions = word(wire, 4);
    int offset = 12;
    if (questions == 1) {
      offset = afterName(wire, offset);
      if (offset < 0 || offset + 4 > wire.length) return false;
      offset += 4;
    } else if (questions != 0 || !response || (wire[3] & 15) == 0) {
      return false;
    }
    int records = word(wire, 6) + word(wire, 8) + word(wire, 10);
    for (int i = 0; i < records; i++) {
      int rr = afterName(wire, offset);
      if (rr < 0 || rr + 10 > wire.length) return false;
      offset = rr + 10 + word(wire, rr + 8);
      if (offset > wire.length) return false;
    }
    return offset == wire.length;
  }

  // In a validated NOERROR/empty answer, SOA is negative authority. NS without SOA is a referral.
  private static boolean referral(byte[] wire) {
    int offset = afterName(wire, 12) + 4;
    boolean ns = false;
    for (int i = 0; i < word(wire, 8); i++) {
      int rr = afterName(wire, offset);
      int type = word(wire, rr);
      if (type == 6) return false;
      ns |= type == 2;
      offset = rr + 10 + word(wire, rr + 8);
    }
    return ns;
  }

  /** Called after structural validation. Require the probe question and an IN A answer. */
  static boolean probeAddress(byte[] query, byte[] answer) {
    int end = afterName(answer, 12) + 4;
    if (end != query.length || end > answer.length) return false;
    for (int i = 12; i < end; i++) if (query[i] != answer[i]) return false;
    for (int i = 0; i < word(answer, 6); i++) {
      int rr = afterName(answer, end);
      if (word(answer, rr) == 1 && word(answer, rr + 2) == 1 && word(answer, rr + 8) == 4)
        return true;
      end = rr + 10 + word(answer, rr + 8);
    }
    return false;
  }

  @Override public void close() {
    try { server.close(); } catch (IOException ignored) {}
    invalidateInFlight();
    workers.shutdownNow();
    for (Socket s : clients)
      try { s.close(); } catch (IOException ignored) {}
  }
}
