package app.lunelle.route;

import java.net.*;
import java.util.*;

final class Routes {
  interface Sink {
    void add(String address, int bits);
  }

  static void installAddresses(boolean ipv6, Sink address, java.util.function.Consumer<String> dns) {
    address.add("172.19.0.1", 30);
    dns.accept("172.19.0.2");
    if (ipv6) {
      address.add("fdfe:dcba:9876::1", 126);
      dns.accept("fdfe:dcba:9876::2");
    }
  }

  static void install(boolean ipv6, boolean strict, Sink sink) throws Exception {
    if (strict) sink.add("0.0.0.0", 0);
    else {
      complement(
          new byte[4],
          0,
          Arrays.asList("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16"),
          sink);
      sink.add("172.19.0.2", 32);
    }
    if (!ipv6) return;
    if (strict) sink.add("::", 0);
    else {
      complement(new byte[16], 0, Arrays.asList("fc00::/7", "fe80::/10"), sink);
      sink.add("fdfe:dcba:9876::2", 128);
    }
  }

  private static void complement(byte[] start, int depth, List<String> holes, Sink sink)
      throws Exception {
    boolean overlaps = false;
    for (String cidr : holes) {
      String[] parts = cidr.split("/");
      int size = Integer.parseInt(parts[1]);
      byte[] hole = InetAddress.getByName(parts[0]).getAddress();
      int k = 0;
      while (k < Math.min(depth, size) && bit(start, k) == bit(hole, k)) k++;
      if (k == size) return;
      if (k == depth) overlaps = true;
    }
    if (!overlaps) {
      sink.add(InetAddress.getByAddress(start).getHostAddress(), depth);
      return;
    }
    complement(start, depth + 1, holes, sink);
    byte[] right = start.clone();
    right[depth / 8] |= (byte) (128 >> (depth % 8));
    complement(right, depth + 1, holes, sink);
  }

  private static int bit(byte[] a, int b) {
    return (a[b / 8] >> (7 - b % 8)) & 1;
  }
}
