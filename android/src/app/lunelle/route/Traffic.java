package app.lunelle.route;

import java.util.*;

final class Traffic {
  static final int N = 40;
  private final long[] up = new long[N], down = new long[N];
  private int pos, size;
  private long total;

  synchronized void clear() {
    Arrays.fill(up, 0);
    Arrays.fill(down, 0);
    pos = size = 0;
    total = 0;
  }

  synchronized void add(long[] v) {
    up[pos] = v[0];
    down[pos] = v[1];
    total = v[2] + v[3];
    pos = (pos + 1) % N;
    size = Math.min(N, size + 1);
  }

  synchronized long[][] snapshot() {
    long[][] result = {new long[size], new long[size], new long[] {total}};
    for (int i = 0; i < size; i++) {
      int j = (pos - size + i + N) % N;
      result[0][i] = up[j];
      result[1][i] = down[j];
    }
    return result;
  }

  static String bytes(long n) {
    if (n < 1024) return n + " B";
    if (n < 1048576) return String.format(Locale.ROOT, "%.1f KB", n / 1024d);
    if (n < 1073741824) return String.format(Locale.ROOT, "%.1f MB", n / 1048576d);
    return String.format(Locale.ROOT, "%.2f GB", n / 1073741824d);
  }

  static String speed(long n) {
    return bytes(n) + "/s";
  }
}
