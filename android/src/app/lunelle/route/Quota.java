package app.lunelle.route;

import java.text.SimpleDateFormat;
import java.util.*;

final class Quota {
  long upload = -1, download = -1, total = -1, expiry = -1;

  static Quota parse(String header) {
    Quota q = new Quota();
    if (header == null || header.length() > 4096) return q;
    for (String part : header.split(";")) {
      String[] kv = part.trim().split("=", 2);
      if (kv.length != 2) continue;
      long value;
      try {
        value = Long.parseLong(kv[1].trim());
      } catch (NumberFormatException invalid) {
        continue;
      }
      if (value < 0) continue;
      switch (kv[0].trim().toLowerCase(Locale.ROOT)) {
        case "upload":
          q.upload = value;
          break;
        case "download":
          q.download = value;
          break;
        case "total":
          q.total = value;
          break;
        case "expire":
          if (value <= 253402300799L) q.expiry = value;
          break;
      }
    }
    return q;
  }

  long used() {
    if (upload < 0 || download < 0) return -1;
    return upload > Long.MAX_VALUE - download ? Long.MAX_VALUE : upload + download;
  }

  long remaining() {
    return total > 0 && used() >= 0 ? Math.max(0, total - used()) : -1;
  }

  String amount(long n) {
    if (n == 0) return "0 GiB";
    if (n < 1024 * 1024) return String.format(Locale.ROOT, "%.1f KiB", n / 1024.0);
    if (n < 1024L * 1024 * 1024) return String.format(Locale.ROOT, "%.1f MiB", n / 1048576.0);
    return String.format(Locale.ROOT, "%.2f GiB", n / 1073741824.0);
  }

  String headline() {
    return remaining() < 0 ? "剩余额度未提供" : "剩余 " + amount(remaining());
  }

  String display() {
    long left = remaining();
    if (left == 0) return headline() + " · 已用尽";
    if (left > 0 && left <= total / 20) return headline() + " · 即将用尽";
    if (left > 0 && left <= total / 5) return headline() + " · 余量较低";
    return headline();
  }

  String details() {
    List<String> parts = new ArrayList<>();
    if (used() >= 0) parts.add("已用 " + amount(used()));
    if (total > 0) parts.add("总量 " + amount(total));
    if (expiry > 0)
      parts.add(
          new SimpleDateFormat("yyyy-MM-dd", Locale.ROOT).format(new Date(expiry * 1000)) + " 到期");
    return String.join("   ·   ", parts);
  }
}
