package app.lunelle.route;

import java.nio.charset.StandardCharsets;
import java.util.concurrent.*;

final class Core {
  static {
    System.loadLibrary("clash");
    System.loadLibrary("lunelle");
  }

  static class Result {
    private final CountDownLatch done = new CountDownLatch(1);
    private final CompletableFuture<Void> nativeDone = new CompletableFuture<>();
    private volatile boolean cancelled;
    private String error;

    public void finish(byte[] reason) {
      error = reason == null ? null : new String(reason, StandardCharsets.UTF_8);
      nativeDone.complete(null);
      done.countDown();
    }

    void cancel() {
      cancelled = true;
      done.countDown();
    }

    void await() throws Exception { await(15000); }

    void await(long timeoutMs) throws Exception {
      if (!done.await(timeoutMs, TimeUnit.MILLISECONDS)) throw new TimeoutException("内核加载配置超时");
      if (cancelled) throw new CancellationException("已取消配置加载");
      if (error != null) throw new Exception(error);
    }

    // JNI has no cancellation handle. Order subsequent loads after the real native callback.
    void awaitNativeCompletion() throws Exception {
      try { nativeDone.get(15, TimeUnit.SECONDS); }
      catch (TimeoutException timeout) { throw new TimeoutException("上一次内核加载尚未结束"); }
    }

    void afterNativeCompletion(Runnable action) { nativeDone.thenRun(action); }
  }

  static byte[] utf(String s) {
    return s.getBytes(StandardCharsets.UTF_8);
  }

  static String text(byte[] b) {
    return b == null ? "" : new String(b, StandardCharsets.UTF_8);
  }

  static native void init(byte[] home, int sdk);

  static native void loadConfig(byte[] profile, Result done);

  static native int start(
      int fd, boolean ipv6, boolean hijack, boolean legacyStack, RouteService service);

  static native void stop();

  static native void packages(byte[] pairs);

  static native void dns(byte[] servers);

  static native byte[] groups();

  static native byte[] selectors();

  static native byte[] group(byte[] group);

  static native boolean select(byte[] group, byte[] node);

  static boolean selectVerified(String groupName, String node) {
    if (!select(utf(groupName), utf(node))) return false;
    try {
      return node.equals(new org.json.JSONObject(text(group(utf(groupName)))).optString("now"));
    } catch (org.json.JSONException invalid) {
      return false;
    }
  }

  static native void traffic(long[] out);

  static native void observe(RouteEvents listener);

  static native void setObserving(boolean on);
}
