package app.lunelle.route;

import android.content.Context;
import android.os.Build;
import java.io.*;
import java.nio.charset.StandardCharsets;

/** Records redacted uncaught crash traces to private storage so any startup failure is diagnosable. */
final class CrashGuard {
  private static final String FILE = "last_crash.txt";
  private static volatile boolean installed;

  private CrashGuard() {}

  static synchronized void install(Context ctx) {
    if (installed) return;
    installed = true;
    final Context app = ctx.getApplicationContext();
    final Thread.UncaughtExceptionHandler previous = Thread.getDefaultUncaughtExceptionHandler();
    Thread.setDefaultUncaughtExceptionHandler(
        (thread, throwable) -> {
          try {
            save(app, thread, throwable);
          } catch (Throwable ignored) {
          }
          if (previous != null) previous.uncaughtException(thread, throwable);
        });
  }

  static void save(Context ctx, Thread thread, Throwable throwable) {
    StringWriter sw = new StringWriter();
    PrintWriter pw = new PrintWriter(sw);
    String abi =
        Build.SUPPORTED_ABIS != null && Build.SUPPORTED_ABIS.length > 0
            ? Build.SUPPORTED_ABIS[0]
            : "unknown";
    pw.println("Lunelle Route 1.3.1 Crash Report");
    pw.println("Android " + Build.VERSION.RELEASE + " (API " + Build.VERSION.SDK_INT + ") / " + abi);
    pw.println("Device: " + Build.MANUFACTURER + " " + Build.MODEL);
    pw.println("Thread: " + (thread != null ? thread.getName() : "unknown"));
    pw.println();
    if (throwable != null) throwable.printStackTrace(pw);
    pw.flush();
    String redacted = sw.toString().replaceAll("https?://[^\\s]+", "[URL]");
    File out = new File(ctx.getFilesDir(), FILE);
    try (FileOutputStream fos = new FileOutputStream(out)) {
      fos.write(redacted.getBytes(StandardCharsets.UTF_8));
      fos.getFD().sync();
    } catch (Throwable ignored) {
    }
  }

  static String readAndClear(Context ctx) {
    File f = new File(ctx.getFilesDir(), FILE);
    if (!f.isFile()) return "";
    String text = "";
    try (InputStream in = new FileInputStream(f)) {
      byte[] buf = new byte[Math.min(32768, (int) f.length())];
      int n = in.read(buf);
      if (n > 0) text = new String(buf, 0, n, StandardCharsets.UTF_8);
    } catch (Throwable ignored) {
    }
    //noinspection ResultOfMethodCallIgnored
    f.delete();
    return text;
  }
}
