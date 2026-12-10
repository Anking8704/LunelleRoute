package app.lunelle.route;

import android.text.SpannableString;
import android.text.Spanned;
import android.text.style.ForegroundColorSpan;
import java.util.regex.*;

/** Semantic colors with adaptive roles for light cards, dark cards, and the aurora hero panel. */
enum Tone {
  NEUTRAL(0xff506078, 0xffeaf0f6, 0xffe4edfb, 0xff9fb3cc, 0xff1b2b44),
  BLUE(0xff1555ae, 0xffe7f0ff, 0xffa8d2ff, 0xff7cc0ff, 0xff142d52),
  VIOLET(0xff6942a9, 0xfff2eaff, 0xffe5caff, 0xffc39eff, 0xff281f47),
  GOOD(0xff086453, 0xffdcf5eb, 0xff94f3d1, 0xff6ff3cf, 0xff10332c),
  WARNING(0xff875100, 0xffffeed2, 0xffffd68c, 0xffffd17c, 0xff36280f),
  BAD(0xff9d3444, 0xffffe8e8, 0xffffb6be, 0xffffa3b4, 0xff3c1620);

  final int ink, surface, bright, darkInk, darkSurface;

  Tone(int ink, int surface, int bright, int darkInk, int darkSurface) {
    this.ink = ink;
    this.surface = surface;
    this.bright = bright;
    this.darkInk = darkInk;
    this.darkSurface = darkSurface;
  }

  int ink(boolean dark) {
    return dark ? darkInk : ink;
  }

  int surface(boolean dark) {
    return dark ? darkSurface : surface;
  }

  static Tone quota(Quota q) {
    long left = q.remaining();
    if (left < 0) return NEUTRAL;
    if (left <= q.total / 20) return BAD;
    if (left <= q.total / 5) return WARNING;
    return GOOD;
  }

  static Tone latency(long ms) {
    return ms <= 120 ? GOOD : ms <= 300 ? WARNING : BAD;
  }

  private static final Pattern READINGS =
      Pattern.compile(
          "(\\d+) ms|↓ [\\d.]+ Mbps|↑ [\\d.]+ Mbps|未测通|请求超时|连接失败|上游域名解析失败|上游连接中断|上游连接超时|connection closed");

  static CharSequence readings(String text) {
    return readings(text, false);
  }

  static CharSequence readings(String text, boolean dark) {
    SpannableString result = new SpannableString(text);
    Matcher match = READINGS.matcher(text);
    while (match.find()) {
      String value = match.group();
      Tone tone;
      if (match.group(1) != null) {
        try {
          tone = latency(Long.parseLong(match.group(1)));
        } catch (NumberFormatException ignored) {
          continue;
        }
      } else if (value.startsWith("↓")) tone = BLUE;
      else if (value.startsWith("↑")) tone = VIOLET;
      else tone = BAD;
      result.setSpan(
          new ForegroundColorSpan(tone.ink(dark)),
          match.start(),
          match.end(),
          Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
    }
    return result;
  }
}
