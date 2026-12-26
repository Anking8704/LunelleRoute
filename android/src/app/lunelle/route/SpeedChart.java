package app.lunelle.route;

import android.content.Context;
import android.graphics.*;
import android.view.View;
import app.lunelle.route.ui.ThemePalette;
import java.util.Locale;

/**
 * Aurora Fjord 2.0 real-time traffic speed chart.
 * Preserves exact Traffic snapshot layout: data[0] = upload, data[1] = download.
 * Renders smooth cubic Bezier curves, translucent area gradients, dashed gridlines,
 * and adaptive peak scale label with zero background redraw when hidden.
 */
final class SpeedChart extends View {
  private final Paint gridPen = new Paint(Paint.ANTI_ALIAS_FLAG);
  private final Paint basePen = new Paint(Paint.ANTI_ALIAS_FLAG);
  private final Paint labelPen = new Paint(Paint.ANTI_ALIAS_FLAG);
  private final Paint downLine = new Paint(Paint.ANTI_ALIAS_FLAG);
  private final Paint upLine = new Paint(Paint.ANTI_ALIAS_FLAG);
  private final Paint downFill = new Paint(Paint.ANTI_ALIAS_FLAG);
  private final Paint upFill = new Paint(Paint.ANTI_ALIAS_FLAG);
  private final Paint dotPen = new Paint(Paint.ANTI_ALIAS_FLAG);
  private final Path linePath = new Path();
  private final Path fillPath = new Path();

  private long[][] data = {new long[0], new long[0]};
  private ThemePalette palette;
  private int lastGradHeight = -1;
  private float density = 1f;
  private long lastPeakValue = -1L;
  private String lastPeakLabel = "峰值 0 B/s";

  SpeedChart(Context c) {
    this(c, ThemePalette.resolve(c, ThemePalette.MODE_LIGHT));
  }

  SpeedChart(Context c, ThemePalette theme) {
    super(c);
    setImportantForAccessibility(IMPORTANT_FOR_ACCESSIBILITY_NO);
    applyTheme(theme);
  }

  void applyTheme(ThemePalette theme) {
    this.palette = theme;
    float d = getResources().getDisplayMetrics().density;
    this.density = d;

    gridPen.setStyle(Paint.Style.STROKE);
    gridPen.setStrokeWidth(Math.max(1f, d));
    gridPen.setColor(theme.chartGrid);
    gridPen.setPathEffect(new DashPathEffect(new float[] {4f * d, 4f * d}, 0f));

    basePen.setStyle(Paint.Style.STROKE);
    basePen.setStrokeWidth(Math.max(1f, d));
    basePen.setColor(theme.chartGrid);

    labelPen.setStyle(Paint.Style.FILL);
    labelPen.setColor(theme.chartLabel);
    labelPen.setTextSize(10f * d);
    labelPen.setTextAlign(Paint.Align.RIGHT);

    downLine.setStyle(Paint.Style.STROKE);
    downLine.setStrokeWidth(2.3f * d);
    downLine.setStrokeCap(Paint.Cap.ROUND);
    downLine.setStrokeJoin(Paint.Join.ROUND);
    downLine.setColor(theme.chartDownLine);

    upLine.setStyle(Paint.Style.STROKE);
    upLine.setStrokeWidth(1.7f * d);
    upLine.setStrokeCap(Paint.Cap.ROUND);
    upLine.setStrokeJoin(Paint.Join.ROUND);
    upLine.setColor(theme.chartUpLine);

    downFill.setStyle(Paint.Style.FILL);
    upFill.setStyle(Paint.Style.FILL);
    dotPen.setStyle(Paint.Style.FILL);

    lastGradHeight = -1;
    invalidate();
  }

  void set(long[][] snapshot) {
    data = snapshot != null && snapshot.length >= 2 ? snapshot : new long[][] {new long[0], new long[0]};
    if (isShown()) invalidate();
  }

  @Override
  protected void onDraw(Canvas c) {
    int w = getWidth(), h = getHeight();
    if (w <= 0 || h <= 0 || palette == null) return;
    float d = density;
    float topPad = 13f * d;
    float bottomPad = 5f * d;
    float chartH = Math.max(1f, h - topPad - bottomPad);
    float baseY = h - bottomPad;
    float midY = topPad + chartH * 0.5f;

    if (lastGradHeight != h) {
      lastGradHeight = h;
      downFill.setShader(
          new LinearGradient(
              0f, topPad, 0f, baseY, palette.chartDownFillTop, 0x00000000, Shader.TileMode.CLAMP));
      upFill.setShader(
          new LinearGradient(
              0f, topPad, 0f, baseY, palette.chartUpFillTop, 0x00000000, Shader.TileMode.CLAMP));
    }

    c.drawLine(0f, topPad, w, topPad, gridPen);
    c.drawLine(0f, midY, w, midY, gridPen);
    c.drawLine(0f, baseY, w, baseY, basePen);

    long observedMax = 0L;
    for (int k = 0; k < 2; k++) {
      long[] row = data[k];
      if (row != null) for (long v : row) if (v > observedMax) observedMax = v;
    }
    long scaleFloor = Math.max(1024L, observedMax);
    float scaleMax = scaleFloor * 1.15f;

    // Upload (k=0) behind download (k=1)
    drawSeries(c, data[0], w, chartH, baseY, scaleMax, upLine, upFill, palette.chartUpLine, d);
    drawSeries(c, data[1], w, chartH, baseY, scaleMax, downLine, downFill, palette.chartDownLine, d);

    if (observedMax != lastPeakValue) {
      lastPeakValue = observedMax;
      lastPeakLabel = formatPeak(observedMax);
    }
    c.drawText(lastPeakLabel, w - 2f * d, topPad - 3f * d, labelPen);
  }

  private void drawSeries(
      Canvas c,
      long[] values,
      float w,
      float chartH,
      float baseY,
      float scaleMax,
      Paint linePaint,
      Paint fillPaint,
      int dotColor,
      float d) {
    if (values == null || values.length < 2) return;
    linePath.reset();
    fillPath.reset();

    float prevX = 0f, prevY = baseY;
    for (int i = 0; i < values.length; i++) {
      float x = w * (Traffic.N - values.length + i) / (Traffic.N - 1f);
      float ratio = Math.min(1f, Math.max(0L, values[i]) / scaleMax);
      float y = baseY - chartH * ratio;
      if (i == 0) {
        linePath.moveTo(x, y);
        fillPath.moveTo(x, baseY);
        fillPath.lineTo(x, y);
      } else {
        float cx = (prevX + x) * 0.5f;
        linePath.cubicTo(cx, prevY, cx, y, x, y);
        fillPath.cubicTo(cx, prevY, cx, y, x, y);
      }
      prevX = x;
      prevY = y;
    }
    fillPath.lineTo(prevX, baseY);
    fillPath.close();

    c.drawPath(fillPath, fillPaint);
    c.drawPath(linePath, linePaint);

    if (values[values.length - 1] > 0L) {
      dotPen.setColor(dotColor);
      c.drawCircle(Math.min(w - 3f * d, prevX), prevY, 3f * d, dotPen);
    }
  }

  private static String formatPeak(long bytesPerSec) {
    if (bytesPerSec <= 0L) return "峰值 0 B/s";
    if (bytesPerSec < 1024L) return "峰值 " + bytesPerSec + " B/s";
    if (bytesPerSec >= 1024L * 1024L) {
      return String.format(Locale.US, "峰值 %.1f MB/s", bytesPerSec / (1024.0 * 1024.0));
    }
    return String.format(Locale.US, "峰值 %.0f KB/s", bytesPerSec / 1024.0);
  }
}
