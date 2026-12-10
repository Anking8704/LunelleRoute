package app.lunelle.route;

import android.content.res.Resources;
import android.graphics.*;
import android.graphics.drawable.Drawable;

/** Aurora Fjord 2.0 hero background with high-contrast bottom scrim & frosted glacial rim. */
final class IcePanel extends Drawable {
  private static Bitmap landscape;
  private final BitmapShader artwork;
  private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG | Paint.FILTER_BITMAP_FLAG);
  private final Paint rim = new Paint(Paint.ANTI_ALIAS_FLAG);
  private final float radius;
  private final float density;
  private final boolean dark;
  private Shader shade;
  private Shader bottomScrim;

  IcePanel(Resources res) {
    this(res, false);
  }

  IcePanel(Resources res, boolean dark) {
    this.dark = dark;
    this.density = res.getDisplayMetrics().density;
    if (landscape == null) landscape = BitmapFactory.decodeResource(res, R.drawable.aurora_fjord);
    artwork =
        landscape != null
            ? new BitmapShader(landscape, Shader.TileMode.CLAMP, Shader.TileMode.CLAMP)
            : null;
    radius = 22f * density;
    rim.setStyle(Paint.Style.STROKE);
    rim.setStrokeWidth(Math.max(1f, density));
    rim.setColor(dark ? 0x3d8acfff : 0x55d8f1ff);
  }

  @Override
  protected void onBoundsChange(Rect b) {
    if (b.isEmpty()) return;
    if (landscape != null && artwork != null && landscape.getWidth() > 0 && landscape.getHeight() > 0) {
      float scale =
          Math.max(
              (float) b.width() / landscape.getWidth(), (float) b.height() / landscape.getHeight());
      Matrix matrix = new Matrix();
      matrix.setScale(scale, scale);
      matrix.postTranslate(
          b.exactCenterX() - landscape.getWidth() * scale / 2f,
          b.exactCenterY() - landscape.getHeight() * scale / 2f);
      artwork.setLocalMatrix(matrix);
    }
    shade =
        new LinearGradient(
            b.left,
            b.top,
            b.right,
            b.bottom,
            dark
                ? new int[] {0xaa040d1b, 0x38051124, 0x70040d1c}
                : new int[] {0x8e051328, 0x2207182f, 0x5206162e},
            null,
            Shader.TileMode.CLAMP);
    bottomScrim =
        new LinearGradient(
            0f,
            b.top + b.height() * 0.42f,
            0f,
            b.bottom,
            new int[] {0x00040f1f, dark ? 0xd9030b17 : 0xbf041022},
            null,
            Shader.TileMode.CLAMP);
  }

  @Override
  public void draw(Canvas canvas) {
    Rect b = getBounds();
    if (b.isEmpty()) return;
    if (artwork != null) {
      paint.setShader(artwork);
      canvas.drawRoundRect(b.left, b.top, b.right, b.bottom, radius, radius, paint);
    } else {
      paint.setShader(null);
      paint.setColor(0xff0b1d36);
      canvas.drawRoundRect(b.left, b.top, b.right, b.bottom, radius, radius, paint);
    }
    if (shade != null) {
      paint.setShader(shade);
      canvas.drawRoundRect(b.left, b.top, b.right, b.bottom, radius, radius, paint);
    }
    if (bottomScrim != null) {
      paint.setShader(bottomScrim);
      canvas.drawRoundRect(b.left, b.top, b.right, b.bottom, radius, radius, paint);
    }
    float inset = rim.getStrokeWidth() * 0.5f;
    canvas.drawRoundRect(
        b.left + inset, b.top + inset, b.right - inset, b.bottom - inset, radius, radius, rim);
  }

  public void setAlpha(int alpha) {
    paint.setAlpha(alpha);
    invalidateSelf();
  }

  public void setColorFilter(ColorFilter filter) {
    paint.setColorFilter(filter);
    invalidateSelf();
  }

  public int getOpacity() {
    return PixelFormat.TRANSLUCENT;
  }
}
