package app.lunelle.route.ui;

import android.app.Activity;
import android.content.Context;
import android.graphics.Color;
import android.graphics.Insets;
import android.os.Build;
import android.util.DisplayMetrics;
import android.view.View;
import android.view.Window;
import android.view.WindowInsets;
import android.view.WindowInsetsController;
import android.view.WindowManager;

/**
 * Universal Android 10-16 (API 29-36+) Edge-to-Edge, DisplayCutout, IME,
 * and foldable/tablet responsive width helper.
 */
public final class EdgeInsets {

  private EdgeInsets() {}

  public interface Callback {
    void onInsets(int left, int top, int right, int bottom, int imeBottom);
  }

  @SuppressWarnings("deprecation")
  public static void enableEdgeToEdge(Activity activity, boolean darkTheme) {
    Window window = activity.getWindow();
    window.addFlags(WindowManager.LayoutParams.FLAG_DRAWS_SYSTEM_BAR_BACKGROUNDS);
    window.setStatusBarColor(Color.TRANSPARENT);
    window.setNavigationBarColor(Color.TRANSPARENT);

    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
      window.setNavigationBarContrastEnforced(false);
    }
    // Ensure PhoneWindow has installed mDecor before touching WindowInsetsController (API 30+ NPE fix).
    View decor = window.getDecorView();
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
      window.setDecorFitsSystemWindows(false);
      Runnable applyAppearance =
          () -> {
            WindowInsetsController controller = window.getInsetsController();
            if (controller != null) {
              int mask =
                  WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS
                      | WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS;
              controller.setSystemBarsAppearance(darkTheme ? 0 : mask, mask);
            }
          };
      if (window.getInsetsController() != null) {
        applyAppearance.run();
      } else {
        decor.post(applyAppearance);
      }
    } else {
      int flags =
          View.SYSTEM_UI_FLAG_LAYOUT_STABLE
              | View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN
              | View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION;
      if (!darkTheme) {
        flags |=
            View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR | View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR;
      }
      decor.setSystemUiVisibility(flags);
    }
  }

  @SuppressWarnings("deprecation")
  public static void attach(View target, final Callback callback) {
    target.setOnApplyWindowInsetsListener(
        (v, insets) -> {
          int left;
          int top;
          int right;
          int bottom;
          int imeBottom = 0;

          if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            Insets bars =
                insets.getInsets(
                    WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout());
            Insets ime = insets.getInsets(WindowInsets.Type.ime());
            left = bars.left;
            top = bars.top;
            right = bars.right;
            bottom = bars.bottom;
            imeBottom = Math.max(0, ime.bottom - bars.bottom);
          } else {
            left = insets.getSystemWindowInsetLeft();
            top = insets.getSystemWindowInsetTop();
            right = insets.getSystemWindowInsetRight();
            bottom = insets.getSystemWindowInsetBottom();
            android.view.DisplayCutout cutout = insets.getDisplayCutout();
            if (cutout != null) {
              left = Math.max(left, cutout.getSafeInsetLeft());
              top = Math.max(top, cutout.getSafeInsetTop());
              right = Math.max(right, cutout.getSafeInsetRight());
              bottom = Math.max(bottom, cutout.getSafeInsetBottom());
            }
          }

          callback.onInsets(left, top, right, bottom, imeBottom);
          return insets;
        });

    if (target.isAttachedToWindow()) {
      target.requestApplyInsets();
    } else {
      target.addOnAttachStateChangeListener(
          new View.OnAttachStateChangeListener() {
            @Override
            public void onViewAttachedToWindow(View v) {
              v.removeOnAttachStateChangeListener(this);
              v.requestApplyInsets();
            }

            @Override
            public void onViewDetachedFromWindow(View v) {}
          });
    }
  }

  public static int responsiveSidePaddingPx(Context ctx, int safeLeft, int safeRight) {
    DisplayMetrics dm = ctx.getResources().getDisplayMetrics();
    int usableWidth = Math.max(0, dm.widthPixels - safeLeft - safeRight);
    int basePad = ThemePalette.dpInt(ctx, 18f);
    int maxContentPx = ThemePalette.dpInt(ctx, 560f);
    if (usableWidth > maxContentPx + basePad * 2) {
      return (usableWidth - maxContentPx) / 2;
    }
    return basePad;
  }
}
