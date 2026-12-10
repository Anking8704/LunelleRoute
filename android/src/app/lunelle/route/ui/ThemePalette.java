package app.lunelle.route.ui;

import android.content.Context;
import android.content.res.Configuration;
import android.graphics.Color;
import android.graphics.drawable.GradientDrawable;
import android.util.TypedValue;

/**
 * Aurora Fjord 2.0 dual-theme design token system (zero external UI dependencies).
 * Supports Follow-System, Aurora Light, and Aurora Night (OLED-friendly) while
 * maintaining dual-channel (color + text) contrast >= WCAG AA across all Android phones.
 */
public final class ThemePalette {

  public static final int MODE_SYSTEM = 0;
  public static final int MODE_LIGHT = 1;
  public static final int MODE_DARK = 2;

  public final boolean dark;

  // Canvas & Surfaces
  public final int bgTop;
  public final int bgMid;
  public final int bgBottom;
  public final int cardSurface;
  public final int cardStroke;
  public final int cardShadow;
  public final int fieldSurface;
  public final int fieldStroke;
  public final int segmentBg;
  public final int navSurface;
  public final int navStroke;
  public final int navPillActive;
  public final int divider;

  // Typography
  public final int inkPrimary;
  public final int inkSecondary;
  public final int inkMuted;
  public final int inkOnHero;
  public final int inkOnHeroSub;

  // Brand & Accent
  public final int accentPrimary;
  public final int accentPrimarySoft;
  public final int accentCyan;
  public final int accentViolet;
  public final int accentVioletSoft;
  public final int buttonSoftBg;
  public final int chevron;

  // Semantic Status Triplets
  public final int goodSurface;
  public final int goodBorder;
  public final int goodInk;

  public final int warnSurface;
  public final int warnBorder;
  public final int warnInk;

  public final int badSurface;
  public final int badBorder;
  public final int badInk;

  public final int infoSurface;
  public final int infoBorder;
  public final int infoInk;

  // Hero Overlay Chips (high-contrast over aurora_fjord.webp)
  public final int heroChipBg;
  public final int heroChipStroke;
  public final int heroErrorBg;
  public final int heroErrorBorder;
  public final int heroErrorInk;
  public final int heroGoodBg;
  public final int heroGoodBorder;
  public final int heroGoodInk;

  // SpeedChart
  public final int chartGrid;
  public final int chartDownLine;
  public final int chartDownFillTop;
  public final int chartUpLine;
  public final int chartUpFillTop;
  public final int chartLabel;

  private ThemePalette(boolean dark) {
    this.dark = dark;
    if (!dark) {
      bgTop = 0xffdcebff;
      bgMid = 0xffedf4fd;
      bgBottom = 0xffe4eef9;
      cardSurface = 0xf0ffffff;
      cardStroke = 0xe6ffffff;
      cardShadow = 0xff7395bc;
      fieldSurface = 0xfff5f9ff;
      fieldStroke = 0xffd0e0f4;
      segmentBg = 0xffe6effb;
      navSurface = 0xf5ffffff;
      navStroke = 0xffdce8f6;
      navPillActive = 0xffe3effe;
      divider = 0xffe5eef8;

      inkPrimary = 0xff0f253d;
      inkSecondary = 0xff3f5670;
      inkMuted = 0xff5a7088;
      inkOnHero = 0xfff5fbff;
      inkOnHeroSub = 0xffd6eafb;

      accentPrimary = 0xff1f58ba;
      accentPrimarySoft = 0xffe1edfd;
      accentCyan = 0xff1589a8;
      accentViolet = 0xff6942a9;
      accentVioletSoft = 0xffeee8ff;
      buttonSoftBg = 0xffe3effe;
      chevron = 0xff7f95ad;

      goodSurface = 0xffdcf6ec;
      goodBorder = 0xff9be4c8;
      goodInk = 0xff07614f;

      warnSurface = 0xfffff4dc;
      warnBorder = 0xfff4ce7d;
      warnInk = 0xff8a4f00;

      badSurface = 0xfffde8ec;
      badBorder = 0xfff3b2be;
      badInk = 0xffa32638;

      infoSurface = 0xffe6f1ff;
      infoBorder = 0xffb1d2ff;
      infoInk = 0xff144fa6;

      heroChipBg = 0xc408182e;
      heroChipStroke = 0x4d9bd8ff;
      heroErrorBg = 0xdc320f1a;
      heroErrorBorder = 0xb3ff8da1;
      heroErrorInk = 0xffffe0e6;
      heroGoodBg = 0xc8092924;
      heroGoodBorder = 0x807ef0cd;
      heroGoodInk = 0xffc9ffee;

      chartGrid = 0xffe1ebf7;
      chartDownLine = 0xff1f6feb;
      chartDownFillTop = 0x481f6feb;
      chartUpLine = 0xff7c4dff;
      chartUpFillTop = 0x367c4dff;
      chartLabel = 0xff677e96;
    } else {
      bgTop = 0xff08111f;
      bgMid = 0xff0b1526;
      bgBottom = 0xff0f1c31;
      cardSurface = 0xff132036;
      cardStroke = 0xff223654;
      cardShadow = 0xff02060d;
      fieldSurface = 0xff182843;
      fieldStroke = 0xff2a4166;
      segmentBg = 0xff0e1a2d;
      navSurface = 0xf5101c30;
      navStroke = 0xff213554;
      navPillActive = 0xff1d3557;
      divider = 0xff1e314d;

      inkPrimary = 0xffebf4ff;
      inkSecondary = 0xffacc0d9;
      inkMuted = 0xff8098b8;
      inkOnHero = 0xfff5fbff;
      inkOnHeroSub = 0xffcce5fb;

      accentPrimary = 0xff5ca4ff;
      accentPrimarySoft = 0xff1b3458;
      accentCyan = 0xff3fd6c3;
      accentViolet = 0xffb794ff;
      accentVioletSoft = 0xff291f45;
      buttonSoftBg = 0xff1c3252;
      chevron = 0xff7088a8;

      goodSurface = 0xff10332c;
      goodBorder = 0xff206d5d;
      goodInk = 0xff6ff3cf;

      warnSurface = 0xff36280f;
      warnBorder = 0xff7a5819;
      warnInk = 0xffffd17c;

      badSurface = 0xff3c1620;
      badBorder = 0xff873347;
      badInk = 0xffffa3b4;

      infoSurface = 0xff142b4d;
      infoBorder = 0xff2b5999;
      infoInk = 0xff8ec2ff;

      heroChipBg = 0xd4071426;
      heroChipStroke = 0x5c8acfff;
      heroErrorBg = 0xe636101c;
      heroErrorBorder = 0xb8ff7b94;
      heroErrorInk = 0xffffe3e9;
      heroGoodBg = 0xd4082620;
      heroGoodBorder = 0x8a6cf0ca;
      heroGoodInk = 0xffc7ffec;

      chartGrid = 0xff1f3352;
      chartDownLine = 0xff4cc9f0;
      chartDownFillTop = 0x544cc9f0;
      chartUpLine = 0xffb388ff;
      chartUpFillTop = 0x42b388ff;
      chartLabel = 0xff7f99ba;
    }
  }

  public static ThemePalette resolve(Context ctx, int mode) {
    boolean isDark;
    if (mode == MODE_LIGHT) {
      isDark = false;
    } else if (mode == MODE_DARK) {
      isDark = true;
    } else {
      int uiMode =
          ctx.getResources().getConfiguration().uiMode & Configuration.UI_MODE_NIGHT_MASK;
      isDark = (uiMode == Configuration.UI_MODE_NIGHT_YES);
    }
    return new ThemePalette(isDark);
  }

  public GradientDrawable canvasBackground() {
    return new GradientDrawable(
        GradientDrawable.Orientation.TL_BR, new int[] {bgTop, bgMid, bgBottom});
  }

  public GradientDrawable roundedCard(Context ctx, float radiusDp) {
    GradientDrawable gd = new GradientDrawable();
    gd.setShape(GradientDrawable.RECTANGLE);
    gd.setCornerRadius(dp(ctx, radiusDp));
    gd.setColor(cardSurface);
    gd.setStroke(Math.max(1, dpInt(ctx, 1f)), cardStroke);
    return gd;
  }

  public GradientDrawable pill(Context ctx, int fillColor, int strokeColor, float radiusDp) {
    GradientDrawable gd = new GradientDrawable();
    gd.setShape(GradientDrawable.RECTANGLE);
    gd.setCornerRadius(dp(ctx, radiusDp));
    gd.setColor(fillColor);
    if (strokeColor != Color.TRANSPARENT) {
      gd.setStroke(Math.max(1, dpInt(ctx, 1f)), strokeColor);
    }
    return gd;
  }

  public static float dp(Context ctx, float value) {
    return TypedValue.applyDimension(
        TypedValue.COMPLEX_UNIT_DIP, value, ctx.getResources().getDisplayMetrics());
  }

  public static int dpInt(Context ctx, float value) {
    return Math.round(dp(ctx, value));
  }
}
